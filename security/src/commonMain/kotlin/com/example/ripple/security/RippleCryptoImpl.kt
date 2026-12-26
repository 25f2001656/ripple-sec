package com.example.ripple.security

import com.example.ripple.shared.DecryptedPacket
import com.example.ripple.shared.EnrollmentProof
import com.example.ripple.shared.HandshakeResult
import com.example.ripple.shared.PeerId
import com.example.ripple.shared.PendingTransmission
import com.example.ripple.shared.PublicKeyBundle
import com.example.ripple.shared.RippleCrypto

/**
 * Production implementation of [RippleCrypto].
 */
class RippleCryptoImpl internal constructor(
    private val keyVault: KeyVault,
    private val backendKeyRing: BackendKeyRing,
    private val primitives: CryptoPrimitives = defaultCryptoPrimitives(),
    private val epochSecondsProvider: () -> Long = ::currentEpochSeconds,
    private val monotonicMillisProvider: () -> Long = ::currentMonotonicMillis,
) : RippleCrypto {

    constructor(
        keyVault: KeyVault,
        backendKeyRing: BackendKeyRing = BackendKeyRing.EMPTY,
    ) : this(
        keyVault = keyVault,
        backendKeyRing = backendKeyRing,
        primitives = defaultCryptoPrimitives(),
    )

    private val localKeys: IdentityKeyPair = loadOrCreateIdentityKeys()
    private var localCertificateBytes: ByteArray? = keyVault.loadCertificate()?.also { bytes ->
        runCatching {
            val cert = IdentityCertificate.decode(bytes)
            cert.verify(primitives, backendKeyRing, epochSecondsProvider())
            require(cert.ed25519Pub.contentEquals(localKeys.ed25519Pub))
            require(cert.x25519Pub.contentEquals(localKeys.x25519Pub))
        }.onFailure {
            // Certificate expired or invalid; require re-enrollment when online.
        }
    }

    private val activeSessions = mutableMapOf<PeerId, TransportSession>()
    private val pendingInitiators = mutableMapOf<PeerId, MutableList<PendingInitiatorAttempt>>()
    private val pendingResponders = mutableMapOf<PeerId, MutableList<PendingResponderAttempt>>()
    private val ackCache = mutableMapOf<PeerId, MutableList<CachedAck>>()

    private fun loadOrCreateIdentityKeys(): IdentityKeyPair {
        val existingSeed = keyVault.loadMasterSeed()
        val seed = if (existingSeed != null) {
            existingSeed
        } else {
            val fresh = primitives.randomBytes(32)
            keyVault.saveMasterSeed(fresh)
            fresh
        }
        return try {
            IdentityKeyPair.deriveFromMasterSeed(primitives, seed)
        } finally {
            Zeroize.wipe(seed)
        }
    }

    override fun getPublicKeys(): PublicKeyBundle = localKeys.toPublicKeyBundle()

    override fun createEnrollmentProof(
        challenge: ByteArray,
        serverX25519Pub: ByteArray,
    ): EnrollmentProof = localKeys.createEnrollmentProof(primitives, challenge, serverX25519Pub)

    override fun enrollIdentity(certificateBytes: ByteArray): PeerId {
        val cert = IdentityCertificate.decode(certificateBytes)
        cert.verify(primitives, backendKeyRing, epochSecondsProvider())
        require(cert.ed25519Pub.contentEquals(localKeys.ed25519Pub)) {
            "Certificate Ed25519 public key does not match local identity"
        }
        require(cert.x25519Pub.contentEquals(localKeys.x25519Pub)) {
            "Certificate X25519 public key does not match local identity"
        }
        val copy = certificateBytes.copyOf()
        keyVault.saveCertificate(copy)
        localCertificateBytes = copy
        return localKeys.peerId
    }

    override fun initiateHandshake(peerId: PeerId): ByteArray {
        require(peerId != localKeys.peerId) { "Cannot initiate handshake with self" }
        checkNotNull(localCertificateBytes) { "Local identity must be enrolled before initiating handshake" }

        val now = monotonicMillisProvider()
        val attemptId = primitives.randomBytes(ProtocolConstants.ATTEMPT_ID_LENGTH)
        val handshake = NoiseXXHandshake.initiator(
            primitives = primitives,
            localStaticPriv = localKeys.x25519Priv,
            localStaticPub = localKeys.x25519Pub,
            prologue = ProtocolConstants.NOISE_PROLOGUE,
        )
        val msg1Noise = handshake.writeMessage1()
        val framed = PacketFraming.encodeHandshake(ProtocolConstants.MSG_HANDSHAKE_1, attemptId, msg1Noise)

        val list = pendingInitiators.getOrPut(peerId) { mutableListOf() }
        while (list.size >= ProtocolConstants.MAX_PENDING_ATTEMPTS_PER_PEER) {
            list.removeAt(0).destroy()
        }
        list.add(
            PendingInitiatorAttempt(
                attemptId = attemptId,
                handshake = handshake,
                createdAtMillis = now,
                lastSentMillis = now,
            )
        )
        return framed
    }

    override fun processHandshake(peerId: PeerId, payload: ByteArray): HandshakeResult {
        if (peerId == localKeys.peerId) return HandshakeResult.Ignored
        val certBytes = localCertificateBytes ?: return HandshakeResult.Ignored

        val frame = PacketFraming.decodeHandshake(payload) ?: return HandshakeResult.Ignored
        return when (frame.messageType) {
            ProtocolConstants.MSG_HANDSHAKE_1 -> handleMsg1(peerId, frame, certBytes)
            ProtocolConstants.MSG_HANDSHAKE_2 -> handleMsg2(peerId, frame, certBytes)
            ProtocolConstants.MSG_HANDSHAKE_3 -> handleMsg3(peerId, frame)
            ProtocolConstants.MSG_HANDSHAKE_3_ACK -> handleMsg3Ack(peerId, payload)
            else -> HandshakeResult.Ignored
        }
    }

    private fun handleMsg1(
        peerId: PeerId,
        frame: HandshakeFrame,
        localCertBytes: ByteArray,
    ): HandshakeResult {
        // Glare check against any AWAITING_MSG_2 initiator attempt
        val initList = pendingInitiators[peerId]
        val awaitingMsg2 = initList?.filter { it.pendingSession == null }.orEmpty()
        if (awaitingMsg2.isNotEmpty()) {
            // Unsigned lexicographical comparison: lower PeerId remains Initiator
            if (localKeys.peerId < peerId) {
                return HandshakeResult.Ignored
            } else {
                initList?.removeAll { it.pendingSession == null }
                awaitingMsg2.forEach { it.destroy() }
                if (initList != null && initList.isEmpty()) {
                    pendingInitiators.remove(peerId)
                }
            }
        }

        val handshake = NoiseXXHandshake.responder(
            primitives = primitives,
            localStaticPriv = localKeys.x25519Priv,
            localStaticPub = localKeys.x25519Pub,
            prologue = ProtocolConstants.NOISE_PROLOGUE,
        )
        try {
            handshake.readMessage1(frame.body)
            val msg2Noise = handshake.writeMessage2(localCertBytes)
            val framed = PacketFraming.encodeHandshake(
                ProtocolConstants.MSG_HANDSHAKE_2,
                frame.attemptId,
                msg2Noise,
            )
            val list = pendingResponders.getOrPut(peerId) { mutableListOf() }
            while (list.size >= ProtocolConstants.MAX_PENDING_ATTEMPTS_PER_PEER) {
                list.removeAt(0).destroy()
            }
            list.add(
                PendingResponderAttempt(
                    attemptId = frame.attemptId,
                    handshake = handshake,
                    createdAtMillis = monotonicMillisProvider(),
                )
            )
            return HandshakeResult.Outbound(framed)
        } catch (_: Exception) {
            handshake.destroy()
            return HandshakeResult.Ignored
        }
    }

    private fun handleMsg2(
        peerId: PeerId,
        frame: HandshakeFrame,
        localCertBytes: ByteArray,
    ): HandshakeResult {
        val list = pendingInitiators[peerId] ?: return HandshakeResult.Ignored
        val attempt = list.firstOrNull {
            it.pendingSession == null && it.attemptId.contentEquals(frame.attemptId)
        } ?: return HandshakeResult.Ignored

        return try {
            val peerCertBytes = attempt.handshake.readMessage2(frame.body)
            val peerCert = verifyPeerCertificate(peerCertBytes, attempt.handshake.remoteStaticPublicKey(), peerId)
            val (msg3Noise, split) = attempt.handshake.writeMessage3(localCertBytes)
            val sessionId = deriveSessionId(split.handshakeHash)
            val now = monotonicMillisProvider()

            val pendingSession = TransportSession(
                peerId = peerId,
                userId = peerCert.userId,
                sessionId = sessionId,
                txKey = split.initiatorToResponderKey,
                rxKey = split.responderToInitiatorKey,
                createdAtMillis = now,
                initialTxCounter = 0L,
                markCounterZeroSeenInRx = true,
            )
            val msg3Framed = PacketFraming.encodeHandshake(
                ProtocolConstants.MSG_HANDSHAKE_3,
                frame.attemptId,
                msg3Noise,
            )
            attempt.handshake.destroy()
            attempt.msg3Bytes = msg3Framed
            attempt.lastSentMillis = now
            attempt.pendingSession = pendingSession
            attempt.pendingSessionReady = HandshakeResult.SessionReady(
                peerId = peerId,
                userId = peerCert.userId,
                sessionId = sessionId,
            )
            Zeroize.wipe(split.handshakeHash)
            HandshakeResult.Outbound(msg3Framed)
        } catch (_: Exception) {
            // Ignore invalid packets without tearing down the attempt until timeout
            HandshakeResult.Ignored
        }
    }

    private fun handleMsg3(peerId: PeerId, frame: HandshakeFrame): HandshakeResult {
        // Duplicate Message 3: return cached Ack with no state reset
        val cached = ackCache[peerId]?.firstOrNull { it.attemptId.contentEquals(frame.attemptId) }
        if (cached != null) {
            return HandshakeResult.Outbound(cached.ackBytes)
        }

        val list = pendingResponders[peerId] ?: return HandshakeResult.Ignored
        val attempt = list.firstOrNull { it.attemptId.contentEquals(frame.attemptId) }
            ?: return HandshakeResult.Ignored

        return try {
            val (peerCertBytes, split) = attempt.handshake.readMessage3(frame.body)
            val peerCert = verifyPeerCertificate(peerCertBytes, attempt.handshake.remoteStaticPublicKey(), peerId)
            val sessionId = deriveSessionId(split.handshakeHash)
            val now = monotonicMillisProvider()

            // Build Ack frame authenticated under k2 at counter 0
            val ackAad = PacketFraming.ackAad(localKeys.peerId, peerId, frame.attemptId, sessionId)
            val ackTag = primitives.chacha20Poly1305Encrypt(
                key = split.responderToInitiatorKey,
                nonce12 = NoiseXXHandshake.noiseNonce(0L),
                aad = ackAad,
                plaintext = ByteArray(0),
            )
            val ackBytes = PacketFraming.encodeAck(frame.attemptId, sessionId, ackTag)

            // Responder data starts at counter 1 (Ack used counter 0)
            val newSession = TransportSession(
                peerId = peerId,
                userId = peerCert.userId,
                sessionId = sessionId,
                txKey = split.responderToInitiatorKey,
                rxKey = split.initiatorToResponderKey,
                createdAtMillis = now,
                initialTxCounter = 1L,
                markCounterZeroSeenInRx = false,
            )

            // Atomically replace any old active session
            activeSessions.put(peerId, newSession)?.destroy()
            list.remove(attempt)
            attempt.destroy()
            if (list.isEmpty()) pendingResponders.remove(peerId)

            val cacheList = ackCache.getOrPut(peerId) { mutableListOf() }
            while (cacheList.size >= ProtocolConstants.MAX_PENDING_ATTEMPTS_PER_PEER) {
                cacheList.removeAt(0)
            }
            cacheList.add(
                CachedAck(
                    attemptId = frame.attemptId,
                    ackBytes = ackBytes,
                    expiresAtMillis = now + ProtocolConstants.HANDSHAKE_TIMEOUT_MS,
                )
            )
            Zeroize.wipe(split.handshakeHash)

            HandshakeResult.SessionReady(
                peerId = peerId,
                userId = peerCert.userId,
                sessionId = sessionId,
                replyPayload = ackBytes,
            )
        } catch (_: Exception) {
            // Ignore invalid Msg 3 without tearing down attempt until timeout
            HandshakeResult.Ignored
        }
    }

    private fun handleMsg3Ack(peerId: PeerId, rawPayload: ByteArray): HandshakeResult {
        val ack = PacketFraming.decodeAck(rawPayload) ?: return HandshakeResult.Ignored
        if (ack.counter != 0L) return HandshakeResult.Ignored

        val list = pendingInitiators[peerId] ?: return HandshakeResult.Ignored
        val attempt = list.firstOrNull {
            it.pendingSession != null && it.attemptId.contentEquals(ack.attemptId)
        } ?: return HandshakeResult.Ignored

        val pendingSession = attempt.pendingSession ?: return HandshakeResult.Ignored
        val ready = attempt.pendingSessionReady ?: return HandshakeResult.Ignored
        if (!ack.sessionId.contentEquals(pendingSession.sessionId)) return HandshakeResult.Ignored

        val aad = PacketFraming.ackAad(peerId, localKeys.peerId, ack.attemptId, ack.sessionId)
        // Verify Ack under k2 (pendingSession.rxKey) at counter 0
        // Note: rxKey is stored inside pendingSession; we verify via a helper on TransportSession or directly.
        // We can expose a package-internal verifyAck on TransportSession or pass rxKey; let's check:
        if (!verifyAckWithKey(attempt, aad, ack.tag)) {
            return HandshakeResult.Ignored
        }

        // Promote pending Initiator session to active and stop retries
        activeSessions.put(peerId, pendingSession)?.destroy()
        attempt.detachSession()
        list.remove(attempt)
        if (list.isEmpty()) pendingInitiators.remove(peerId)

        return ready
    }

    private fun verifyAckWithKey(
        attempt: PendingInitiatorAttempt,
        aad: ByteArray,
        tag: ByteArray,
    ): Boolean {
        val session = attempt.pendingSession ?: return false
        return session.verifyAck(primitives, aad, tag)
    }

    private fun verifyPeerCertificate(
        certBytes: ByteArray,
        remoteStaticPub: ByteArray?,
        expectedPeerId: PeerId,
    ): IdentityCertificate {
        val cert = IdentityCertificate.decode(certBytes)
        cert.verify(primitives, backendKeyRing, epochSecondsProvider())
        require(remoteStaticPub != null && cert.x25519Pub.contentEquals(remoteStaticPub)) {
            "Noise static key does not match certificate X25519_Pub"
        }
        require(cert.peerId(primitives) == expectedPeerId) {
            "Certificate PeerId does not match expected peer $expectedPeerId"
        }
        return cert
    }

    private fun deriveSessionId(handshakeHash: ByteArray): ByteArray =
        primitives.hkdfSha256(
            ikm = handshakeHash,
            salt = null,
            info = ProtocolConstants.SESSION_ID_INFO,
            length = ProtocolConstants.SESSION_ID_LENGTH,
        )

    override fun encryptPacket(peerId: PeerId, plaintext: ByteArray): ByteArray {
        val session = activeSessions[peerId]
            ?: throw IllegalStateException("No active session for $peerId")
        return session.encrypt(primitives, localKeys.peerId, plaintext, monotonicMillisProvider())
    }

    override fun decryptPacket(peerId: PeerId, ciphertext: ByteArray): DecryptedPacket {
        val frame = PacketFraming.decodeData(ciphertext)
            ?: throw IllegalArgumentException("Invalid encrypted packet framing")
        val now = monotonicMillisProvider()

        // 1. Try active session
        val active = activeSessions[peerId]
        if (active != null && frame.sessionId.contentEquals(active.sessionId)) {
            val plaintext = active.decrypt(primitives, localKeys.peerId, frame, now)
                ?: throw IllegalArgumentException("Packet authentication or replay check failed")
            return DecryptedPacket(plaintext = plaintext, promotedSession = null)
        }

        // 2. Try pending Initiator session (valid new-session data arriving before Ack)
        val initList = pendingInitiators[peerId]
        if (initList != null) {
            val matching = initList.firstOrNull { attempt ->
                val ps = attempt.pendingSession
                ps != null && frame.sessionId.contentEquals(ps.sessionId)
            }
            if (matching != null) {
                val ps = matching.pendingSession!!
                val plaintext = ps.decrypt(primitives, localKeys.peerId, frame, now)
                    ?: throw IllegalArgumentException("Pending session packet authentication or replay check failed")
                val ready = matching.pendingSessionReady!!
                activeSessions.put(peerId, ps)?.destroy()
                matching.detachSession()
                initList.remove(matching)
                if (initList.isEmpty()) pendingInitiators.remove(peerId)
                return DecryptedPacket(plaintext = plaintext, promotedSession = ready)
            }
        }

        throw IllegalArgumentException("No matching session for $peerId")
    }

    override fun tick(): List<PendingTransmission> {
        val now = monotonicMillisProvider()
        val toResend = mutableListOf<PendingTransmission>()

        // Expire & retry pending initiators
        val initIter = pendingInitiators.iterator()
        while (initIter.hasNext()) {
            val (peerId, list) = initIter.next()
            val attemptIter = list.iterator()
            while (attemptIter.hasNext()) {
                val attempt = attemptIter.next()
                if (now - attempt.createdAtMillis >= ProtocolConstants.HANDSHAKE_TIMEOUT_MS) {
                    attempt.destroy()
                    attemptIter.remove()
                } else if (attempt.msg3Bytes != null &&
                    now - attempt.lastSentMillis >= ProtocolConstants.HANDSHAKE_RETRY_INTERVAL_MS
                ) {
                    attempt.lastSentMillis = now
                    toResend.add(PendingTransmission(peerId, attempt.msg3Bytes!!))
                }
            }
            if (list.isEmpty()) initIter.remove()
        }

        // Expire pending responders
        val respIter = pendingResponders.iterator()
        while (respIter.hasNext()) {
            val (_, list) = respIter.next()
            val attemptIter = list.iterator()
            while (attemptIter.hasNext()) {
                val attempt = attemptIter.next()
                if (now - attempt.createdAtMillis >= ProtocolConstants.HANDSHAKE_TIMEOUT_MS) {
                    attempt.destroy()
                    attemptIter.remove()
                }
            }
            if (list.isEmpty()) respIter.remove()
        }

        // Expire Ack cache
        val ackIter = ackCache.iterator()
        while (ackIter.hasNext()) {
            val (_, list) = ackIter.next()
            list.removeAll { now >= it.expiresAtMillis }
            if (list.isEmpty()) ackIter.remove()
        }

        return toResend
    }

    override fun clearSession(peerId: PeerId) {
        activeSessions.remove(peerId)?.destroy()
        pendingInitiators.remove(peerId)?.forEach { it.destroy() }
        pendingResponders.remove(peerId)?.forEach { it.destroy() }
        ackCache.remove(peerId)
    }

    fun destroy() {
        localKeys.destroy()
        activeSessions.values.forEach { it.destroy() }
        activeSessions.clear()
        pendingInitiators.values.flatten().forEach { it.destroy() }
        pendingInitiators.clear()
        pendingResponders.values.flatten().forEach { it.destroy() }
        pendingResponders.clear()
        ackCache.clear()
    }

    private class PendingInitiatorAttempt(
        val attemptId: ByteArray,
        val handshake: NoiseXXHandshake,
        val createdAtMillis: Long,
        var lastSentMillis: Long,
        var msg3Bytes: ByteArray? = null,
        var pendingSession: TransportSession? = null,
        var pendingSessionReady: HandshakeResult.SessionReady? = null,
    ) {
        fun detachSession() {
            pendingSession = null
            pendingSessionReady = null
            msg3Bytes = null
        }

        fun destroy() {
            handshake.destroy()
            pendingSession?.destroy()
            pendingSession = null
            pendingSessionReady = null
            msg3Bytes = null
        }
    }

    private class PendingResponderAttempt(
        val attemptId: ByteArray,
        val handshake: NoiseXXHandshake,
        val createdAtMillis: Long,
    ) {
        fun destroy() {
            handshake.destroy()
        }
    }

    private class CachedAck(
        val attemptId: ByteArray,
        val ackBytes: ByteArray,
        val expiresAtMillis: Long,
    )
}
