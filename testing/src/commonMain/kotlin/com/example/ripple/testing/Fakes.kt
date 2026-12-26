package com.example.ripple.testing

import com.example.ripple.shared.AiService
import com.example.ripple.shared.DecryptedPacket
import com.example.ripple.shared.EnrollmentProof
import com.example.ripple.shared.HandshakeResult
import com.example.ripple.shared.MeshService
import com.example.ripple.shared.Message
import com.example.ripple.shared.Peer
import com.example.ripple.shared.PeerId
import com.example.ripple.shared.PendingTransmission
import com.example.ripple.shared.PublicKeyBundle
import com.example.ripple.shared.RippleCrypto
import com.example.ripple.shared.SecurityService

object Samples {
    val phone = Peer("phone", "Mira’s phone")
    val desktop = Peer("desktop", "Lab desktop")
    val peers = listOf(phone, desktop)
    val message = Message(phone.id, desktop.id, "Hello from Ripple")
}

class FakeMeshService(peers: List<Peer> = Samples.peers) : MeshService {
    private val available = peers.toList()
    private val inboxes = mutableMapOf<String, ArrayDeque<ByteArray>>()

    override fun discover() = available.toList()

    override fun connect(peerId: String): Boolean {
        if (available.none { it.id == peerId }) return false
        inboxes.getOrPut(peerId) { ArrayDeque() }
        return true
    }

    override fun disconnect(peerId: String) {
        inboxes.remove(peerId)
    }

    override fun send(peerId: String, payload: ByteArray): Boolean {
        val inbox = inboxes[peerId] ?: return false
        inbox.addLast(payload.copyOf())
        return true
    }

    fun receiveAt(peerId: String): ByteArray? = inboxes[peerId]?.removeFirstOrNull()
}

class FakeSecurityService(
    private val trustedIds: Set<String> = setOf(Samples.desktop.id)
) : SecurityService {
    override fun isTrusted(peerId: String) = peerId in trustedIds
}

class FakeAiService(
    private val respond: (String) -> String = { "Mock reply to “$it”" }
) : AiService {
    override suspend fun reply(prompt: String) = respond(prompt)
}

/**
 * In-memory no-op fake of [RippleCrypto] for UI, mesh, and playground tests.
 * Provides no real authentication or encryption.
 */
class FakeRippleCrypto(
    private val localPeerId: PeerId = PeerId(ByteArray(PeerId.BYTE_LENGTH) { (it + 1).toByte() }),
    private val peerUserIds: Map<PeerId, String> = emptyMap(),
) : RippleCrypto {
    private val activeSessions = mutableSetOf<PeerId>()

    override fun getPublicKeys(): PublicKeyBundle = PublicKeyBundle(
        ed25519Pub = ByteArray(32) { 0x11 },
        x25519Pub = ByteArray(32) { 0x22 },
        peerId = localPeerId,
    )

    override fun createEnrollmentProof(
        challenge: ByteArray,
        serverX25519Pub: ByteArray,
    ): EnrollmentProof = EnrollmentProof(
        ed25519Signature = ByteArray(64) { 0x33 },
        x25519Hmac = ByteArray(32) { 0x44 },
    )

    override fun enrollIdentity(certificateBytes: ByteArray): PeerId = localPeerId

    override fun initiateHandshake(peerId: PeerId): ByteArray =
        byteArrayOf(0x01) + peerId.bytes

    override fun processHandshake(peerId: PeerId, payload: ByteArray): HandshakeResult {
        activeSessions.add(peerId)
        val userId = peerUserIds[peerId] ?: "fake-${peerId.toHex().take(8)}"
        return HandshakeResult.SessionReady(
            peerId = peerId,
            userId = userId,
            sessionId = ByteArray(8) { 0x55 },
        )
    }

    override fun encryptPacket(peerId: PeerId, plaintext: ByteArray): ByteArray {
        require(peerId in activeSessions) { "No active fake session for $peerId" }
        return plaintext.copyOf()
    }

    override fun decryptPacket(peerId: PeerId, ciphertext: ByteArray): DecryptedPacket {
        require(peerId in activeSessions) { "No active fake session for $peerId" }
        return DecryptedPacket(plaintext = ciphertext.copyOf())
    }

    override fun tick(): List<PendingTransmission> = emptyList()

    override fun clearSession(peerId: PeerId) {
        activeSessions.remove(peerId)
    }
}
