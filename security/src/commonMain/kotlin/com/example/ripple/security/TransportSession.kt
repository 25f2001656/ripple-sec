package com.example.ripple.security

import com.example.ripple.shared.PeerId
import com.example.ripple.shared.SessionRekeyRequiredException

internal class TransportSession(
    val peerId: PeerId,
    val userId: String,
    val sessionId: ByteArray,
    private val txKey: ByteArray,
    private val rxKey: ByteArray,
    val createdAtMillis: Long,
    initialTxCounter: Long,
    markCounterZeroSeenInRx: Boolean,
) {
    private var txCounter: Long = initialTxCounter
    private var totalMessages: Long = if (markCounterZeroSeenInRx) 1L else 0L
    private val rxWindow = ReplayWindow().apply {
        if (markCounterZeroSeenInRx) {
            markSeen(0L)
        }
    }

    fun currentTxCounter(): Long = txCounter

    fun encrypt(
        primitives: CryptoPrimitives,
        localPeerId: PeerId,
        plaintext: ByteArray,
        nowMillis: Long,
    ): ByteArray {
        checkRekeyLimit(nowMillis)
        val counter = txCounter++
        totalMessages++
        val nonce = NoiseXXHandshake.noiseNonce(counter)
        val aad = PacketFraming.dataAad(localPeerId, peerId, sessionId)
        val ciphertextWithTag = primitives.chacha20Poly1305Encrypt(txKey, nonce, aad, plaintext)
        return PacketFraming.encodeData(sessionId, counter, ciphertextWithTag)
    }

    fun decrypt(
        primitives: CryptoPrimitives,
        localPeerId: PeerId,
        frame: DataFrame,
        nowMillis: Long,
    ): ByteArray? {
        if (!frame.sessionId.contentEquals(sessionId)) return null
        if (nowMillis - createdAtMillis >= ProtocolConstants.MAX_SESSION_LIFETIME_MS) return null
        if (totalMessages >= ProtocolConstants.MAX_MESSAGES_PER_SESSION) return null
        if (!rxWindow.canAccept(frame.counter)) return null

        val nonce = NoiseXXHandshake.noiseNonce(frame.counter)
        val aad = PacketFraming.dataAad(peerId, localPeerId, sessionId)
        val plaintext = primitives.chacha20Poly1305Decrypt(rxKey, nonce, aad, frame.ciphertextWithTag)
            ?: return null

        // Update sliding window ONLY after AEAD verification succeeds
        rxWindow.markSeen(frame.counter)
        totalMessages++
        return plaintext
    }

    private fun checkRekeyLimit(nowMillis: Long) {
        if (nowMillis - createdAtMillis >= ProtocolConstants.MAX_SESSION_LIFETIME_MS) {
            throw SessionRekeyRequiredException("Session lifetime (24h) reached for $peerId; re-handshake required")
        }
        if (txCounter >= ProtocolConstants.MAX_MESSAGES_PER_SESSION ||
            totalMessages >= ProtocolConstants.MAX_MESSAGES_PER_SESSION
        ) {
            throw SessionRekeyRequiredException("Session message limit (2^32) reached for $peerId; re-handshake required")
        }
    }

    fun verifyAck(
        primitives: CryptoPrimitives,
        aad: ByteArray,
        tag: ByteArray,
    ): Boolean {
        val nonce = NoiseXXHandshake.noiseNonce(0L)
        val decrypted = primitives.chacha20Poly1305Decrypt(rxKey, nonce, aad, tag)
        return decrypted != null && decrypted.isEmpty()
    }

    fun destroy() {
        Zeroize.wipe(txKey, rxKey, sessionId)
    }
}
