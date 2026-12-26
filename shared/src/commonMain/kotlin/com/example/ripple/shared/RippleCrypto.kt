package com.example.ripple.shared

/**
 * 16-byte cryptographic peer identifier derived as SHA-256(Ed25519_Pub)[0..15].
 */
class PeerId(bytes: ByteArray) : Comparable<PeerId> {
    val bytes: ByteArray = bytes.copyOf().also {
        require(it.size == BYTE_LENGTH) { "PeerId must be $BYTE_LENGTH bytes, got ${it.size}" }
    }

    fun toHex(): String = bytes.joinToString("") { byte ->
        (byte.toInt() and 0xFF).toString(16).padStart(2, '0')
    }

    override fun compareTo(other: PeerId): Int {
        for (i in 0 until BYTE_LENGTH) {
            val a = bytes[i].toUByte()
            val b = other.bytes[i].toUByte()
            if (a != b) return a.compareTo(b)
        }
        return 0
    }

    override fun equals(other: Any?): Boolean =
        other is PeerId && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "PeerId(${toHex()})"

    companion object {
        const val BYTE_LENGTH = 16

        fun fromHex(hex: String): PeerId {
            require(hex.length == BYTE_LENGTH * 2) {
                "PeerId hex must be ${BYTE_LENGTH * 2} chars, got ${hex.length}"
            }
            val out = ByteArray(BYTE_LENGTH) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            return PeerId(out)
        }
    }
}

class PublicKeyBundle(
    ed25519Pub: ByteArray,
    x25519Pub: ByteArray,
    val peerId: PeerId,
) {
    val ed25519Pub: ByteArray = ed25519Pub.copyOf()
    val x25519Pub: ByteArray = x25519Pub.copyOf()

    override fun equals(other: Any?): Boolean =
        other is PublicKeyBundle &&
            ed25519Pub.contentEquals(other.ed25519Pub) &&
            x25519Pub.contentEquals(other.x25519Pub) &&
            peerId == other.peerId

    override fun hashCode(): Int {
        var result = ed25519Pub.contentHashCode()
        result = 31 * result + x25519Pub.contentHashCode()
        result = 31 * result + peerId.hashCode()
        return result
    }
}

class EnrollmentProof(
    ed25519Signature: ByteArray,
    x25519Hmac: ByteArray,
) {
    val ed25519Signature: ByteArray = ed25519Signature.copyOf()
    val x25519Hmac: ByteArray = x25519Hmac.copyOf()

    override fun equals(other: Any?): Boolean =
        other is EnrollmentProof &&
            ed25519Signature.contentEquals(other.ed25519Signature) &&
            x25519Hmac.contentEquals(other.x25519Hmac)

    override fun hashCode(): Int {
        var result = ed25519Signature.contentHashCode()
        result = 31 * result + x25519Hmac.contentHashCode()
        return result
    }
}

sealed interface HandshakeResult {
    class Outbound(payload: ByteArray) : HandshakeResult {
        val payload: ByteArray = payload.copyOf()
    }

    class SessionReady(
        val peerId: PeerId,
        val userId: String,
        sessionId: ByteArray,
        replyPayload: ByteArray? = null,
    ) : HandshakeResult {
        val sessionId: ByteArray = sessionId.copyOf()
        val replyPayload: ByteArray? = replyPayload?.copyOf()
    }

    data object Ignored : HandshakeResult
}

class DecryptedPacket(
    plaintext: ByteArray,
    val promotedSession: HandshakeResult.SessionReady? = null,
) {
    val plaintext: ByteArray = plaintext.copyOf()
}

class PendingTransmission(
    val peerId: PeerId,
    payload: ByteArray,
) {
    val payload: ByteArray = payload.copyOf()
}

class SessionRekeyRequiredException(message: String) : IllegalStateException(message)

/**
 * Transport-agnostic end-to-end cryptography contract for Ripple.
 */
interface RippleCrypto {
    fun getPublicKeys(): PublicKeyBundle

    fun createEnrollmentProof(challenge: ByteArray, serverX25519Pub: ByteArray): EnrollmentProof

    fun enrollIdentity(certificateBytes: ByteArray): PeerId

    fun initiateHandshake(peerId: PeerId): ByteArray

    fun processHandshake(peerId: PeerId, payload: ByteArray): HandshakeResult

    fun encryptPacket(peerId: PeerId, plaintext: ByteArray): ByteArray

    fun decryptPacket(peerId: PeerId, ciphertext: ByteArray): DecryptedPacket

    fun tick(): List<PendingTransmission>

    fun clearSession(peerId: PeerId)
}
