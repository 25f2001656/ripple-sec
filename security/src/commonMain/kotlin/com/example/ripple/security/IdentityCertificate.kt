package com.example.ripple.security

import com.example.ripple.shared.PeerId

/**
 * Pinned Ripple backend Ed25519 public key ring keyed by 4-byte backendKeyId.
 */
class BackendKeyRing(keysById: Map<Int, ByteArray>) {
    private val keys: Map<Int, ByteArray> = keysById.mapValues { (_, pub) ->
        require(pub.size == 32) { "Backend Ed25519 public key must be 32 bytes" }
        pub.copyOf()
    }

    fun getKey(keyId: Int): ByteArray? = keys[keyId]?.copyOf()

    fun keyIds(): Set<Int> = keys.keys

    companion object {
        /**
         * Placeholder production key ring (no test private keys shipped in app builds).
         * Replace with the real Ripple backend public key before production release.
         */
        val EMPTY = BackendKeyRing(emptyMap())
    }
}

internal class CertificateVerificationException(message: String) : IllegalArgumentException(message)

/**
 * Binary-encoded, backend-signed identity certificate.
 *
 * Wire layout:
 * - version (1 byte, 0x01)
 * - backendKeyId (4 bytes, int32 BE)
 * - userIdLength (2 bytes, uint16 BE, 1..256)
 * - userId (userIdLength bytes, UTF-8)
 * - ed25519Pub (32 bytes)
 * - x25519Pub (32 bytes)
 * - issuedAt (8 bytes, int64 BE, epoch seconds)
 * - expiresAt (8 bytes, int64 BE, epoch seconds)
 * - backendSignature (64 bytes, Ed25519 over "ripple-cert-v1\u0000" || certBody)
 */
internal class IdentityCertificate(
    val version: Byte,
    val backendKeyId: Int,
    val userId: String,
    ed25519Pub: ByteArray,
    x25519Pub: ByteArray,
    val issuedAt: Long,
    val expiresAt: Long,
    backendSignature: ByteArray,
) {
    val ed25519Pub: ByteArray = ed25519Pub.copyOf()
    val x25519Pub: ByteArray = x25519Pub.copyOf()
    val backendSignature: ByteArray = backendSignature.copyOf()

    fun encodeBody(): ByteArray {
        val userBytes = userId.encodeToByteArray()
        require(userBytes.isNotEmpty() && userBytes.size <= MAX_USER_ID_BYTES) {
            "userId UTF-8 length must be 1..$MAX_USER_ID_BYTES, got ${userBytes.size}"
        }
        val bodySize = 1 + 4 + 2 + userBytes.size + 32 + 32 + 8 + 8
        val out = ByteArray(bodySize)
        var pos = 0
        out[pos++] = version
        writeIntBE(out, pos, backendKeyId); pos += 4
        writeUInt16BE(out, pos, userBytes.size); pos += 2
        userBytes.copyInto(out, pos); pos += userBytes.size
        ed25519Pub.copyInto(out, pos); pos += 32
        x25519Pub.copyInto(out, pos); pos += 32
        writeLongBE(out, pos, issuedAt); pos += 8
        writeLongBE(out, pos, expiresAt)
        return out
    }

    fun encode(): ByteArray {
        val body = encodeBody()
        val out = ByteArray(body.size + SIGNATURE_LENGTH)
        body.copyInto(out, 0)
        backendSignature.copyInto(out, body.size)
        return out
    }

    fun peerId(primitives: CryptoPrimitives): PeerId =
        IdentityKeyPair.peerIdFromEd25519Pub(primitives, ed25519Pub)

    fun verify(
        primitives: CryptoPrimitives,
        keyRing: BackendKeyRing,
        nowEpochSeconds: Long = currentEpochSeconds(),
    ) {
        if (version != VERSION_1) {
            throw CertificateVerificationException("Unsupported certificate version: $version")
        }
        val backendPub = keyRing.getKey(backendKeyId)
            ?: throw CertificateVerificationException("Unknown backendKeyId: $backendKeyId")

        if (expiresAt <= issuedAt) {
            throw CertificateVerificationException("Certificate expiresAt ($expiresAt) <= issuedAt ($issuedAt)")
        }
        if (expiresAt - issuedAt > MAX_LIFETIME_SECONDS) {
            throw CertificateVerificationException("Certificate lifetime exceeds 31 days")
        }
        if (nowEpochSeconds + CLOCK_SKEW_SECONDS < issuedAt) {
            throw CertificateVerificationException("Certificate not yet valid (issuedAt=$issuedAt, now=$nowEpochSeconds)")
        }
        if (nowEpochSeconds - CLOCK_SKEW_SECONDS > expiresAt) {
            throw CertificateVerificationException("Certificate expired (expiresAt=$expiresAt, now=$nowEpochSeconds)")
        }

        val signedInput = SIGNATURE_CONTEXT + encodeBody()
        if (!primitives.ed25519Verify(backendPub, signedInput, backendSignature)) {
            throw CertificateVerificationException("Invalid backend signature")
        }
    }

    companion object {
        const val VERSION_1: Byte = 0x01
        const val MAX_USER_ID_BYTES = 256
        const val SIGNATURE_LENGTH = 64
        const val CLOCK_SKEW_SECONDS = 300L
        const val MAX_LIFETIME_SECONDS = 31L * 86_400L
        const val DEFAULT_LIFETIME_SECONDS = 30L * 86_400L
        val SIGNATURE_CONTEXT: ByteArray = "ripple-cert-v1\u0000".encodeToByteArray()

        // Minimum: 1 (ver) + 4 (keyId) + 2 (len) + 1 (min userId) + 32 + 32 + 8 + 8 + 64 = 152
        private const val MIN_BYTES = 1 + 4 + 2 + 1 + 32 + 32 + 8 + 8 + 64

        fun decode(bytes: ByteArray): IdentityCertificate {
            if (bytes.size < MIN_BYTES) {
                throw CertificateVerificationException("Certificate too short: ${bytes.size}")
            }
            var pos = 0
            val version = bytes[pos++]
            if (version != VERSION_1) {
                throw CertificateVerificationException("Unsupported certificate version: $version")
            }
            val backendKeyId = readIntBE(bytes, pos); pos += 4
            val userIdLen = readUInt16BE(bytes, pos); pos += 2
            if (userIdLen < 1 || userIdLen > MAX_USER_ID_BYTES) {
                throw CertificateVerificationException("Invalid userId length: $userIdLen")
            }
            val expectedTotal = 1 + 4 + 2 + userIdLen + 32 + 32 + 8 + 8 + SIGNATURE_LENGTH
            if (bytes.size != expectedTotal) {
                throw CertificateVerificationException(
                    "Certificate length mismatch: expected $expectedTotal, got ${bytes.size}"
                )
            }
            val userId = bytes.copyOfRange(pos, pos + userIdLen).decodeToString()
            pos += userIdLen
            val ed25519Pub = bytes.copyOfRange(pos, pos + 32); pos += 32
            val x25519Pub = bytes.copyOfRange(pos, pos + 32); pos += 32
            val issuedAt = readLongBE(bytes, pos); pos += 8
            val expiresAt = readLongBE(bytes, pos); pos += 8
            val signature = bytes.copyOfRange(pos, pos + SIGNATURE_LENGTH)

            return IdentityCertificate(
                version = version,
                backendKeyId = backendKeyId,
                userId = userId,
                ed25519Pub = ed25519Pub,
                x25519Pub = x25519Pub,
                issuedAt = issuedAt,
                expiresAt = expiresAt,
                backendSignature = signature,
            )
        }
    }
}

internal fun writeUInt16BE(buf: ByteArray, offset: Int, value: Int) {
    buf[offset] = ((value ushr 8) and 0xFF).toByte()
    buf[offset + 1] = (value and 0xFF).toByte()
}

internal fun readUInt16BE(buf: ByteArray, offset: Int): Int =
    ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

internal fun writeIntBE(buf: ByteArray, offset: Int, value: Int) {
    buf[offset] = ((value ushr 24) and 0xFF).toByte()
    buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
    buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
    buf[offset + 3] = (value and 0xFF).toByte()
}

internal fun readIntBE(buf: ByteArray, offset: Int): Int =
    ((buf[offset].toInt() and 0xFF) shl 24) or
        ((buf[offset + 1].toInt() and 0xFF) shl 16) or
        ((buf[offset + 2].toInt() and 0xFF) shl 8) or
        (buf[offset + 3].toInt() and 0xFF)

internal fun writeLongBE(buf: ByteArray, offset: Int, value: Long) {
    for (i in 0 until 8) {
        buf[offset + i] = ((value ushr (56 - i * 8)) and 0xFF).toByte()
    }
}

internal fun readLongBE(buf: ByteArray, offset: Int): Long {
    var result = 0L
    for (i in 0 until 8) {
        result = (result shl 8) or (buf[offset + i].toLong() and 0xFFL)
    }
    return result
}

internal fun writeLongLE(buf: ByteArray, offset: Int, value: Long) {
    for (i in 0 until 8) {
        buf[offset + i] = ((value ushr (i * 8)) and 0xFF).toByte()
    }
}

internal fun readLongLE(buf: ByteArray, offset: Int): Long {
    var result = 0L
    for (i in 0 until 8) {
        result = result or ((buf[offset + i].toLong() and 0xFFL) shl (i * 8))
    }
    return result
}
