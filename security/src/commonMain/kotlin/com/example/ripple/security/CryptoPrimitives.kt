package com.example.ripple.security

import com.example.ripple.shared.EnrollmentProof
import com.example.ripple.shared.PeerId
import com.example.ripple.shared.PublicKeyBundle

/**
 * Platform-independent cryptographic primitives implemented in JVM/Android using BouncyCastle.
 */
internal interface CryptoPrimitives {
    fun randomBytes(length: Int): ByteArray

    fun sha256(data: ByteArray): ByteArray

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray

    fun ed25519PublicFromPrivate(privateKey: ByteArray): ByteArray

    fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray

    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean

    fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray

    fun x25519Ecdh(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray

    fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce12: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce12: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray?

    fun argon2id(
        password: CharArray,
        salt: ByteArray,
        iterations: Int = 3,
        memoryKiB: Int = 65536,
        parallelism: Int = 1,
        outputLength: Int = 32,
    ): ByteArray

    fun aes256GcmEncrypt(
        key: ByteArray,
        iv12: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray

    fun aes256GcmDecrypt(
        key: ByteArray,
        iv12: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray?
}

internal expect fun defaultCryptoPrimitives(): CryptoPrimitives

internal expect fun currentEpochSeconds(): Long

internal expect fun currentMonotonicMillis(): Long

internal expect class SecurityLock() {
    inline fun <T> withLock(block: () -> T): T
}

internal object Zeroize {
    fun wipe(vararg arrays: ByteArray?) {
        for (arr in arrays) {
            arr?.fill(0)
        }
    }

    fun wipe(chars: CharArray?) {
        chars?.fill('\u0000')
    }
}

internal class IdentityKeyPair(
    val ed25519Priv: ByteArray,
    val ed25519Pub: ByteArray,
    val x25519Priv: ByteArray,
    val x25519Pub: ByteArray,
    val peerId: PeerId,
) {
    fun toPublicKeyBundle(): PublicKeyBundle = PublicKeyBundle(
        ed25519Pub = ed25519Pub,
        x25519Pub = x25519Pub,
        peerId = peerId,
    )

    fun createEnrollmentProof(
        primitives: CryptoPrimitives,
        challenge: ByteArray,
        serverX25519Pub: ByteArray,
    ): EnrollmentProof {
        require(serverX25519Pub.size == 32) {
            "Server X25519 public key must be 32 bytes, got ${serverX25519Pub.size}"
        }
        val transcript = challenge + ed25519Pub + x25519Pub
        val sig = primitives.ed25519Sign(ed25519Priv, transcript)
        val ecdhSecret = primitives.x25519Ecdh(x25519Priv, serverX25519Pub)
        return try {
            val mac = primitives.hmacSha256(ecdhSecret, transcript)
            EnrollmentProof(ed25519Signature = sig, x25519Hmac = mac)
        } finally {
            Zeroize.wipe(ecdhSecret)
        }
    }

    fun destroy() {
        Zeroize.wipe(ed25519Priv, x25519Priv)
    }

    companion object {
        private val SIGN_INFO = "ripple-sign-v1".encodeToByteArray()
        private val DH_INFO = "ripple-dh-v1".encodeToByteArray()

        fun deriveFromMasterSeed(
            primitives: CryptoPrimitives,
            masterSeed: ByteArray,
        ): IdentityKeyPair {
            require(masterSeed.size == 32) {
                "Master seed must be 32 bytes, got ${masterSeed.size}"
            }
            val edPriv = primitives.hkdfSha256(masterSeed, salt = null, info = SIGN_INFO, length = 32)
            val edPub = primitives.ed25519PublicFromPrivate(edPriv)
            val xPriv = primitives.hkdfSha256(masterSeed, salt = null, info = DH_INFO, length = 32)
            val xPub = primitives.x25519PublicFromPrivate(xPriv)
            val peerIdBytes = primitives.sha256(edPub).copyOfRange(0, PeerId.BYTE_LENGTH)
            return IdentityKeyPair(
                ed25519Priv = edPriv,
                ed25519Pub = edPub,
                x25519Priv = xPriv,
                x25519Pub = xPub,
                peerId = PeerId(peerIdBytes),
            )
        }

        fun peerIdFromEd25519Pub(primitives: CryptoPrimitives, ed25519Pub: ByteArray): PeerId {
            require(ed25519Pub.size == 32) { "Ed25519 public key must be 32 bytes" }
            val digest = primitives.sha256(ed25519Pub)
            return PeerId(digest.copyOfRange(0, PeerId.BYTE_LENGTH))
        }
    }
}
