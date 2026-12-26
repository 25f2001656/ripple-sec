package com.example.ripple.security

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom

internal class BouncyCastlePrimitives : CryptoPrimitives {
    private val secureRandom = SecureRandom()

    override fun randomBytes(length: Int): ByteArray = ByteArray(length).also { secureRandom.nextBytes(it) }

    override fun sha256(data: ByteArray): ByteArray {
        val digest = SHA256Digest()
        digest.update(data, 0, data.size)
        return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
    }

    override fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val hmac = HMac(SHA256Digest())
        hmac.init(KeyParameter(key))
        hmac.update(data, 0, data.size)
        return ByteArray(hmac.macSize).also { hmac.doFinal(it, 0) }
    }

    override fun hkdfSha256(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info))
        return ByteArray(length).also { hkdf.generateBytes(it, 0, length) }
    }

    override fun ed25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        val priv = Ed25519PrivateKeyParameters(privateKey, 0)
        return priv.generatePublicKey().encoded
    }

    override fun ed25519Sign(privateKey: ByteArray, message: ByteArray): ByteArray {
        val priv = Ed25519PrivateKeyParameters(privateKey, 0)
        val signer = Ed25519Signer()
        signer.init(true, priv)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    override fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        return try {
            val pub = Ed25519PublicKeyParameters(publicKey, 0)
            val verifier = Ed25519Signer()
            verifier.init(false, pub)
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    override fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        val priv = X25519PrivateKeyParameters(privateKey, 0)
        return priv.generatePublicKey().encoded
    }

    override fun x25519Ecdh(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        val priv = X25519PrivateKeyParameters(privateKey, 0)
        val pub = X25519PublicKeyParameters(peerPublicKey, 0)
        val secret = ByteArray(32)
        priv.generateSecret(pub, secret, 0)
        return secret
    }

    override fun chacha20Poly1305Encrypt(
        key: ByteArray,
        nonce12: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce12, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        val finalLen = cipher.doFinal(out, len)
        return if (len + finalLen == out.size) out else out.copyOf(len + finalLen)
    }

    override fun chacha20Poly1305Decrypt(
        key: ByteArray,
        nonce12: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray? {
        if (ciphertextWithTag.size < 16) return null
        return try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce12, aad))
            val out = ByteArray(cipher.getOutputSize(ciphertextWithTag.size))
            val len = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
            val finalLen = cipher.doFinal(out, len)
            if (len + finalLen == out.size) out else out.copyOf(len + finalLen)
        } catch (_: Exception) {
            null
        }
    }

    override fun argon2id(
        password: CharArray,
        salt: ByteArray,
        iterations: Int,
        memoryKiB: Int,
        parallelism: Int,
        outputLength: Int,
    ): ByteArray {
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withIterations(iterations)
            .withMemoryAsKB(memoryKiB)
            .withParallelism(parallelism)
        val gen = Argon2BytesGenerator()
        gen.init(builder.build())
        val out = ByteArray(outputLength)
        gen.generateBytes(password, out)
        return out
    }

    override fun aes256GcmEncrypt(
        key: ByteArray,
        iv12: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(true, AEADParameters(KeyParameter(key), 128, iv12, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        val finalLen = cipher.doFinal(out, len)
        return if (len + finalLen == out.size) out else out.copyOf(len + finalLen)
    }

    override fun aes256GcmDecrypt(
        key: ByteArray,
        iv12: ByteArray,
        aad: ByteArray,
        ciphertextWithTag: ByteArray,
    ): ByteArray? {
        if (ciphertextWithTag.size < 16) return null
        return try {
            val cipher = GCMBlockCipher.newInstance(AESEngine.newInstance())
            cipher.init(false, AEADParameters(KeyParameter(key), 128, iv12, aad))
            val out = ByteArray(cipher.getOutputSize(ciphertextWithTag.size))
            val len = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
            val finalLen = cipher.doFinal(out, len)
            if (len + finalLen == out.size) out else out.copyOf(len + finalLen)
        } catch (_: Exception) {
            null
        }
    }
}

private val sharedPrimitives = BouncyCastlePrimitives()

internal actual fun defaultCryptoPrimitives(): CryptoPrimitives = sharedPrimitives

internal actual fun currentEpochSeconds(): Long = System.currentTimeMillis() / 1000L

internal actual fun currentMonotonicMillis(): Long = System.nanoTime() / 1_000_000L

internal actual class SecurityLock {
    @PublishedApi
    internal val lock = java.util.concurrent.locks.ReentrantLock()

    actual inline fun <T> withLock(block: () -> T): T {
        lock.lock()
        try {
            return block()
        } finally {
            lock.unlock()
        }
    }
}
