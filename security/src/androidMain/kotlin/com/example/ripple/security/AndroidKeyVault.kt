package com.example.ripple.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore-backed [KeyVault].
 *
 * Wraps the 256-bit master seed with a non-exportable AES-256-GCM key in Android Keystore,
 * requesting StrongBox on API 28+ with automatic fallback to TEE/software Keystore.
 */
class AndroidKeyVault(
    context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : KeyVault {

    private val storageDir: File = File(context.filesDir, "ripple_security").apply { mkdirs() }
    private val seedFile: File = File(storageDir, "master_seed.enc")
    private val certFile: File = File(storageDir, "identity_cert.bin")

    override fun loadMasterSeed(): ByteArray? {
        if (!seedFile.exists()) return null
        val raw = seedFile.readBytes()
        if (raw.size <= GCM_IV_LENGTH) {
            error("Master seed file is corrupted or unreadable (length ${raw.size})")
        }
        val iv = raw.copyOfRange(0, GCM_IV_LENGTH)
        val ciphertext = raw.copyOfRange(GCM_IV_LENGTH, raw.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateWrappingKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    override fun saveMasterSeed(seed: ByteArray) {
        require(seed.size == 32) { "Master seed must be 32 bytes" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateWrappingKey())
        val iv = cipher.iv
        require(iv.size == GCM_IV_LENGTH) { "Unexpected GCM IV length: ${iv.size}" }
        val ciphertext = cipher.doFinal(seed)
        seedFile.writeBytes(iv + ciphertext)
    }

    override fun loadCertificate(): ByteArray? =
        if (certFile.exists()) certFile.readBytes() else null

    override fun saveCertificate(certificateBytes: ByteArray) {
        certFile.writeBytes(certificateBytes)
    }

    override fun clear() {
        seedFile.delete()
        certFile.delete()
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    private fun getOrCreateWrappingKey(): SecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = keyStore.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateKey(useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fall back to TEE / software Keystore
            } catch (_: ProviderException) {
                // Some OEMs throw ProviderException when StrongBox is unavailable
            }
        }
        return generateKey(useStrongBox = false)
    }

    private fun generateKey(useStrongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "ripple_master_seed_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_IV_LENGTH = 12
        private const val GCM_TAG_BITS = 128
    }
}
