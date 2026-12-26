package com.example.ripple.security

import com.sun.jna.platform.win32.Crypt32Util
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission

/**
 * KMP Desktop [KeyVault].
 *
 * - On Windows: protects the master seed with Windows DPAPI (`Crypt32Util`).
 * - Fallback (headless CLI / non-Windows): stores in a `0600`-restricted file,
 *   encrypted with AES-256-GCM + Argon2id when a passphrase is provided.
 */
class DesktopKeyVault(
    private val storageDir: File = defaultStorageDir(),
    private val passphrase: CharArray? = null,
    private val useDpapiWhenAvailable: Boolean = true,
) : KeyVault {

    private val primitives: CryptoPrimitives = defaultCryptoPrimitives()
    private val dpapiSeedFile = File(storageDir, "master_seed.dpapi")
    private val fallbackSeedFile = File(storageDir, "master_seed.key")
    private val certFile = File(storageDir, "identity_cert.bin")

    init {
        storageDir.mkdirs()
    }

    override fun loadMasterSeed(): ByteArray? {
        if (useDpapiWhenAvailable && isWindows() && dpapiSeedFile.exists()) {
            return Crypt32Util.cryptUnprotectData(dpapiSeedFile.readBytes())
        }
        if (!fallbackSeedFile.exists()) return null
        val raw = fallbackSeedFile.readBytes()
        if (raw.isEmpty()) error("Master seed file is empty or unreadable")
        return when (raw[0]) {
            FORMAT_PLAINTEXT -> {
                if (raw.size != 1 + 32) error("Master seed file is corrupted (unexpected length ${raw.size})")
                raw.copyOfRange(1, 33)
            }
            FORMAT_ARGON2_GCM -> {
                val pass = passphrase ?: error("Passphrase required to unlock encrypted master seed")
                // 1 (format) + 16 (salt) + 12 (iv) + 32 (seed) + 16 (tag) = 77
                if (raw.size != 1 + SALT_LEN + IV_LEN + 32 + 16) {
                    error("Encrypted master seed file is corrupted (unexpected length ${raw.size})")
                }
                val salt = raw.copyOfRange(1, 1 + SALT_LEN)
                val iv = raw.copyOfRange(1 + SALT_LEN, 1 + SALT_LEN + IV_LEN)
                val ct = raw.copyOfRange(1 + SALT_LEN + IV_LEN, raw.size)
                val key = primitives.argon2id(pass, salt)
                try {
                    primitives.aes256GcmDecrypt(key, iv, AAD_VAULT, ct)
                        ?: error("Invalid passphrase or corrupted master seed file")
                } finally {
                    Zeroize.wipe(key)
                }
            }
            else -> error("Master seed file has unknown format byte: ${raw[0]}")
        }
    }

    override fun saveMasterSeed(seed: ByteArray) {
        require(seed.size == 32) { "Master seed must be 32 bytes" }
        if (useDpapiWhenAvailable && isWindows()) {
            val protectedBytes = Crypt32Util.cryptProtectData(seed)
            dpapiSeedFile.writeBytes(protectedBytes)
            restrictPermissions(dpapiSeedFile)
            fallbackSeedFile.delete()
            return
        }

        val pass = passphrase
        if (pass != null) {
            val salt = primitives.randomBytes(SALT_LEN)
            val iv = primitives.randomBytes(IV_LEN)
            val key = primitives.argon2id(pass, salt)
            try {
                val ct = primitives.aes256GcmEncrypt(key, iv, AAD_VAULT, seed)
                fallbackSeedFile.writeBytes(byteArrayOf(FORMAT_ARGON2_GCM) + salt + iv + ct)
            } finally {
                Zeroize.wipe(key)
            }
        } else {
            fallbackSeedFile.writeBytes(byteArrayOf(FORMAT_PLAINTEXT) + seed)
        }
        restrictPermissions(fallbackSeedFile)
    }

    override fun loadCertificate(): ByteArray? =
        if (certFile.exists()) certFile.readBytes() else null

    override fun saveCertificate(certificateBytes: ByteArray) {
        certFile.writeBytes(certificateBytes)
        restrictPermissions(certFile)
    }

    override fun clear() {
        dpapiSeedFile.delete()
        fallbackSeedFile.delete()
        certFile.delete()
    }

    private fun restrictPermissions(file: File) {
        runCatching {
            val perms = setOf(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
            )
            Files.setPosixFilePermissions(file.toPath(), perms)
        }.onFailure {
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setExecutable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        }
    }

    companion object {
        private const val FORMAT_PLAINTEXT: Byte = 0x01
        private const val FORMAT_ARGON2_GCM: Byte = 0x02
        private const val SALT_LEN = 16
        private const val IV_LEN = 12
        private val AAD_VAULT = "ripple-desktop-vault-v1".encodeToByteArray()

        private fun isWindows(): Boolean =
            System.getProperty("os.name").orEmpty().lowercase().contains("win")

        fun defaultStorageDir(): File {
            val home = System.getProperty("user.home") ?: "."
            return File(home, ".ripple/security")
        }
    }
}
