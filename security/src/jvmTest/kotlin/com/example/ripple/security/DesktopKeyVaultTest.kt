package com.example.ripple.security

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class DesktopKeyVaultTest {

    @Test
    fun dpapiOrDefaultVaultRoundTrip() {
        val dir = Files.createTempDirectory("ripple_vault_dpapi").toFile()
        try {
            val vault = DesktopKeyVault(storageDir = dir)
            assertNull(vault.loadMasterSeed())

            val seed = ByteArray(32) { (it * 3 + 1).toByte() }
            val cert = byteArrayOf(1, 2, 3, 4, 5)
            vault.saveMasterSeed(seed)
            vault.saveCertificate(cert)

            assertContentEquals(seed, vault.loadMasterSeed())
            assertContentEquals(cert, vault.loadCertificate())

            vault.clear()
            assertNull(vault.loadMasterSeed())
            assertNull(vault.loadCertificate())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun fallbackPassphraseEncryptedVaultRoundTrip() {
        val dir = Files.createTempDirectory("ripple_vault_argon2").toFile()
        try {
            val vault = DesktopKeyVault(
                storageDir = dir,
                passphrase = "correct-horse-battery-staple".toCharArray(),
                useDpapiWhenAvailable = false,
            )
            val seed = ByteArray(32) { (it + 0x20).toByte() }
            vault.saveMasterSeed(seed)
            assertContentEquals(seed, vault.loadMasterSeed())

            val wrongPassVault = DesktopKeyVault(
                storageDir = dir,
                passphrase = "wrong-passphrase".toCharArray(),
                useDpapiWhenAvailable = false,
            )
            assertFailsWith<IllegalStateException> {
                wrongPassVault.loadMasterSeed()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unreadableSeedIsNeverOverwritten() {
        val dir = Files.createTempDirectory("ripple_vault_corrupt").toFile()
        try {
            val seedFile = java.io.File(dir, "master_seed.key")
            val corruptedBytes = byteArrayOf(0x01, 0x02, 0x03) // truncated/corrupted
            seedFile.writeBytes(corruptedBytes)

            val vault = DesktopKeyVault(storageDir = dir, useDpapiWhenAvailable = false)
            assertFailsWith<IllegalStateException> {
                RippleCryptoImpl(keyVault = vault, backendKeyRing = BackendKeyRing.EMPTY)
            }
            // Corrupted file must still be untouched on disk
            assertContentEquals(corruptedBytes, seedFile.readBytes())
        } finally {
            dir.deleteRecursively()
        }
    }
}
