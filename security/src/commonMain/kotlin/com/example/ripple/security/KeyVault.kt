package com.example.ripple.security

/**
 * Platform-specific persistent storage for the long-term master seed and IdentityCertificate.
 * Active session keys are NEVER persisted here.
 */
interface KeyVault {
    fun loadMasterSeed(): ByteArray?

    fun saveMasterSeed(seed: ByteArray)

    fun loadCertificate(): ByteArray?

    fun saveCertificate(certificateBytes: ByteArray)

    fun clear()
}

/**
 * Ephemeral in-memory [KeyVault] for tests.
 */
class InMemoryKeyVault : KeyVault {
    private var masterSeed: ByteArray? = null
    private var certificate: ByteArray? = null

    override fun loadMasterSeed(): ByteArray? = masterSeed?.copyOf()

    override fun saveMasterSeed(seed: ByteArray) {
        require(seed.size == 32) { "Master seed must be 32 bytes" }
        Zeroize.wipe(masterSeed)
        masterSeed = seed.copyOf()
    }

    override fun loadCertificate(): ByteArray? = certificate?.copyOf()

    override fun saveCertificate(certificateBytes: ByteArray) {
        certificate = certificateBytes.copyOf()
    }

    override fun clear() {
        Zeroize.wipe(masterSeed, certificate)
        masterSeed = null
        certificate = null
    }
}
