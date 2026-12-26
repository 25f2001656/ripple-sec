package com.example.ripple.security

/**
 * Pure-Kotlin Noise_XX_25519_ChaChaPoly_SHA256 state machine.
 *
 * Pattern:
 *   -> e
 *   <- e, ee, s, es
 *   -> s, se
 */
internal class NoiseXXHandshake private constructor(
    private val primitives: CryptoPrimitives,
    val isInitiator: Boolean,
    private val localStaticPriv: ByteArray,
    private val localStaticPub: ByteArray,
    prologue: ByteArray,
    private val ephemeralKeyGenerator: () -> ByteArray = { primitives.randomBytes(32) },
) {
    private var h: ByteArray
    private var ck: ByteArray
    private var k: ByteArray? = null
    private var n: Long = 0L

    private var localEphemeralPriv: ByteArray? = null
    private var localEphemeralPub: ByteArray? = null
    private var remoteEphemeralPub: ByteArray? = null
    private var remoteStaticPub: ByteArray? = null

    private var step: Int = 0

    init {
        val nameBytes = PROTOCOL_NAME.encodeToByteArray()
        h = if (nameBytes.size <= 32) {
            ByteArray(32).also { nameBytes.copyInto(it) }
        } else {
            primitives.sha256(nameBytes)
        }
        ck = h.copyOf()
        mixHash(prologue)
    }

    fun writeMessage1(payload: ByteArray = ByteArray(0)): ByteArray {
        check(isInitiator && step == 0) { "Invalid state for writeMessage1 (initiator=$isInitiator, step=$step)" }
        val ePriv = ephemeralKeyGenerator()
        val ePub = primitives.x25519PublicFromPrivate(ePriv)
        localEphemeralPriv = ePriv
        localEphemeralPub = ePub
        mixHash(ePub)
        val encPayload = encryptAndHash(payload)
        step = 1
        return ePub + encPayload
    }

    fun readMessage1(message: ByteArray): ByteArray {
        check(!isInitiator && step == 0) { "Invalid state for readMessage1 (initiator=$isInitiator, step=$step)" }
        if (message.size < 32) throw NoiseException("Message 1 too short: ${message.size}")
        val re = message.copyOfRange(0, 32)
        remoteEphemeralPub = re
        mixHash(re)
        val encPayload = message.copyOfRange(32, message.size)
        val payload = decryptAndHash(encPayload)
        step = 1
        return payload
    }

    fun writeMessage2(payload: ByteArray = ByteArray(0)): ByteArray {
        check(!isInitiator && step == 1) { "Invalid state for writeMessage2 (initiator=$isInitiator, step=$step)" }
        val re = remoteEphemeralPub ?: error("Missing remote ephemeral")
        val ePriv = ephemeralKeyGenerator()
        val ePub = primitives.x25519PublicFromPrivate(ePriv)
        localEphemeralPriv = ePriv
        localEphemeralPub = ePub

        // e
        mixHash(ePub)
        // ee
        val ee = primitives.x25519Ecdh(ePriv, re)
        try {
            mixKey(ee)
        } finally {
            Zeroize.wipe(ee)
        }
        // s
        val encS = encryptAndHash(localStaticPub)
        // es
        val es = primitives.x25519Ecdh(localStaticPriv, re)
        try {
            mixKey(es)
        } finally {
            Zeroize.wipe(es)
        }
        // payload
        val encPayload = encryptAndHash(payload)
        step = 2
        return ePub + encS + encPayload
    }

    fun readMessage2(message: ByteArray): ByteArray {
        check(isInitiator && step == 1) { "Invalid state for readMessage2 (initiator=$isInitiator, step=$step)" }
        val ePriv = localEphemeralPriv ?: error("Missing local ephemeral")
        // e (32) + encrypted s (32 + 16) + encrypted payload (>= 16)
        if (message.size < 32 + 48 + 16) {
            throw NoiseException("Message 2 too short: ${message.size}")
        }
        val re = message.copyOfRange(0, 32)
        remoteEphemeralPub = re
        // e
        mixHash(re)
        // ee
        val ee = primitives.x25519Ecdh(ePriv, re)
        try {
            mixKey(ee)
        } finally {
            Zeroize.wipe(ee)
        }
        // s
        val encS = message.copyOfRange(32, 80)
        val rs = decryptAndHash(encS)
        remoteStaticPub = rs
        // es
        val es = primitives.x25519Ecdh(ePriv, rs)
        try {
            mixKey(es)
        } finally {
            Zeroize.wipe(es)
        }
        // payload
        val encPayload = message.copyOfRange(80, message.size)
        val payload = decryptAndHash(encPayload)
        step = 2
        return payload
    }

    fun writeMessage3(payload: ByteArray = ByteArray(0)): Pair<ByteArray, NoiseSplitResult> {
        check(isInitiator && step == 2) { "Invalid state for writeMessage3 (initiator=$isInitiator, step=$step)" }
        val re = remoteEphemeralPub ?: error("Missing remote ephemeral")
        // s
        val encS = encryptAndHash(localStaticPub)
        // se
        val se = primitives.x25519Ecdh(localStaticPriv, re)
        try {
            mixKey(se)
        } finally {
            Zeroize.wipe(se)
        }
        // payload
        val encPayload = encryptAndHash(payload)
        step = 3
        val splitResult = split()
        destroyEphemerals()
        return (encS + encPayload) to splitResult
    }

    fun readMessage3(message: ByteArray): Pair<ByteArray, NoiseSplitResult> {
        check(!isInitiator && step == 2) { "Invalid state for readMessage3 (initiator=$isInitiator, step=$step)" }
        val ePriv = localEphemeralPriv ?: error("Missing local ephemeral")
        // encrypted s (32 + 16) + encrypted payload (>= 16)
        if (message.size < 48 + 16) {
            throw NoiseException("Message 3 too short: ${message.size}")
        }
        // s
        val encS = message.copyOfRange(0, 48)
        val rs = decryptAndHash(encS)
        remoteStaticPub = rs
        // se
        val se = primitives.x25519Ecdh(ePriv, rs)
        try {
            mixKey(se)
        } finally {
            Zeroize.wipe(se)
        }
        // payload
        val encPayload = message.copyOfRange(48, message.size)
        val payload = decryptAndHash(encPayload)
        step = 3
        val splitResult = split()
        destroyEphemerals()
        return payload to splitResult
    }

    fun remoteStaticPublicKey(): ByteArray? = remoteStaticPub?.copyOf()

    fun copy(): NoiseXXHandshake {
        val clone = NoiseXXHandshake(
            primitives = primitives,
            isInitiator = isInitiator,
            localStaticPriv = localStaticPriv,
            localStaticPub = localStaticPub,
            prologue = ByteArray(0),
            ephemeralKeyGenerator = ephemeralKeyGenerator,
        )
        clone.h = h.copyOf()
        clone.ck = ck.copyOf()
        clone.k = k?.copyOf()
        clone.n = n
        clone.localEphemeralPriv = localEphemeralPriv?.copyOf()
        clone.localEphemeralPub = localEphemeralPub?.copyOf()
        clone.remoteEphemeralPub = remoteEphemeralPub?.copyOf()
        clone.remoteStaticPub = remoteStaticPub?.copyOf()
        clone.step = step
        return clone
    }

    fun destroy() {
        destroyEphemerals()
        Zeroize.wipe(k, ck, h)
        k = null
    }

    private fun destroyEphemerals() {
        Zeroize.wipe(localEphemeralPriv)
        localEphemeralPriv = null
    }

    private fun mixHash(data: ByteArray) {
        h = primitives.sha256(h + data)
    }

    private fun mixKey(ikm: ByteArray) {
        val tempKey = primitives.hmacSha256(ck, ikm)
        val out1 = primitives.hmacSha256(tempKey, byteArrayOf(0x01))
        val out2 = primitives.hmacSha256(tempKey, out1 + byteArrayOf(0x02))
        Zeroize.wipe(tempKey, ck, k)
        ck = out1
        k = out2
        n = 0L
    }

    private fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val currentKey = k
        val ciphertext = if (currentKey != null) {
            val nonce = noiseNonce(n++)
            primitives.chacha20Poly1305Encrypt(currentKey, nonce, h, plaintext)
        } else {
            plaintext.copyOf()
        }
        mixHash(ciphertext)
        return ciphertext
    }

    private fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        val currentKey = k
        val plaintext = if (currentKey != null) {
            val nonce = noiseNonce(n++)
            primitives.chacha20Poly1305Decrypt(currentKey, nonce, h, ciphertext)
                ?: throw NoiseException("AEAD authentication failed during handshake")
        } else {
            ciphertext.copyOf()
        }
        mixHash(ciphertext)
        return plaintext
    }

    private fun split(): NoiseSplitResult {
        val tempKey = primitives.hmacSha256(ck, ByteArray(0))
        val k1 = primitives.hmacSha256(tempKey, byteArrayOf(0x01))
        val k2 = primitives.hmacSha256(tempKey, k1 + byteArrayOf(0x02))
        Zeroize.wipe(tempKey)
        return NoiseSplitResult(
            initiatorToResponderKey = k1,
            responderToInitiatorKey = k2,
            handshakeHash = h.copyOf(),
        )
    }

    companion object {
        const val PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256"

        fun initiator(
            primitives: CryptoPrimitives,
            localStaticPriv: ByteArray,
            localStaticPub: ByteArray,
            prologue: ByteArray = ByteArray(0),
            ephemeralKeyGenerator: () -> ByteArray = { primitives.randomBytes(32) },
        ): NoiseXXHandshake = NoiseXXHandshake(
            primitives = primitives,
            isInitiator = true,
            localStaticPriv = localStaticPriv,
            localStaticPub = localStaticPub,
            prologue = prologue,
            ephemeralKeyGenerator = ephemeralKeyGenerator,
        )

        fun responder(
            primitives: CryptoPrimitives,
            localStaticPriv: ByteArray,
            localStaticPub: ByteArray,
            prologue: ByteArray = ByteArray(0),
            ephemeralKeyGenerator: () -> ByteArray = { primitives.randomBytes(32) },
        ): NoiseXXHandshake = NoiseXXHandshake(
            primitives = primitives,
            isInitiator = false,
            localStaticPriv = localStaticPriv,
            localStaticPub = localStaticPub,
            prologue = prologue,
            ephemeralKeyGenerator = ephemeralKeyGenerator,
        )

        internal fun noiseNonce(counter: Long): ByteArray {
            val nonce = ByteArray(12)
            writeLongLE(nonce, 4, counter)
            return nonce
        }
    }
}

internal class NoiseSplitResult(
    val initiatorToResponderKey: ByteArray,
    val responderToInitiatorKey: ByteArray,
    val handshakeHash: ByteArray,
)

internal class NoiseException(message: String) : IllegalArgumentException(message)
