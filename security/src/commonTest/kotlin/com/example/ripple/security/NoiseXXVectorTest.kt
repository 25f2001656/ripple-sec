package com.example.ripple.security

import kotlin.test.Test
import kotlin.test.assertContentEquals

/**
 * Verifies [NoiseXXHandshake] against the published Noise_XX_25519_ChaChaPoly_SHA256
 * test vector from noise-c (cacophony.txt).
 */
class NoiseXXVectorTest {

    @Test
    fun matchesPublishedCacophonyVector() {
        val primitives = defaultCryptoPrimitives()

        val prologue = hexToBytes("4a6f686e2047616c74")
        val initStaticPriv = hexToBytes("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1")
        val initStaticPub = primitives.x25519PublicFromPrivate(initStaticPriv)
        val initEphPriv = hexToBytes("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a")

        val respStaticPriv = hexToBytes("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893")
        val respStaticPub = primitives.x25519PublicFromPrivate(respStaticPriv)
        val respEphPriv = hexToBytes("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b")

        val initiator = NoiseXXHandshake.initiator(
            primitives = primitives,
            localStaticPriv = initStaticPriv,
            localStaticPub = initStaticPub,
            prologue = prologue,
            ephemeralKeyGenerator = { initEphPriv },
        )
        val responder = NoiseXXHandshake.responder(
            primitives = primitives,
            localStaticPriv = respStaticPriv,
            localStaticPub = respStaticPub,
            prologue = prologue,
            ephemeralKeyGenerator = { respEphPriv },
        )

        // Message 1 (-> e)
        val payload1 = hexToBytes("4c756477696720766f6e204d69736573")
        val expectedMsg1 = hexToBytes("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573")
        val msg1 = initiator.writeMessage1(payload1)
        assertContentEquals(expectedMsg1, msg1)
        assertContentEquals(payload1, responder.readMessage1(msg1))

        // Message 2 (<- e, ee, s, es)
        val payload2 = hexToBytes("4d757272617920526f746862617264")
        val expectedMsg2 = hexToBytes("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884381cbad1f276e038c48378ffce2b65285e08d6b68aaa3629a5a8639392490e5b9bd5269c2f1e4f488ed8831161f19b7815528f8982ffe09be9b5c412f8a0db50f8814c7194e83f23dbd8d162c9326ad")
        val msg2 = responder.writeMessage2(payload2)
        assertContentEquals(expectedMsg2, msg2)
        assertContentEquals(payload2, initiator.readMessage2(msg2))

        // Message 3 (-> s, se)
        val payload3 = hexToBytes("462e20412e20486179656b")
        val expectedMsg3 = hexToBytes("c7195ffacac1307ff99046f219750fc47693e23c3cb08b89c2af808b444850a80ae475b9df0f169ae80a89be0865b57f58c9fea0d4ec82a286427402f113e4b6ae769a1d95941d49b25030")
        val (msg3, initSplit) = initiator.writeMessage3(payload3)
        assertContentEquals(expectedMsg3, msg3)
        val (readPayload3, respSplit) = responder.readMessage3(msg3)
        assertContentEquals(payload3, readPayload3)

        assertContentEquals(initSplit.handshakeHash, respSplit.handshakeHash)
        assertContentEquals(initSplit.initiatorToResponderKey, respSplit.initiatorToResponderKey)
        assertContentEquals(initSplit.responderToInitiatorKey, respSplit.responderToInitiatorKey)

        // Post-handshake transport messages (messages[3], messages[4], messages[5])
        // Message 4 (messages[3]): Responder -> Initiator (k2, nonce=0)
        val tPayload4 = hexToBytes("4361726c204d656e676572")
        val expectedT4 = hexToBytes("96763ed773f8e47bb3712f0e29b3060ffc956ffc146cee53d5e1df")
        val t4 = primitives.chacha20Poly1305Encrypt(
            respSplit.responderToInitiatorKey,
            NoiseXXHandshake.noiseNonce(0L),
            ByteArray(0),
            tPayload4,
        )
        assertContentEquals(expectedT4, t4)
        assertContentEquals(
            tPayload4,
            primitives.chacha20Poly1305Decrypt(
                initSplit.responderToInitiatorKey,
                NoiseXXHandshake.noiseNonce(0L),
                ByteArray(0),
                t4,
            ),
        )

        // Message 5 (messages[4]): Initiator -> Responder (k1, nonce=0)
        val tPayload5 = hexToBytes("4a65616e2d426170746973746520536179")
        val expectedT5 = hexToBytes("3e40f15f6f3a46ae446b253bf8b1d9ffb6ed9b174d272328ff91a7e2e5c79c07f5")
        val t5 = primitives.chacha20Poly1305Encrypt(
            initSplit.initiatorToResponderKey,
            NoiseXXHandshake.noiseNonce(0L),
            ByteArray(0),
            tPayload5,
        )
        assertContentEquals(expectedT5, t5)

        // Message 6 (messages[5]): Responder -> Initiator (k2, nonce=1)
        val tPayload6 = hexToBytes("457567656e2042f6686d20766f6e2042617765726b")
        val expectedT6 = hexToBytes("eb3f3515110702e047a6c9da4478b6ead94873c11c0f2d710ddb3f09fce024b3a58502ae3f")
        val t6 = primitives.chacha20Poly1305Encrypt(
            respSplit.responderToInitiatorKey,
            NoiseXXHandshake.noiseNonce(1L),
            ByteArray(0),
            tPayload6,
        )
        assertContentEquals(expectedT6, t6)
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
