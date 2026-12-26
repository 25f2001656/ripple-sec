package com.example.ripple.security

import com.example.ripple.shared.HandshakeResult
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RippleCryptoConcurrencyTest {

    @Test
    fun concurrentEncryptDecryptAndTickMaintainUniqueCountersAndIntegrity() {
        val primitives = defaultCryptoPrimitives()
        val backend = TestBackendSigner(primitives = primitives)
        val nowSec = 1_700_000_000L

        fun newEnrolledNode(userId: String): RippleCryptoImpl {
            val crypto = RippleCryptoImpl(
                keyVault = InMemoryKeyVault(),
                backendKeyRing = backend.keyRing,
                primitives = primitives,
                epochSecondsProvider = { nowSec },
            )
            val sPriv = primitives.randomBytes(32)
            val sPub = primitives.x25519PublicFromPrivate(sPriv)
            val challenge = primitives.randomBytes(16)
            val proof = crypto.createEnrollmentProof(challenge, sPub)
            val cert = backend.verifyAndIssueCertificate(
                userId = userId,
                keys = crypto.getPublicKeys(),
                challenge = challenge,
                serverX25519Priv = sPriv,
                proof = proof,
                issuedAt = nowSec,
            )
            crypto.enrollIdentity(cert)
            return crypto
        }

        val alice = newEnrolledNode("alice")
        val bob = newEnrolledNode("bob")
        val aliceId = alice.getPublicKeys().peerId
        val bobId = bob.getPublicKeys().peerId

        val msg1 = alice.initiateHandshake(bobId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.processHandshake(aliceId, msg1)).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.processHandshake(bobId, msg2)).payload
        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.processHandshake(aliceId, msg3))
        assertIs<HandshakeResult.SessionReady>(alice.processHandshake(bobId, assertNotNull(bobReady.replyPayload)))

        val threads = 8
        val executor = Executors.newFixedThreadPool(threads + 1)
        val errors = Collections.synchronizedList(mutableListOf<Throwable>())
        val seenCounters = ConcurrentHashMap.newKeySet<Long>()
        val recoveredMessages = ConcurrentHashMap.newKeySet<String>()

        try {
            // 25 rounds * 32 messages/round = 800 concurrent encrypts & decrypts
            // (batch size 32 stays within the 64-packet sliding replay window under OS scheduling)
            for (round in 0 until 25) {
                val perThread = 4
                val encryptedBatch = Collections.synchronizedList(mutableListOf<ByteArray>())
                val encLatch = CountDownLatch(threads)

                for (t in 0 until threads) {
                    executor.submit {
                        try {
                            for (i in 0 until perThread) {
                                val text = "r$round-t$t-i$i"
                                val pkt = alice.encryptPacket(bobId, text.encodeToByteArray())
                                val counter = PacketFraming.decodeData(pkt)!!.counter
                                assertTrue(seenCounters.add(counter), "Duplicate counter $counter!")
                                encryptedBatch.add(pkt)
                            }
                        } catch (e: Throwable) {
                            errors.add(e)
                        } finally {
                            encLatch.countDown()
                        }
                    }
                }
                // Concurrent tick() while encrypting
                executor.submit {
                    try {
                        alice.tick()
                        bob.tick()
                    } catch (e: Throwable) {
                        errors.add(e)
                    }
                }
                assertTrue(encLatch.await(15, TimeUnit.SECONDS))

                val decLatch = CountDownLatch(threads)
                for (t in 0 until threads) {
                    executor.submit {
                        try {
                            val start = t * perThread
                            for (i in start until start + perThread) {
                                val plain = bob.decryptPacket(aliceId, encryptedBatch[i]).plaintext.decodeToString()
                                assertTrue(recoveredMessages.add(plain), "Duplicate decrypted message $plain")
                            }
                        } catch (e: Throwable) {
                            errors.add(e)
                        } finally {
                            decLatch.countDown()
                        }
                    }
                }
                assertTrue(decLatch.await(15, TimeUnit.SECONDS))
            }

            assertTrue(errors.isEmpty(), "Concurrent errors: $errors")
            assertEquals(800, seenCounters.size)
            assertEquals(800, recoveredMessages.size)
        } finally {
            executor.shutdownNow()
            alice.destroy()
            bob.destroy()
        }
    }
}
