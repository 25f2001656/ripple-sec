package com.example.ripple.security

import com.example.ripple.shared.HandshakeResult
import com.example.ripple.shared.PeerId
import com.example.ripple.shared.SessionRekeyRequiredException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RippleCryptoProtocolTest {

    private class TestNode(
        val userId: String,
        val backend: TestBackendSigner,
        val primitives: CryptoPrimitives = defaultCryptoPrimitives(),
        var epochSec: Long = 1_700_000_000L,
        var monoMs: Long = 1_000L,
        val vault: InMemoryKeyVault = InMemoryKeyVault(),
    ) {
        var crypto = createCrypto()

        fun createCrypto(): RippleCryptoImpl = RippleCryptoImpl(
            keyVault = vault,
            backendKeyRing = backend.keyRing,
            primitives = primitives,
            epochSecondsProvider = { epochSec },
            monotonicMillisProvider = { monoMs },
        )

        val peerId: PeerId get() = crypto.getPublicKeys().peerId

        fun enroll() {
            val serverXPriv = primitives.randomBytes(32)
            val serverXPub = primitives.x25519PublicFromPrivate(serverXPriv)
            val challenge = primitives.randomBytes(16)
            val proof = crypto.createEnrollmentProof(challenge, serverXPub)
            val cert = backend.verifyAndIssueCertificate(
                userId = userId,
                keys = crypto.getPublicKeys(),
                challenge = challenge,
                serverX25519Priv = serverXPriv,
                proof = proof,
                issuedAt = epochSec,
            )
            crypto.enrollIdentity(cert)
        }

        fun restartNode() {
            crypto.destroy()
            crypto = createCrypto()
        }
    }

    private fun setupPair(): Triple<TestBackendSigner, TestNode, TestNode> {
        val backend = TestBackendSigner()
        val alice = TestNode("alice", backend).apply { enroll() }
        val bob = TestNode("bob", backend).apply { enroll() }
        return Triple(backend, alice, bob)
    }

    private fun completeHandshake(alice: TestNode, bob: TestNode) {
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload
        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, msg3))
        assertEquals("alice", bobReady.userId)
        val ack = assertNotNull(bobReady.replyPayload)
        val aliceReady = assertIs<HandshakeResult.SessionReady>(alice.crypto.processHandshake(bob.peerId, ack))
        assertEquals("bob", aliceReady.userId)
        assertContentEquals(bobReady.sessionId, aliceReady.sessionId)
    }

    @Test
    fun lostMessage3IsRetriedByTickAndCompletes() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload
        val lostMsg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload

        // Before 3s retry interval, tick returns nothing
        alice.monoMs += 1_000L
        assertTrue(alice.crypto.tick().isEmpty())

        // At +3s, tick returns Message 3 for retry
        alice.monoMs += 2_000L
        val retries = alice.crypto.tick()
        assertEquals(1, retries.size)
        assertEquals(bob.peerId, retries[0].peerId)
        assertContentEquals(lostMsg3, retries[0].payload)

        // Deliver retried Msg 3 to Bob -> Bob completes and returns Ack
        val bobReady = assertIs<HandshakeResult.SessionReady>(
            bob.crypto.processHandshake(alice.peerId, retries[0].payload)
        )
        val ack = assertNotNull(bobReady.replyPayload)
        val aliceReady = assertIs<HandshakeResult.SessionReady>(
            alice.crypto.processHandshake(bob.peerId, ack)
        )
        assertEquals("bob", aliceReady.userId)

        // No more retries after Ack
        alice.monoMs += 5_000L
        assertTrue(alice.crypto.tick().isEmpty())
    }

    @Test
    fun lostAckDuplicateMsg3ReturnsCachedAckWithoutReset() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload

        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, msg3))
        val originalAck = assertNotNull(bobReady.replyPayload)

        // Suppose Ack was lost and Bob already sent a data packet (counter 1)
        val bobData1 = bob.crypto.encryptPacket(alice.peerId, "first".encodeToByteArray())

        // Alice retries Msg 3 -> Bob returns the EXACT same cached Ack, and does NOT reset his txCounter!
        alice.monoMs += 3_000L
        val retriedMsg3 = alice.crypto.tick().single().payload
        val dupResult = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, retriedMsg3))
        assertContentEquals(originalAck, dupResult.payload)

        // Next data packet from Bob uses counter 2 (not reset to 1)
        val bobData2 = bob.crypto.encryptPacket(alice.peerId, "second".encodeToByteArray())
        val frame2 = PacketFraming.decodeData(bobData2)!!
        assertEquals(2L, frame2.counter)

        // Alice processes cached Ack, then decrypts both messages
        assertIs<HandshakeResult.SessionReady>(alice.crypto.processHandshake(bob.peerId, dupResult.payload))
        assertEquals("first", alice.crypto.decryptPacket(bob.peerId, bobData1).plaintext.decodeToString())
        assertEquals("second", alice.crypto.decryptPacket(bob.peerId, bobData2).plaintext.decodeToString())
    }

    @Test
    fun dataArrivingBeforeAckPromotesPendingSessionAndStopsRetries() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload

        // Bob finishes Msg 3, Ack is lost, Bob immediately sends data
        assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, msg3))
        val bobData = bob.crypto.encryptPacket(alice.peerId, "hello before ack".encodeToByteArray())

        // Alice decrypts data while still AWAITING_ACK -> promotes session & stops retries
        val decrypted = alice.crypto.decryptPacket(bob.peerId, bobData)
        assertEquals("hello before ack", decrypted.plaintext.decodeToString())
        assertNotNull(decrypted.promotedSession)
        assertEquals("bob", decrypted.promotedSession!!.userId)

        alice.monoMs += 5_000L
        assertTrue(alice.crypto.tick().isEmpty())
    }

    @Test
    fun nonceUniquenessAckAtZeroResponderDataAtOneInitiatorMarksZeroSeen() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload
        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, msg3))
        val ack = assertNotNull(bobReady.replyPayload)
        val ackFrame = PacketFraming.decodeAck(ack)!!
        assertEquals(0L, ackFrame.counter)

        assertIs<HandshakeResult.SessionReady>(alice.crypto.processHandshake(bob.peerId, ack))

        // Responder's first data packet MUST use counter 1
        val d1 = bob.crypto.encryptPacket(alice.peerId, "msg1".encodeToByteArray())
        val f1 = PacketFraming.decodeData(d1)!!
        assertEquals(1L, f1.counter)
        assertEquals("msg1", alice.crypto.decryptPacket(bob.peerId, d1).plaintext.decodeToString())

        // Initiator's first data packet uses counter 0 (under k1, separate key)
        val a1 = alice.crypto.encryptPacket(bob.peerId, "alice1".encodeToByteArray())
        val fa1 = PacketFraming.decodeData(a1)!!
        assertEquals(0L, fa1.counter)
        assertEquals("alice1", bob.crypto.decryptPacket(alice.peerId, a1).plaintext.decodeToString())

        // Forged data packet at counter 0 from Bob to Alice must fail (0 already marked seen + auth)
        val forgedZero = PacketFraming.encodeData(bobReady.sessionId, 0L, ByteArray(16))
        assertFailsWith<IllegalArgumentException> {
            alice.crypto.decryptPacket(bob.peerId, forgedZero)
        }
    }

    @Test
    fun duplicatesReorderingAndReplayProtection() {
        val (_, alice, bob) = setupPair()
        completeHandshake(alice, bob)

        val p0 = alice.crypto.encryptPacket(bob.peerId, "p0".encodeToByteArray())
        val p1 = alice.crypto.encryptPacket(bob.peerId, "p1".encodeToByteArray())
        val p2 = alice.crypto.encryptPacket(bob.peerId, "p2".encodeToByteArray())

        // Out of order: p2 then p0 then p1
        assertEquals("p2", bob.crypto.decryptPacket(alice.peerId, p2).plaintext.decodeToString())
        assertEquals("p0", bob.crypto.decryptPacket(alice.peerId, p0).plaintext.decodeToString())
        assertEquals("p1", bob.crypto.decryptPacket(alice.peerId, p1).plaintext.decodeToString())

        // Duplicate p1 rejected
        assertFailsWith<IllegalArgumentException> {
            bob.crypto.decryptPacket(alice.peerId, p1)
        }

        // Advance beyond 64-packet window and verify old packet is rejected
        for (i in 0 until 70) {
            val pkt = alice.crypto.encryptPacket(bob.peerId, "w$i".encodeToByteArray())
            bob.crypto.decryptPacket(alice.peerId, pkt)
        }
        // Forged high-counter packet must NOT advance window
        val forgedHigh = PacketFraming.encodeData(
            PacketFraming.decodeData(p0)!!.sessionId,
            99999L,
            ByteArray(20),
        )
        assertFailsWith<IllegalArgumentException> {
            bob.crypto.decryptPacket(alice.peerId, forgedHigh)
        }
        // Legitimate next packet still succeeds
        val next = alice.crypto.encryptPacket(bob.peerId, "still-works".encodeToByteArray())
        assertEquals("still-works", bob.crypto.decryptPacket(alice.peerId, next).plaintext.decodeToString())
    }

    @Test
    fun peerRestartSafeSessionReplacementAndReplayedMsg1() {
        val (_, alice, bob) = setupPair()
        completeHandshake(alice, bob)

        // Old session works
        val oldPkt = alice.crypto.encryptPacket(bob.peerId, "old".encodeToByteArray())
        assertEquals("old", bob.crypto.decryptPacket(alice.peerId, oldPkt).plaintext.decodeToString())

        // Replayed/rogue Msg 1 does NOT tear down active session
        val rogueMsg1 = PacketFraming.encodeHandshake(
            ProtocolConstants.MSG_HANDSHAKE_1,
            byteArrayOf(1, 2, 3, 4),
            ByteArray(32) { 0x5A },
        )
        assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, rogueMsg1))
        val oldPkt2 = alice.crypto.encryptPacket(bob.peerId, "still-alive".encodeToByteArray())
        assertEquals("still-alive", bob.crypto.decryptPacket(alice.peerId, oldPkt2).plaintext.decodeToString())

        // Now Alice genuinely restarts (loses RAM session, keeps vault) and initiates a new handshake
        alice.restartNode()
        val newMsg1 = alice.crypto.initiateHandshake(bob.peerId)
        val newMsg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, newMsg1)).payload
        val newMsg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, newMsg2)).payload
        val bobNewReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, newMsg3))
        val newAck = assertNotNull(bobNewReady.replyPayload)
        assertIs<HandshakeResult.SessionReady>(alice.crypto.processHandshake(bob.peerId, newAck))

        // New session works, old session packets are rejected by Bob
        val newPkt = alice.crypto.encryptPacket(bob.peerId, "after-restart".encodeToByteArray())
        assertEquals("after-restart", bob.crypto.decryptPacket(alice.peerId, newPkt).plaintext.decodeToString())
        assertFailsWith<IllegalArgumentException> {
            bob.crypto.decryptPacket(alice.peerId, oldPkt)
        }
    }

    @Test
    fun simultaneousHandshakeGlareUsesUnsignedPeerIdComparison() {
        val backend = TestBackendSigner()
        // Find two nodes where one has high MSB (e.g. >= 0x80) and one has low MSB (< 0x80)
        // so signed vs unsigned comparison would differ!
        var lowNode: TestNode? = null
        var highNode: TestNode? = null
        while (lowNode == null || highNode == null) {
            val candidate = TestNode("peer", backend)
            val firstByte = candidate.peerId.bytes[0].toInt() and 0xFF
            if (firstByte < 0x80 && lowNode == null) {
                lowNode = candidate.apply { enroll() }
            } else if (firstByte >= 0x80 && highNode == null) {
                highNode = candidate.apply { enroll() }
            } else {
                candidate.crypto.destroy()
            }
        }

        // Verify unsigned: lowNode < highNode
        assertTrue(lowNode.peerId < highNode.peerId)

        // Both initiate simultaneously
        val lowMsg1 = lowNode.crypto.initiateHandshake(highNode.peerId)
        val highMsg1 = highNode.crypto.initiateHandshake(lowNode.peerId)

        // lowNode (lower PeerId) stays Initiator and ignores highMsg1
        assertIs<HandshakeResult.Ignored>(lowNode.crypto.processHandshake(highNode.peerId, highMsg1))

        // highNode (higher PeerId) drops its Initiator state and responds to lowMsg1 as Responder
        val msg2 = assertIs<HandshakeResult.Outbound>(
            highNode.crypto.processHandshake(lowNode.peerId, lowMsg1)
        ).payload
        val msg3 = assertIs<HandshakeResult.Outbound>(
            lowNode.crypto.processHandshake(highNode.peerId, msg2)
        ).payload
        val highReady = assertIs<HandshakeResult.SessionReady>(
            highNode.crypto.processHandshake(lowNode.peerId, msg3)
        )
        val ack = assertNotNull(highReady.replyPayload)
        val lowReady = assertIs<HandshakeResult.SessionReady>(
            lowNode.crypto.processHandshake(highNode.peerId, ack)
        )
        assertNull(lowReady.replyPayload)
    }

    @Test
    fun invalidHandshakePacketsIgnoredUntilTimeoutAndRekeyLimitEnforced() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val msg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload

        // Wrong AttemptID / tampered Msg 2 is ignored without killing valid attempt
        val wrongAttempt = msg2.copyOf().also { it[1] = (it[1].toInt() xor 0xFF).toByte() }
        assertIs<HandshakeResult.Ignored>(alice.crypto.processHandshake(bob.peerId, wrongAttempt))

        // Valid Msg 2 still succeeds!
        val msg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, msg2)).payload
        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, msg3))
        assertIs<HandshakeResult.SessionReady>(
            alice.crypto.processHandshake(bob.peerId, bobReady.replyPayload!!)
        )

        // Tampered data packet rejected
        val validData = alice.crypto.encryptPacket(bob.peerId, "secret".encodeToByteArray())
        val tamperedData = validData.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 0x01).toByte() }
        assertFailsWith<IllegalArgumentException> {
            bob.crypto.decryptPacket(alice.peerId, tamperedData)
        }

        // 24-hour re-key limit throws SessionRekeyRequiredException
        alice.monoMs += ProtocolConstants.MAX_SESSION_LIFETIME_MS
        assertFailsWith<SessionRekeyRequiredException> {
            alice.crypto.encryptPacket(bob.peerId, "expired".encodeToByteArray())
        }
    }

    @Test
    fun corruptedMsg2AndMsg3DoNotDamageHandshakeState() {
        val (_, alice, bob) = setupPair()
        val msg1 = alice.crypto.initiateHandshake(bob.peerId)
        val validMsg2 = assertIs<HandshakeResult.Outbound>(bob.crypto.processHandshake(alice.peerId, msg1)).payload

        // Corrupt Msg 2 payload/tag while keeping valid MessageType and AttemptID
        val corruptedMsg2 = validMsg2.copyOf().also {
            it[it.lastIndex] = (it.last().toInt() xor 0xFF).toByte()
        }
        assertIs<HandshakeResult.Ignored>(alice.crypto.processHandshake(bob.peerId, corruptedMsg2))

        // Valid Msg 2 must STILL succeed on the same attempt
        val validMsg3 = assertIs<HandshakeResult.Outbound>(alice.crypto.processHandshake(bob.peerId, validMsg2)).payload

        // Corrupt Msg 3 payload/tag while keeping valid MessageType and AttemptID
        val corruptedMsg3 = validMsg3.copyOf().also {
            it[it.lastIndex] = (it.last().toInt() xor 0xFF).toByte()
        }
        assertIs<HandshakeResult.Ignored>(bob.crypto.processHandshake(alice.peerId, corruptedMsg3))

        // Valid Msg 3 must STILL succeed on Bob
        val bobReady = assertIs<HandshakeResult.SessionReady>(bob.crypto.processHandshake(alice.peerId, validMsg3))
        assertIs<HandshakeResult.SessionReady>(
            alice.crypto.processHandshake(bob.peerId, assertNotNull(bobReady.replyPayload))
        )
    }

    @Test
    fun invalidPersistedCertificateIsNotLoadedOnRestart() {
        val backend = TestBackendSigner()
        val alice = TestNode("alice", backend).apply { enroll() }
        val bob = TestNode("bob", backend).apply { enroll() }

        // Advance clock past 30-day cert expiry + 300s skew, then restart Alice
        alice.epochSec += IdentityCertificate.DEFAULT_LIFETIME_SECONDS + 400L
        alice.restartNode()

        // Alice's persisted cert is expired, so she must NOT be able to initiate handshakes
        assertFailsWith<IllegalStateException> {
            alice.crypto.initiateHandshake(bob.peerId)
        }
    }
}
