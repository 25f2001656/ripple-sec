package com.example.ripple.security

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class IdentityCertificateTest {

    @Test
    fun enrollmentProofAndCertificateRoundTrip() {
        val primitives = defaultCryptoPrimitives()
        val backend = TestBackendSigner(keyId = 42, primitives = primitives)
        var nowSec = 1_700_000_000L

        val crypto = RippleCryptoImpl(
            keyVault = InMemoryKeyVault(),
            backendKeyRing = backend.keyRing,
            primitives = primitives,
            epochSecondsProvider = { nowSec },
        )

        val keys = crypto.getPublicKeys()
        val serverXPriv = primitives.randomBytes(32)
        val serverXPub = primitives.x25519PublicFromPrivate(serverXPriv)
        val challenge = primitives.randomBytes(32)

        val proof = crypto.createEnrollmentProof(challenge, serverXPub)
        val certBytes = backend.verifyAndIssueCertificate(
            userId = "alice@example.com",
            keys = keys,
            challenge = challenge,
            serverX25519Priv = serverXPriv,
            proof = proof,
            issuedAt = nowSec,
        )

        val enrolledPeerId = crypto.enrollIdentity(certBytes)
        assertEquals(keys.peerId, enrolledPeerId)

        val decoded = IdentityCertificate.decode(certBytes)
        assertEquals(42, decoded.backendKeyId)
        assertEquals("alice@example.com", decoded.userId)
        assertContentEquals(keys.ed25519Pub, decoded.ed25519Pub)
        assertContentEquals(keys.x25519Pub, decoded.x25519Pub)
    }

    @Test
    fun clockSkewAllowanceAndExpiry() {
        val primitives = defaultCryptoPrimitives()
        val backend = TestBackendSigner(keyId = 1, primitives = primitives)
        val issuedAt = 1_700_000_000L
        val expiresAt = issuedAt + 3600L

        val seed = primitives.randomBytes(32)
        val keys = IdentityKeyPair.deriveFromMasterSeed(primitives, seed)
        val serverXPriv = primitives.randomBytes(32)
        val serverXPub = primitives.x25519PublicFromPrivate(serverXPriv)
        val challenge = primitives.randomBytes(16)
        val proof = keys.createEnrollmentProof(primitives, challenge, serverXPub)
        val certBytes = backend.verifyAndIssueCertificate(
            userId = "bob",
            keys = keys.toPublicKeyBundle(),
            challenge = challenge,
            serverX25519Priv = serverXPriv,
            proof = proof,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
        )
        val cert = IdentityCertificate.decode(certBytes)

        // Within 300s skew before issuedAt and after expiresAt
        cert.verify(primitives, backend.keyRing, issuedAt - 300L)
        cert.verify(primitives, backend.keyRing, expiresAt + 300L)

        // Outside 300s skew
        assertFailsWith<CertificateVerificationException> {
            cert.verify(primitives, backend.keyRing, issuedAt - 301L)
        }
        assertFailsWith<CertificateVerificationException> {
            cert.verify(primitives, backend.keyRing, expiresAt + 301L)
        }
    }

    @Test
    fun rejectsUnknownKeyIdAndTamperedCert() {
        val primitives = defaultCryptoPrimitives()
        val backend = TestBackendSigner(keyId = 7, primitives = primitives)
        val nowSec = 1_700_000_000L
        val crypto = RippleCryptoImpl(
            keyVault = InMemoryKeyVault(),
            backendKeyRing = backend.keyRing,
            primitives = primitives,
            epochSecondsProvider = { nowSec },
        )
        val serverXPriv = primitives.randomBytes(32)
        val serverXPub = primitives.x25519PublicFromPrivate(serverXPriv)
        val challenge = primitives.randomBytes(16)
        val proof = crypto.createEnrollmentProof(challenge, serverXPub)
        val certBytes = backend.verifyAndIssueCertificate(
            userId = "carol",
            keys = crypto.getPublicKeys(),
            challenge = challenge,
            serverX25519Priv = serverXPriv,
            proof = proof,
            issuedAt = nowSec,
        )

        // Tamper signature byte
        val tampered = certBytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 0xFF).toByte() }
        assertFailsWith<CertificateVerificationException> {
            crypto.enrollIdentity(tampered)
        }

        // Unknown key ring
        val otherCrypto = RippleCryptoImpl(
            keyVault = InMemoryKeyVault(),
            backendKeyRing = BackendKeyRing.EMPTY,
            primitives = primitives,
            epochSecondsProvider = { nowSec },
        )
        assertFailsWith<CertificateVerificationException> {
            otherCrypto.enrollIdentity(certBytes)
        }
    }
}
