package com.example.ripple.security

import com.example.ripple.shared.EnrollmentProof
import com.example.ripple.shared.PublicKeyBundle

/**
 * Test-only Ripple backend signer. Never shipped in production app builds.
 */
internal class TestBackendSigner(
    val keyId: Int = 1,
    private val primitives: CryptoPrimitives = defaultCryptoPrimitives(),
) {
    private val backendSignPriv: ByteArray = primitives.randomBytes(32)
    val backendSignPub: ByteArray = primitives.ed25519PublicFromPrivate(backendSignPriv)

    val keyRing: BackendKeyRing = BackendKeyRing(mapOf(keyId to backendSignPub))

    fun verifyAndIssueCertificate(
        userId: String,
        keys: PublicKeyBundle,
        challenge: ByteArray,
        serverX25519Priv: ByteArray,
        proof: EnrollmentProof,
        issuedAt: Long,
        expiresAt: Long = issuedAt + IdentityCertificate.DEFAULT_LIFETIME_SECONDS,
    ): ByteArray {
        val transcript = challenge + keys.ed25519Pub + keys.x25519Pub
        require(primitives.ed25519Verify(keys.ed25519Pub, transcript, proof.ed25519Signature)) {
            "Invalid Ed25519 PoP"
        }
        val ecdhSecret = primitives.x25519Ecdh(serverX25519Priv, keys.x25519Pub)
        val expectedMac = primitives.hmacSha256(ecdhSecret, transcript)
        require(expectedMac.contentEquals(proof.x25519Hmac)) {
            "Invalid X25519 PoP"
        }

        val unsigned = IdentityCertificate(
            version = IdentityCertificate.VERSION_1,
            backendKeyId = keyId,
            userId = userId,
            ed25519Pub = keys.ed25519Pub,
            x25519Pub = keys.x25519Pub,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            backendSignature = ByteArray(IdentityCertificate.SIGNATURE_LENGTH),
        )
        val body = unsigned.encodeBody()
        val sig = primitives.ed25519Sign(backendSignPriv, IdentityCertificate.SIGNATURE_CONTEXT + body)
        return IdentityCertificate(
            version = IdentityCertificate.VERSION_1,
            backendKeyId = keyId,
            userId = userId,
            ed25519Pub = keys.ed25519Pub,
            x25519Pub = keys.x25519Pub,
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            backendSignature = sig,
        ).encode()
    }
}
