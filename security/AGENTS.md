# Ripple — Identity & Security 

## Scope: End-to-End Encryption Across Mesh Hops
Ripple encrypts messages **end-to-end (E2E)** between the origin and destination `PeerID` across single or multi-hop mesh relays. Intermediate relay nodes forward encrypted handshake and data packets without access to session keys or plaintext.

---

## 1. Cryptographic Identity & Backend-Signed Auth Binding
### Deliverables
- Local identity keypair generator (`Ed25519` for signing, `X25519` for key agreement).
- Enrollment proof-of-possession generator for both private keys.
- Backend-signed `IdentityCertificate` binary serializer, deserializer, and offline verifier.
- Pinned Ripple backend public key ring (keyed by `backendKeyId`) bundled in app/desktop builds.

### Architecture & Dependencies
- Protocol state machines, `IdentityCertificate` binary codec, replay window, and `RippleCrypto` coordination live in `:security` `commonMain` behind an internal `CryptoPrimitives` interface.
- **BouncyCastle** (`bcprov-jdk18on`) implementations of `Ed25519`, `X25519`, `ChaCha20-Poly1305`, `HKDF-SHA256`, `HMAC-SHA256`, `SHA-256`, and `Argon2id` live strictly in JVM/Android source sets (`jvmAndAndroidMain` / `androidMain` / `jvmMain`), **never** in `commonMain`.

### Implementation
- On first launch, generate a 256-bit master seed using a platform CSPRNG (`SecureRandom` on Android / JVM).
- Derive the static `Ed25519` signing keypair and `X25519` static keypair from the master seed using `HKDF-SHA256` with distinct domain-separation info strings (`ripple-sign-v1`, `ripple-dh-v1`).
- Compute a 16-byte `PeerID` as `SHA-256(Ed25519_Pub)[0..15]`.
- **Online Enrollment (after Google Auth):**
  1. App UI sends the verified Google ID token to the Ripple backend and receives a one-time `challenge` nonce plus an ephemeral `Backend_X25519_Pub`.
  2. The device proves possession of **both** private keys over `transcript = challenge || Ed25519_Pub || X25519_Pub`:
     - `Ed25519` signature of `transcript` using `Ed25519_Priv`.
     - `HMAC-SHA256(ECDH(X25519_Priv, Backend_X25519_Pub), transcript)`.
  3. The backend verifies the Google token and both proofs, then returns a signed `IdentityCertificate` with binary wire layout:
     - `version`: `1 byte` (`0x01`)
     - `backendKeyId`: `4 bytes` (identifies the pinned backend signing key)
     - `userIdLength`: `2 bytes` (`uint16` big-endian, max 256 bytes) + `userId` (UTF-8 bytes)
     - `ed25519Pub`: `32 bytes`
     - `x25519Pub`: `32 bytes`
     - `issuedAt`: `8 bytes` (`int64` big-endian, Unix epoch seconds)
     - `expiresAt`: `8 bytes` (`int64` big-endian, Unix epoch seconds)
     - `backendSignature`: `64 bytes` (`Ed25519` signature over `"ripple-cert-v1\u0000" || certBody`, where `certBody` is all preceding fields starting at `version`)
- **Certificate Lifetime & Renewal:** Certificates are valid for **30 days** (`expiresAt = issuedAt + 30d`). App UI proactively renews silently whenever online and within **7 days** of expiry.
- **Offline Verification:** Peers look up `backendKeyId` in the pinned backend key ring, verify `backendSignature` over `"ripple-cert-v1\u0000" || certBody`, validate `expiresAt > issuedAt` and `expiresAt - issuedAt <= 31 days`, and reject certificates outside a **±300 second (5-minute) clock-skew allowance** (`now + 300 < issuedAt` or `now - 300 > expiresAt`).

---

## 2. Secure Key Storage
### Deliverables
- Platform-specific `KeyVault` interface for Android and KMP Desktop.
- Key-wrapping utility for persisting the master seed and `IdentityCertificate`.
- Best-effort in-memory key zeroization helper.

### Implementation
- **Android:** Generate a non-exportable `AES-256-GCM` wrapping key in Android Keystore, explicitly requesting StrongBox with automatic fallback to TEE/software Keystore depending on device support. Encrypt the 256-bit master seed with this wrapping key and store ciphertext + IV in app-private storage.
- **KMP Desktop (AI/Web Search Node):** Store the master seed in the OS keyring/keystore (macOS Keychain, Windows DPAPI/Credential Manager, Linux Secret Service). If no OS keyring is available in a headless CLI environment, fall back to a local key file restricted to `0600` file permissions (unencrypted on disk unless the user supplies a passphrase, in which case encrypt with `AES-256-GCM` using an `Argon2id`-derived key).
  - *Current status:* Windows DPAPI (`Crypt32Util`) and the `0600` file / `Argon2id` + `AES-256-GCM` fallback are implemented in `DesktopKeyVault`. Native **macOS Keychain** and **Linux Secret Service** keyring backends are not yet implemented (those platforms currently use the `0600` / `Argon2id` + `AES-256-GCM` file fallback).
- Keep active session keys in volatile RAM only (never persisted to disk) and overwrite key `ByteArray`s with zeros on session teardown (best-effort on JVM/Android).

---

## 3. Offline Shared Key Agreement (End-to-End Noise_XX Handshake)
### Deliverables
- `Noise_XX_25519_ChaChaPoly_SHA256` state machine operating over raw byte arrays, verified against published Noise test vectors.
- Handshake payload encoder/decoder carrying the `IdentityCertificate`, 4-byte `AttemptID`, and Message 3 acknowledgement.
- Ephemeral key lifecycle manager, timeout/retry handler, safe session replacement, and glare tie-breaker.
- Automated tests covering lost Message 3, lost Ack, duplicate Message 3 / data packets, and nonce uniqueness.

### Implementation
- Execute a 3-message **Noise_XX** handshake end-to-end between Initiator and Responder (relayed transparently by the Mesh layer) using `X25519` ephemeral and static keys, with `ProtocolVersion` (`0x01`) bound into the **Noise prologue**.
- Each handshake attempt is tagged with a random **4-byte `AttemptID`** generated by the Initiator in `initiateHandshake` and echoed in all handshake frames (`Msg 1`, `Msg 2`, `Msg 3`, `Msg 3 Ack`):
  - Handshake Msg 1/2/3 frame: `[MessageType (1 byte) | AttemptID (4 bytes) | NoisePayload...]`
- In the encrypted Noise handshake payloads (Message 2 from Responder, Message 3 from Initiator), carry the backend-signed `IdentityCertificate`. (No separate `Ed25519` signature over `X25519_Pub` is needed because the backend already signs `X25519_Pub` inside the certificate.)
- **Mandatory Identity Checks:** Verify the certificate's `backendKeyId`, signature, and validity window. **Abort unless the Noise static key equals the certificate's `X25519_Pub`, and the `PeerID` derived from the certificate's `Ed25519_Pub` equals the expected peer.** Reject self-handshakes (`ourPeerId == theirPeerId`).
- Immediately delete ephemeral `X25519` private keys once the handshake completes.
- Call Noise's built-in `Split()` function to produce two independent 256-bit directional transport keys (`k1`, `k2`): Initiator uses `(tx = k1, rx = k2)` and Responder uses `(tx = k2, rx = k1)`. Derive an 8-byte `SessionID` deterministically from the final handshake hash `h` (`HKDF-SHA256(ikm = h, info = "ripple-session-id-v1")[0..7]`).
- **Message 3 Acknowledgement, Caching & Retry:**
  - Ack frame layout (`37 bytes`): `[MessageType = 0x04 (1 byte) | AttemptID (4 bytes) | SessionID (8 bytes) | Counter = 0 (8 bytes, LE) | Poly1305 Tag (16 bytes)]` — an empty ciphertext authenticated with `ChaCha20-Poly1305` under `k2` at nonce counter `0`, with AAD `SenderPeerID || ReceiverPeerID || ProtocolVersion || MessageType || AttemptID || SessionID`.
  - **Nonce Uniqueness:** Ack uses counter `0` under `k2`. Responder data packets under `k2` start at counter `1`, and the Initiator marks counter `0` as **seen** in its `rxWindow` upon session activation.
  - **Duplicate Message 3:** Responder caches the serialized Ack for the `AttemptID`. If a duplicate Message 3 arrives with the same `AttemptID`, Responder returns **only the same cached Ack** (`Outbound(cachedAck)`) with **no state reset** (never re-running `Split()` or resetting counters).
  - **Initiator Retry (`tick()`):** Until the Initiator receives Message 3 Ack (or valid new-session data under `k2`), it retains the encrypted Message 3 bytes. `RippleCrypto` owns retry and timeout timers via `tick(): List<PendingTransmission>`, which Mesh calls regularly to retrieve packets due for resend (every **3 seconds**) and expire attempts past the **15-second** handshake timeout.
- **Safe Session Replacement (Peer Restart):**
  - If a peer restarts and initiates a fresh `Noise_XX` handshake while an active session already exists for that `PeerID`, neither side drops the existing session on Message 1 (prevents unauthenticated DoS). Both sides run the new handshake in a pending slot:
    - **Responder** replaces the old session atomically (zeroizing old keys and resetting counters) only after Message 3 succeeds, returning `SessionReady(..., replyPayload = ackBytes)`.
    - **Initiator** replaces the old session atomically only after receiving the valid Message 3 Ack (via `processHandshake`) or valid new-session data under `k2` (via `decryptPacket`, which promotes the pending session, stops retries, and returns `SessionReady` alongside the plaintext).
- **Failure, Invalid Packets & Glare Handling:**
  - **New Message 1 & Pending Attempt Cap:** Do **not** reject a new Message 1 for having an unknown `AttemptID` (each new handshake attempt chooses a fresh random `AttemptID`). Cap pending handshake attempts per peer (e.g., max **3** concurrent pending attempts per peer) to bound memory.
  - **Ignore invalid handshake packets until timeout:** Any handshake packet with an unknown/mismatched `AttemptID` (for Msg 2/3/Ack), unexpected `MessageType`, or failed AEAD/certificate/identity check is **ignored** without tearing down the in-progress handshake attempt or any existing active session, allowing valid packets/retries to succeed until `tick()` expires the **15-second** timeout (at which point partial state is wiped).
  - If both peers initiate simultaneously (glare), resolve deterministically using **unsigned** byte-wise lexicographical comparison (`UByte`, `0..255`): the peer with the **lower `PeerID`** remains Initiator; the peer with the higher `PeerID` drops its outgoing handshake state and processes the incoming Message 1 as Responder.

---

## 4. Text Packet Encryption & Decryption
### Deliverables
- Authenticated encryption/decryption engine (`ChaCha20-Poly1305`) for UTF-8 text payloads.
- Compact binary packet framing encoder/decoder with `MessageType` and `SessionID`.

### Implementation
- Frame all crypto payloads with a 1-byte `MessageType` (`0x01` = Handshake Msg 1, `0x02` = Handshake Msg 2, `0x03` = Handshake Msg 3, `0x04` = Handshake Msg 3 Ack, `0x10` = Encrypted Data).
- Encrypt outgoing UTF-8 text bytes *before* handing them to the Mesh layer using `ChaCha20-Poly1305` (256-bit key, 96-bit nonce, 128-bit Poly1305 tag).
- Encode the 64-bit monotonic counter in **little-endian** byte order (matching Noise's `ChaChaPoly` nonce f ormat). Transmit only the 8-byte counter on the wire and reconstruct the 96-bit nonce locally as `[4-byte zero prefix | 8-byte little-endian counter]`:
  - `[MessageType (1 byte) | SessionID (8 bytes) | Counter (8 bytes, LE) | Ciphertext (N bytes) | Poly1305 Tag (16 bytes)]`
  - Crypto overhead is **24 bytes** (`Counter` + `Tag`), plus **9 bytes** framing header (`MessageType` + `SessionID`).
- Because the default BLE ATT payload is 20 bytes, the Mesh layer handles BLE MTU negotiation and packet fragmentation/reassembly around this framed payload.
- Hardcode `ProtocolVersion` (`0x01`) in `:security`. Construct AAD internally as `SenderPeerID || ReceiverPeerID || ProtocolVersion || MessageType || SessionID` for data packets (`SenderPeerID || ReceiverPeerID || ProtocolVersion || MessageType || AttemptID || SessionID` for Ack). **Exclude** mutable relay fields (`TTL`, `HopCount`) from AAD so intermediate relays can update them without invalidating the tag.
- Decrypt incoming ciphertext on arrival (verifying `SessionID` matches the active or pending Initiator session); drop any packet that fails `SessionID` or Poly1305 tag verification.

---

## 5. Replay & Spoofing Protection
### Deliverables
- Per-session monotonic 64-bit counter generator with re-key enforcement.
- Authenticated sliding-window replay detector.

### Implementation
- Increment the outgoing 64-bit counter by 1 for every encrypted packet. Never reset the counter under the same session key.
- **Re-key Limit:** Trigger a fresh Noise_XX handshake after **$2^{32}$ messages** sent/received or **24 hours** of session lifetime, whichever comes first. Refuse further encryption on the old session once the limit is reached.
- Maintain a per-peer 64-packet sliding window bitmap on the receiving side.
- **Verify `ChaCha20-Poly1305` authentication first**, and update the sliding window **only after** tag verification succeeds.
- Reject any packet with a counter already marked as seen or older than the sliding window floor.

---

## 6. Cross-Team Crypto API & Session Lifecycle
### Deliverables
- Single KMP shared interface (`RippleCrypto`) and supporting models (`PeerId`, `PublicKeyBundle`, `EnrollmentProof`, `HandshakeResult`, `DecryptedPacket`, `PendingTransmission`, `SessionRekeyRequiredException`) defined in `:shared` and consumed by App UI, Mesh Network, and Desktop CLI teams.
- Implementation in `:security` and test fake in `:testing` (test backend signer stays in test sources only; never ship a test signer key in production app builds).
- End-to-end session teardown hook.

### Implementation
- Expose a minimal, transport-agnostic API in `:shared`:
  - `getPublicKeys(): PublicKeyBundle` — returns `Ed25519_Pub`, `X25519_Pub`, and `PeerID` for **App UI** to submit during enrollment.
  - `createEnrollmentProof(challenge: ByteArray, serverX25519Pub: ByteArray): EnrollmentProof` — generates dual-key proof-of-possession for **App UI** to send to the backend.
  - `enrollIdentity(certificateBytes: ByteArray): PeerId` — validates and stores the backend-signed `IdentityCertificate`.
  - `initiateHandshake(peerId: PeerId): ByteArray` — generates framed Noise Message 1 for **Mesh** to deliver end-to-end.
  - `processHandshake(peerId: PeerId, payload: ByteArray): HandshakeResult` — handles Msg 1/2/3/Ack, glare, and safe session replacement; returns `Outbound(payload)` (including cached Ack on duplicate Msg 3), `SessionReady(peerId, userId, sessionId, replyPayload?)`, or `Ignored`.
  - `encryptPacket(peerId: PeerId, plaintext: ByteArray): ByteArray` — encrypts text before **Mesh** transmission (building AAD internally and throwing `SessionRekeyRequiredException` when re-key limits are reached).
  - `decryptPacket(peerId: PeerId, ciphertext: ByteArray): DecryptedPacket` — decrypts text after **Mesh** reception, returning `DecryptedPacket(plaintext, promotedSession?)` (promoting a pending Initiator session if valid new-session data arrives before Ack).
  - `tick(): List<PendingTransmission>` — called regularly by **Mesh** to return packets due for retry and expire timed-out handshake attempts.
  - `clearSession(peerId: PeerId)` — called when the **end-to-end session** explicitly closes or hits an idle timeout (not on every neighbouring BLE/Wi-Fi Direct link disconnect, since multi-hop routes can heal).