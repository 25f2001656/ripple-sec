package com.example.ripple.security

import com.example.ripple.shared.PeerId

internal object ProtocolConstants {
    const val PROTOCOL_VERSION: Byte = 0x01
    const val ATTEMPT_ID_LENGTH = 4
    const val SESSION_ID_LENGTH = 8
    const val COUNTER_LENGTH = 8
    const val TAG_LENGTH = 16

    const val MSG_HANDSHAKE_1: Byte = 0x01
    const val MSG_HANDSHAKE_2: Byte = 0x02
    const val MSG_HANDSHAKE_3: Byte = 0x03
    const val MSG_HANDSHAKE_3_ACK: Byte = 0x04
    const val MSG_ENCRYPTED_DATA: Byte = 0x10

    const val HANDSHAKE_TIMEOUT_MS = 15_000L
    const val HANDSHAKE_RETRY_INTERVAL_MS = 3_000L
    const val MAX_PENDING_ATTEMPTS_PER_PEER = 3

    const val MAX_MESSAGES_PER_SESSION = 1L shl 32
    const val MAX_SESSION_LIFETIME_MS = 24L * 3_600L * 1_000L

    val NOISE_PROLOGUE: ByteArray = "ripple-proto-v1".encodeToByteArray() + byteArrayOf(PROTOCOL_VERSION)
    val SESSION_ID_INFO: ByteArray = "ripple-session-id-v1".encodeToByteArray()

    // 1 (type) + 4 (attemptId) + 8 (sessionId) + 8 (counter) + 16 (tag) = 37
    const val ACK_FRAME_LENGTH = 1 + ATTEMPT_ID_LENGTH + SESSION_ID_LENGTH + COUNTER_LENGTH + TAG_LENGTH

    // 1 (type) + 8 (sessionId) + 8 (counter) + 16 (tag) = 33
    const val MIN_DATA_FRAME_LENGTH = 1 + SESSION_ID_LENGTH + COUNTER_LENGTH + TAG_LENGTH
}

internal class HandshakeFrame(
    val messageType: Byte,
    val attemptId: ByteArray,
    val body: ByteArray,
)

internal class AckFrame(
    val attemptId: ByteArray,
    val sessionId: ByteArray,
    val counter: Long,
    val tag: ByteArray,
)

internal class DataFrame(
    val sessionId: ByteArray,
    val counter: Long,
    val ciphertextWithTag: ByteArray,
)

internal object PacketFraming {
    fun encodeHandshake(messageType: Byte, attemptId: ByteArray, noisePayload: ByteArray): ByteArray {
        require(attemptId.size == ProtocolConstants.ATTEMPT_ID_LENGTH)
        val out = ByteArray(1 + ProtocolConstants.ATTEMPT_ID_LENGTH + noisePayload.size)
        out[0] = messageType
        attemptId.copyInto(out, 1)
        noisePayload.copyInto(out, 1 + ProtocolConstants.ATTEMPT_ID_LENGTH)
        return out
    }

    fun decodeHandshake(bytes: ByteArray): HandshakeFrame? {
        if (bytes.size < 1 + ProtocolConstants.ATTEMPT_ID_LENGTH) return null
        val type = bytes[0]
        val attemptId = bytes.copyOfRange(1, 1 + ProtocolConstants.ATTEMPT_ID_LENGTH)
        val body = bytes.copyOfRange(1 + ProtocolConstants.ATTEMPT_ID_LENGTH, bytes.size)
        return HandshakeFrame(type, attemptId, body)
    }

    fun encodeAck(attemptId: ByteArray, sessionId: ByteArray, tag: ByteArray): ByteArray {
        require(attemptId.size == ProtocolConstants.ATTEMPT_ID_LENGTH)
        require(sessionId.size == ProtocolConstants.SESSION_ID_LENGTH)
        require(tag.size == ProtocolConstants.TAG_LENGTH)
        val out = ByteArray(ProtocolConstants.ACK_FRAME_LENGTH)
        var pos = 0
        out[pos++] = ProtocolConstants.MSG_HANDSHAKE_3_ACK
        attemptId.copyInto(out, pos); pos += ProtocolConstants.ATTEMPT_ID_LENGTH
        sessionId.copyInto(out, pos); pos += ProtocolConstants.SESSION_ID_LENGTH
        writeLongLE(out, pos, 0L); pos += ProtocolConstants.COUNTER_LENGTH
        tag.copyInto(out, pos)
        return out
    }

    fun decodeAck(bytes: ByteArray): AckFrame? {
        if (bytes.size != ProtocolConstants.ACK_FRAME_LENGTH) return null
        if (bytes[0] != ProtocolConstants.MSG_HANDSHAKE_3_ACK) return null
        var pos = 1
        val attemptId = bytes.copyOfRange(pos, pos + ProtocolConstants.ATTEMPT_ID_LENGTH)
        pos += ProtocolConstants.ATTEMPT_ID_LENGTH
        val sessionId = bytes.copyOfRange(pos, pos + ProtocolConstants.SESSION_ID_LENGTH)
        pos += ProtocolConstants.SESSION_ID_LENGTH
        val counter = readLongLE(bytes, pos)
        pos += ProtocolConstants.COUNTER_LENGTH
        val tag = bytes.copyOfRange(pos, pos + ProtocolConstants.TAG_LENGTH)
        return AckFrame(attemptId, sessionId, counter, tag)
    }

    fun encodeData(sessionId: ByteArray, counter: Long, ciphertextWithTag: ByteArray): ByteArray {
        require(sessionId.size == ProtocolConstants.SESSION_ID_LENGTH)
        val headerLen = 1 + ProtocolConstants.SESSION_ID_LENGTH + ProtocolConstants.COUNTER_LENGTH
        val out = ByteArray(headerLen + ciphertextWithTag.size)
        var pos = 0
        out[pos++] = ProtocolConstants.MSG_ENCRYPTED_DATA
        sessionId.copyInto(out, pos); pos += ProtocolConstants.SESSION_ID_LENGTH
        writeLongLE(out, pos, counter); pos += ProtocolConstants.COUNTER_LENGTH
        ciphertextWithTag.copyInto(out, pos)
        return out
    }

    fun decodeData(bytes: ByteArray): DataFrame? {
        if (bytes.size < ProtocolConstants.MIN_DATA_FRAME_LENGTH) return null
        if (bytes[0] != ProtocolConstants.MSG_ENCRYPTED_DATA) return null
        var pos = 1
        val sessionId = bytes.copyOfRange(pos, pos + ProtocolConstants.SESSION_ID_LENGTH)
        pos += ProtocolConstants.SESSION_ID_LENGTH
        val counter = readLongLE(bytes, pos)
        pos += ProtocolConstants.COUNTER_LENGTH
        val ciphertextWithTag = bytes.copyOfRange(pos, bytes.size)
        return DataFrame(sessionId, counter, ciphertextWithTag)
    }

    fun dataAad(
        senderPeerId: PeerId,
        receiverPeerId: PeerId,
        sessionId: ByteArray,
    ): ByteArray {
        val out = ByteArray(PeerId.BYTE_LENGTH * 2 + 2 + ProtocolConstants.SESSION_ID_LENGTH)
        var pos = 0
        senderPeerId.bytes.copyInto(out, pos); pos += PeerId.BYTE_LENGTH
        receiverPeerId.bytes.copyInto(out, pos); pos += PeerId.BYTE_LENGTH
        out[pos++] = ProtocolConstants.PROTOCOL_VERSION
        out[pos++] = ProtocolConstants.MSG_ENCRYPTED_DATA
        sessionId.copyInto(out, pos)
        return out
    }

    fun ackAad(
        senderPeerId: PeerId,
        receiverPeerId: PeerId,
        attemptId: ByteArray,
        sessionId: ByteArray,
    ): ByteArray {
        val out = ByteArray(
            PeerId.BYTE_LENGTH * 2 + 2 + ProtocolConstants.ATTEMPT_ID_LENGTH + ProtocolConstants.SESSION_ID_LENGTH
        )
        var pos = 0
        senderPeerId.bytes.copyInto(out, pos); pos += PeerId.BYTE_LENGTH
        receiverPeerId.bytes.copyInto(out, pos); pos += PeerId.BYTE_LENGTH
        out[pos++] = ProtocolConstants.PROTOCOL_VERSION
        out[pos++] = ProtocolConstants.MSG_HANDSHAKE_3_ACK
        attemptId.copyInto(out, pos); pos += ProtocolConstants.ATTEMPT_ID_LENGTH
        sessionId.copyInto(out, pos)
        return out
    }
}
