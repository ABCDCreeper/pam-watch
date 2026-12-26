package dev.pamwatch.protocol

import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID

object AuthProtocol {
    const val PROTOCOL_VERSION = 1
    const val DEFAULT_CONFIRM_TIMEOUT_SECS = 15L

    val SERVICE_UUID: UUID = UUID.fromString("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b01")
    val CHAR_PUBKEY_UUID: UUID = UUID.fromString("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b02")
    val CHAR_CHALLENGE_UUID: UUID = UUID.fromString("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b03")
    val CHAR_RESPONSE_UUID: UUID = UUID.fromString("7a4b9c10-3e2d-4f8a-9b1c-5d6e7f8a9b04")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

    fun canonicalPayload(challenge: AuthChallenge): ByteArray {
        val text = buildString {
            append("pam-watch-v1\n")
            append(challenge.id)
            append('\n')
            append(challenge.nonce)
            append('\n')
            append(challenge.ts)
            append('\n')
            append(challenge.service)
            append('\n')
            append(challenge.user)
            append('\n')
            append(challenge.host)
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Computes the 6-digit pairing fingerprint matching Rust `pam_watch_proto::pubkey_fingerprint`:
     * SHA-256(spkiDer)[0..4] as big-endian unsigned 32-bit int, modulo 1_000_000, zero-padded.
     */
    fun fingerprint(spkiDer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiDer)
        val prefix = ((digest[0].toLong() and 0xFFL) shl 24) or
            ((digest[1].toLong() and 0xFFL) shl 16) or
            ((digest[2].toLong() and 0xFFL) shl 8) or
            (digest[3].toLong() and 0xFFL)
        val value = (prefix % 1_000_000L).toInt()
        return value.toString().padStart(6, '0')
    }

    fun parseChallenge(jsonBytes: ByteArray): AuthChallenge? = runCatching {
        val obj = JSONObject(String(jsonBytes, Charsets.UTF_8))
        val version = obj.getInt("v")
        if (version != PROTOCOL_VERSION) return null
        AuthChallenge(
            v = version,
            id = obj.getString("id"),
            nonce = obj.getString("nonce"),
            ts = obj.getLong("ts"),
            timeoutSecs = obj.optLong("timeout_s", DEFAULT_CONFIRM_TIMEOUT_SECS)
                .coerceIn(5L, 60L),
            service = obj.getString("service"),
            user = obj.getString("user"),
            host = obj.getString("host"),
        )
    }.getOrNull()

    fun encodeResponse(response: AuthResponse): ByteArray {
        val obj = JSONObject().apply {
            put("v", response.v)
            put("id", response.id)
            put("status", response.status)
            if (response.sig != null) {
                put("sig", response.sig)
            }
        }
        return obj.toString().toByteArray(Charsets.UTF_8)
    }
}

data class AuthChallenge(
    val v: Int,
    val id: String,
    val nonce: String,
    val ts: Long,
    val timeoutSecs: Long,
    val service: String,
    val user: String,
    val host: String,
)

data class AuthResponse(
    val v: Int = AuthProtocol.PROTOCOL_VERSION,
    val id: String,
    val status: String,
    val sig: String? = null,
)
