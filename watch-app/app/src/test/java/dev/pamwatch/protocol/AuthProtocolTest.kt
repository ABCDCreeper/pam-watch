package dev.pamwatch.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest

class AuthProtocolTest {

    @Test
    fun canonicalPayloadMatchesRustFormat() {
        val c = AuthChallenge(
            v = 1,
            id = "11111111-2222-4333-8444-555555555555",
            nonce = "0123456789abcdef".repeat(4),
            ts = 1798282800L,
            timeoutSecs = 15L,
            service = "sudo",
            user = "creeper",
            host = "archlinux",
        )
        val expected =
            "pam-watch-v1\n" +
                "11111111-2222-4333-8444-555555555555\n" +
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
                "1798282800\n" +
                "sudo\n" +
                "creeper\n" +
                "archlinux"

        assertEquals(expected, String(AuthProtocol.canonicalPayload(c), Charsets.UTF_8))
    }

    @Test
    fun fingerprintMatchesRustAlgorithm() {
        val input = "pam-watch-fingerprint-test-vector".toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(input)
        val prefix = ((digest[0].toLong() and 0xFFL) shl 24) or
            ((digest[1].toLong() and 0xFFL) shl 16) or
            ((digest[2].toLong() and 0xFFL) shl 8) or
            (digest[3].toLong() and 0xFFL)
        val expected = (prefix % 1_000_000L).toInt().toString().padStart(6, '0')
        assertEquals(expected, AuthProtocol.fingerprint(input))
    }

    @Test
    fun parseChallengeAndRejectWrongVersion() {
        val valid = """{"v":1,"id":"abc","nonce":"123","ts":100,"timeout_s":15,"service":"sudo","user":"u","host":"h"}"""
        val parsed = AuthProtocol.parseChallenge(valid.toByteArray(Charsets.UTF_8))
        assertNotNull(parsed)
        assertEquals("sudo", parsed!!.service)
        assertEquals(15L, parsed.timeoutSecs)

        val badVersion = """{"v":2,"id":"abc","nonce":"123","ts":100,"timeout_s":15,"service":"sudo","user":"u","host":"h"}"""
        assertNull(AuthProtocol.parseChallenge(badVersion.toByteArray(Charsets.UTF_8)))
    }
}
