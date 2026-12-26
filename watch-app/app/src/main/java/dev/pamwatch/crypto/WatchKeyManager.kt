package dev.pamwatch.crypto

import android.app.KeyguardManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import dev.pamwatch.protocol.AuthChallenge
import dev.pamwatch.protocol.AuthProtocol
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class WatchLockedException : SecurityException("Watch is locked; approval is strictly forbidden")

object WatchKeyManager {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "pam_watch_ecdsa_p256_v1"

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Synchronized
    fun ensureKeyPair(): KeyStore.PrivateKeyEntry {
        val ks = keyStore()
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
        if (existing != null) return existing

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE,
        )
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUnlockedDeviceRequired(true)
            .build()
        generator.initialize(spec)
        generator.generateKeyPair()

        return keyStore().getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
    }

    fun getPublicKeySpkiDer(): ByteArray = ensureKeyPair().certificate.publicKey.encoded

    fun getFingerprint(): String = AuthProtocol.fingerprint(getPublicKeySpkiDer())

    /**
     * Signs [challenge] using the hardware-backed ECDSA P-256 private key.
     * Refuses with [WatchLockedException] whenever the watch is locked.
     */
    fun signChallenge(challenge: AuthChallenge, keyguardManager: KeyguardManager): String {
        if (keyguardManager.isDeviceLocked) {
            throw WatchLockedException()
        }
        val privateKey: PrivateKey = ensureKeyPair().privateKey
        val payload = AuthProtocol.canonicalPayload(challenge)
        val sigBytes = Signature.getInstance("SHA256withECDSA").run {
            initSign(privateKey)
            update(payload)
            sign()
        }
        return Base64.encodeToString(sigBytes, Base64.NO_WRAP)
    }
}
