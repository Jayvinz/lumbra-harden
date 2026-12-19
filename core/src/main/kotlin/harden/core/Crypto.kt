package harden.core

import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Build-side crypto primitives. They must stay byte-for-byte compatible with the runtime
 * implementations in harden-runtime-jvm (harden.jvm.Hkdf / AesGcm / SelfCheck.ed25519Verify) and
 * harden-runtime-android (harden.android.Hkdf / AesGcm). tests/CryptoInteropTest locks this down.
 */
object Crypto {
    private val random = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (b in bytes) {
            append(Character.forDigit((b.toInt() shr 4) and 0xF, 16))
            append(Character.forDigit(b.toInt() and 0xF, 16))
        }
    }

    /** RFC 5869 HKDF with HMAC-SHA-256. */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        require(length in 1..(255 * 32)) { "invalid HKDF output length: $length" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(effectiveSalt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val infoBytes = info.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream(length)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.reset()
            mac.update(t)
            mac.update(infoBytes)
            mac.update(counter.toByte())
            counter++
            t = mac.doFinal()
            out.write(t, 0, minOf(t.size, length - out.size()))
        }
        return out.toByteArray()
    }

    /** AES-256-GCM seal; returns ciphertext || 16-byte tag. */
    fun seal(key: ByteArray, nonce: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    fun open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    fun ed25519KeyPair(): KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

    fun ed25519Sign(privateKey: PrivateKey, data: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(privateKey)
        signer.update(data)
        return signer.sign()
    }

    /** Raw 32-byte public key from the JDK's X.509 SubjectPublicKeyInfo encoding (12-byte prefix). */
    fun ed25519RawPublic(publicKey: PublicKey): ByteArray {
        val encoded = publicKey.encoded
        require(encoded.size == 44) { "unexpected Ed25519 SPKI length: ${encoded.size}" }
        return encoded.copyOfRange(12, 44)
    }
}
