package com.uamt.v2.core.sign

import android.content.Context
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec

/**
 * Generates and persists a single RSA-2048 self-signed X.509 certificate in app storage
 * so modded APKs keep the same signature across updates (no Termux `keytool` needed).
 */
object KeyManager {

    data class SigningKey(val privateKey: PrivateKey, val certificate: X509Certificate)

    @Synchronized
    fun getOrCreateKey(context: Context): SigningKey {
        val dir = File(context.filesDir, "keystore").apply { mkdirs() }
        val keyFile = File(dir, "uamt_pkcs8.der")
        val certFile = File(dir, "uamt_cert.der")

        if (keyFile.exists() && certFile.exists()) {
            runCatching {
                val kf = KeyFactory.getInstance("RSA")
                val priv = kf.generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
                val cf = CertificateFactory.getInstance("X.509")
                val cert = cf.generateCertificate(ByteArrayInputStream(certFile.readBytes())) as X509Certificate
                return SigningKey(priv, cert)
            }
        }

        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val pair = kpg.generateKeyPair()

        val certBytes = buildSelfSignedX509Der(pair.private, pair.public.encoded)
        val cf = CertificateFactory.getInstance("X.509")
        val cert = cf.generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate

        keyFile.writeBytes(pair.private.encoded)
        certFile.writeBytes(certBytes)
        return SigningKey(pair.private, cert)
    }

    fun getFingerprintSha256(context: Context): String {
        val cert = getOrCreateKey(context).certificate
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    private fun buildSelfSignedX509Der(privateKey: PrivateKey, spkiDer: ByteArray): ByteArray {
        val serial = ByteArray(8).also { SecureRandom().nextBytes(it) }
        serial[0] = (serial[0].toInt() and 0x7F).toByte()
        if (serial[0].toInt() == 0) serial[0] = 1

        // sha256WithRSAEncryption (1.2.840.113549.1.1.11) + NULL
        val sigAlg = derSeq(
            byteArrayOf(
                0x06, 0x09,
                0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B,
                0x05, 0x00
            )
        )

        // CN=UAMT V2
        val cnBytes = "UAMT V2".toByteArray(Charsets.UTF_8)
        val name = derSeq(
            derSet(
                derSeq(
                    byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03) + derTag(0x0C, cnBytes)
                )
            )
        )

        // Validity: 2025-01-01 to 2049-12-31 (UTCTime)
        val validity = derSeq(
            derTag(0x17, "250101000000Z".toByteArray(Charsets.US_ASCII)) +
                derTag(0x17, "491231235959Z".toByteArray(Charsets.US_ASCII))
        )

        val version = derTag(0xA0.toInt(), derTag(0x02, byteArrayOf(0x02)))
        val tbs = derSeq(
            version +
                derTag(0x02, serial) +
                sigAlg +
                name +
                validity +
                name +
                spkiDer
        )

        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(privateKey)
        sig.update(tbs)
        val sigBytes = sig.sign()

        val bitString = derTag(0x03, byteArrayOf(0x00) + sigBytes)
        return derSeq(tbs + sigAlg + bitString)
    }

    private fun derSeq(content: ByteArray): ByteArray = derTag(0x30, content)
    private fun derSet(content: ByteArray): ByteArray = derTag(0x31, content)

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(content.size + 6)
        out.write(tag)
        val len = content.size
        when {
            len < 128 -> out.write(len)
            len < 256 -> { out.write(0x81); out.write(len) }
            len < 65536 -> { out.write(0x82); out.write(len ushr 8); out.write(len and 0xFF) }
            else -> {
                out.write(0x83)
                out.write((len ushr 16) and 0xFF)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }
}
