package dk.nota.flutterreadium.protection

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

internal object HarivuLicenseVerifier {
    private const val ALGORITHM = "ES256"
    private const val TYPE = "harivu-license+jws"
    private val HEADER_FIELDS = setOf("alg", "kid", "typ")

    /**
     * Verifies [jws] with the trusted key its header `kid` names and returns the payload. The header must be
     * exactly `{alg: ES256, kid, typ: harivu-license+jws}`; an unknown `kid` or any other header is an invalid
     * license.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun verifySignature(
        jws: String,
        trustedKeys: HarivuTrustedSigningKeys,
    ): String =
        try {
            val parts = jws.split('.')
            if (parts.size != 3) invalidLicense()
            val header = Json.parseToJsonElement(decodeBase64Url(parts[0]).toString(StandardCharsets.UTF_8)).jsonObject
            if (header.keys != HEADER_FIELDS) invalidLicense()
            if (header.stringField("alg") != ALGORITHM || header.stringField("typ") != TYPE) invalidLicense()
            val signingPublicKey = trustedKeys.publicKeyFor(header.stringField("kid")) ?: invalidLicense()
            val parameters =
                AlgorithmParameters
                    .getInstance("EC")
                    .apply { init(ECGenParameterSpec("secp256r1")) }
                    .getParameterSpec(ECParameterSpec::class.java)
            val publicKey =
                KeyFactory
                    .getInstance("EC")
                    .generatePublic(
                        ECPublicKeySpec(signingPublicKey.toPoint(), parameters),
                    )
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(publicKey)
            verifier.update("${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII))
            if (!verifier.verify(decodeBase64Url(parts[2]).p1363ToDer())) {
                invalidLicense()
            }
            decodeBase64Url(parts[1]).toString(StandardCharsets.UTF_8)
        } catch (error: HarivuProtectionException) {
            throw error
        } catch (error: GeneralSecurityException) {
            invalidLicense()
        } catch (error: IllegalArgumentException) {
            invalidLicense()
        }

    private fun kotlinx.serialization.json.JsonObject.stringField(name: String): String {
        val value = this[name] as? JsonPrimitive ?: invalidLicense()
        if (!value.isString) invalidLicense()
        return value.content
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun decodeBase64Url(value: String): ByteArray =
        Base64.UrlSafe.decode(value.padEnd(value.length + (4 - value.length % 4) % 4, '='))

    private fun ByteArray.toPoint(): ECPoint {
        if (size != 65 || first() != 0x04.toByte()) invalidLicense()
        return ECPoint(
            BigInteger(1, copyOfRange(1, 33)),
            BigInteger(1, copyOfRange(33, 65)),
        )
    }

    private fun ByteArray.p1363ToDer(): ByteArray {
        if (size != 64) invalidLicense()
        val r = copyOfRange(0, 32).derInteger()
        val s = copyOfRange(32, 64).derInteger()
        return byteArrayOf(0x30, (r.size + s.size + 4).toByte(), 0x02, r.size.toByte()) +
            r +
            byteArrayOf(0x02, s.size.toByte()) +
            s
    }

    private fun ByteArray.derInteger(): ByteArray {
        val firstNonZero = indexOfFirst { it != 0.toByte() }.let { if (it == -1) lastIndex else it }
        val unsigned = copyOfRange(firstNonZero, size)
        return if (unsigned.first().toInt() and 0x80 != 0) byteArrayOf(0) + unsigned else unsigned
    }

    private fun invalidLicense(): Nothing = throw HarivuProtectionException(HarivuProtectionErrorCode.ProtectedLicenseInvalid)
}
