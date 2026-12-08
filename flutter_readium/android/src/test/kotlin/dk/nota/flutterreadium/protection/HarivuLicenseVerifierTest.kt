package dk.nota.flutterreadium.protection

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class HarivuLicenseVerifierTest {
    private val fixture =
        checkNotNull(javaClass.classLoader?.getResourceAsStream("harivu_protection_v1.json"))
            .bufferedReader()
            .use { Json.parseToJsonElement(it.readText()).jsonObject }
    private val license = fixture["license"]!!.jsonObject
    private val recordedJws = license["jws"]!!.jsonPrimitive.content
    private val payload = license["payloadUtf8"]!!.jsonPrimitive.content
    private val vectorKey = fixture["keys"]!!.jsonObject["signingPublicKey"]!!.jsonPrimitive.content.base64UrlBytes()
    private val vectorKid = "harivu-dev-signing-key-v1"

    private fun trusted(vararg keys: Pair<String, ByteArray>) = HarivuTrustedSigningKeys(mapOf(*keys))

    private fun codeOf(block: () -> Unit) = assertThrows(HarivuProtectionException::class.java) { block() }.code

    @Test
    fun `recorded v1 JWS verifies to the exact license payload`() {
        assertEquals(payload, HarivuLicenseVerifier.verifySignature(recordedJws, trusted(vectorKid to vectorKey)))
    }

    @Test
    fun `changed JWS signature fails closed as invalid license`() {
        val changedJws = recordedJws.dropLast(1) + if (recordedJws.last() == 'A') "B" else "A"

        assertEquals(
            HarivuProtectionErrorCode.ProtectedLicenseInvalid,
            codeOf { HarivuLicenseVerifier.verifySignature(changedJws, trusted(vectorKid to vectorKey)) },
        )
    }

    @Test
    fun `the key is chosen by the header kid, so two keys can be trusted during rotation`() {
        val k2 = newKey()
        val trustedKeys = trusted(vectorKid to vectorKey, "k2" to k2.publicPoint)
        val second = sign(header("ES256", "k2", "harivu-license+jws"), payload, k2.privateKey)

        assertEquals(payload, HarivuLicenseVerifier.verifySignature(recordedJws, trustedKeys))
        assertEquals(payload, HarivuLicenseVerifier.verifySignature(second, trustedKeys))
    }

    @Test
    fun `an unknown kid is an invalid license`() {
        val k3 = newKey()
        val jws = sign(header("ES256", "k3", "harivu-license+jws"), payload, k3.privateKey)

        assertEquals(
            HarivuProtectionErrorCode.ProtectedLicenseInvalid,
            codeOf { HarivuLicenseVerifier.verifySignature(jws, trusted(vectorKid to vectorKey)) },
        )
    }

    @Test
    fun `a license signed by a different key than its kid names is invalid`() {
        val other = newKey()
        val jws = sign(header("ES256", vectorKid, "harivu-license+jws"), payload, other.privateKey)

        assertEquals(
            HarivuProtectionErrorCode.ProtectedLicenseInvalid,
            codeOf { HarivuLicenseVerifier.verifySignature(jws, trusted(vectorKid to vectorKey)) },
        )
    }

    @Test
    fun `the development key is not trusted unless it is in the set`() {
        assertEquals(
            HarivuProtectionErrorCode.ProtectedLicenseInvalid,
            codeOf { HarivuLicenseVerifier.verifySignature(recordedJws, trusted()) },
        )
    }

    @Test
    fun `wrong alg, wrong typ, extra or missing header fields are invalid`() {
        val key = newKey()
        val trustedKeys = trusted("k2" to key.publicPoint)
        for (badHeader in listOf(
            header("ES384", "k2", "harivu-license+jws"),
            header("none", "k2", "harivu-license+jws"),
            header("ES256", "k2", "JWT"),
            """{"alg":"ES256","typ":"harivu-license+jws"}""",
            """{"alg":"ES256","kid":"k2","typ":"harivu-license+jws","crit":["x"]}""",
            """{"alg":"ES256","kid":2,"typ":"harivu-license+jws"}""",
            "not json",
        )) {
            val jws = sign(badHeader, payload, key.privateKey)
            assertEquals(
                badHeader,
                HarivuProtectionErrorCode.ProtectedLicenseInvalid,
                codeOf { HarivuLicenseVerifier.verifySignature(jws, trustedKeys) },
            )
        }
    }

    private class TestKey(
        val privateKey: PrivateKey,
        val publicPoint: ByteArray,
    )

    private fun newKey(): TestKey {
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val w = (pair.public as ECPublicKey).w
        val point = byteArrayOf(0x04) + w.affineX.toFixed32() + w.affineY.toFixed32()
        return TestKey(pair.private, point)
    }

    private fun java.math.BigInteger.toFixed32(): ByteArray {
        val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - bytes.size) + bytes
    }

    private fun header(
        alg: String,
        kid: String,
        typ: String,
    ) = """{"alg":"$alg","kid":"$kid","typ":"$typ"}"""

    private fun sign(
        header: String,
        payload: String,
        key: PrivateKey,
    ): String {
        val encoder = Base64.getUrlEncoder().withoutPadding()
        val signingInput =
            encoder.encodeToString(header.toByteArray(StandardCharsets.UTF_8)) + "." +
                encoder.encodeToString(payload.toByteArray(StandardCharsets.UTF_8))
        val der =
            Signature.getInstance("SHA256withECDSA").run {
                initSign(key)
                update(signingInput.toByteArray(StandardCharsets.US_ASCII))
                sign()
            }
        return signingInput + "." + encoder.encodeToString(HarivuEcdsa.derToP1363(der))
    }
}

private fun String.base64UrlBytes(): ByteArray = Base64.getUrlDecoder().decode(this)
