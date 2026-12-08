package dk.nota.flutterreadium.protection

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * DEBUG BUILDS ONLY (src/debug). The recorded Phase 2B development device and signing key, used by the
 * bundled protected fixture and by debug builds that talk to the development backend. Their private halves are
 * public in the test vectors. Release builds compile src/release instead, which has no keys.
 */
internal object HarivuDevelopment {
    const val SIGNING_KEY_ID = "harivu-dev-signing-key-v1"

    val DEVICE = HarivuDeviceIdentity("harivu-dev-device-v1", "harivu-dev-device-key-v1")

    val trustedSigningKeys: Map<String, ByteArray>
        get() = mapOf(SIGNING_KEY_ID to signingPublicKey())

    // Kotlin's UrlSafe decoder requires padding; the key constant is unpadded base64url.
    @OptIn(ExperimentalEncodingApi::class)
    fun signingPublicKey(): ByteArray =
        Base64.UrlSafe.decode(
            SIGNING_PUBLIC_KEY_BASE64URL.padEnd(
                SIGNING_PUBLIC_KEY_BASE64URL.length + (4 - SIGNING_PUBLIC_KEY_BASE64URL.length % 4) % 4,
                '=',
            ),
        )

    fun devicePrivateKeyBytes(): ByteArray = DEVICE_PRIVATE_KEY_HEX.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private const val SIGNING_PUBLIC_KEY_BASE64URL =
        "BI7VfsK49edekZIye1HlZhyHyOXbAXByEwmlF_xuEEaxVIHorjs50yN3jkUcse_rVB4TJadmft2HfGj69wUAdXU"
    private const val DEVICE_PRIVATE_KEY_HEX =
        "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100"
}
