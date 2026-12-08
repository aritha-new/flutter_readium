package dk.nota.flutterreadium.protection

import android.content.Context
import dk.nota.flutterreadium.R
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * The license-signing public keys this build trusts, by the `kid` a license names in its JWS header.
 *
 * Several keys can be trusted at once so the backend can rotate its signing key. Release keys come from the
 * host app, which overrides the plugin's empty `harivu_trusted_license_keys` string-array with entries
 * `kid=<base64url uncompressed P-256 point>`. Debug builds also trust the development key (see
 * [HarivuDevelopment]); release builds never do. Any malformed entry fails closed.
 */
internal class HarivuTrustedSigningKeys(
    keys: Map<String, ByteArray>,
) {
    private val keys: Map<String, ByteArray> =
        keys.mapValues { (kid, key) ->
            if (!validKid.matches(kid) || key.size != 65 || key[0] != 0x04.toByte()) misconfigured()
            key.copyOf()
        }

    val kids: Set<String> get() = keys.keys

    fun publicKeyFor(kid: String): ByteArray? = keys[kid]?.copyOf()

    /** This set plus [more]; a `kid` present in both is a configuration error. */
    fun plus(more: Map<String, ByteArray>): HarivuTrustedSigningKeys {
        if (more.keys.any { it in keys }) misconfigured()
        return HarivuTrustedSigningKeys(keys + more)
    }

    companion object {
        private val validKid = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

        /** Parses `kid=<base64url key>` entries. */
        @OptIn(ExperimentalEncodingApi::class)
        fun parse(entries: List<String>): HarivuTrustedSigningKeys {
            val keys = linkedMapOf<String, ByteArray>()
            for (entry in entries) {
                val separator = entry.indexOf('=')
                if (separator <= 0) misconfigured()
                val kid = entry.substring(0, separator).trim()
                val encoded = entry.substring(separator + 1).trim()
                val key =
                    try {
                        Base64.UrlSafe.decode(encoded.padEnd(encoded.length + (4 - encoded.length % 4) % 4, '='))
                    } catch (_: IllegalArgumentException) {
                        misconfigured()
                    }
                if (keys.put(kid, key) != null) misconfigured()
            }
            return HarivuTrustedSigningKeys(keys)
        }

        /** The host app's release keys, plus the development key in debug builds only. */
        fun forHost(context: Context): HarivuTrustedSigningKeys =
            forHostEntries(context.resources.getStringArray(R.array.harivu_trusted_license_keys).toList())

        /** [hostEntries] (the host app's `harivu_trusted_license_keys`), plus the development key in debug builds only. */
        fun forHostEntries(hostEntries: List<String>): HarivuTrustedSigningKeys =
            parse(hostEntries).plus(HarivuDevelopment.trustedSigningKeys)

        private fun misconfigured(): Nothing =
            throw HarivuProtectionException(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable)
    }
}
