package dk.nota.flutterreadium.protection

/**
 * Release builds have no development device or signing key. The debug counterpart (src/debug) holds the
 * development material; this one trusts nothing extra, so licenses are verified only against the host app's
 * production keys.
 */
internal object HarivuDevelopment {
    val trustedSigningKeys: Map<String, ByteArray> = emptyMap()
}
