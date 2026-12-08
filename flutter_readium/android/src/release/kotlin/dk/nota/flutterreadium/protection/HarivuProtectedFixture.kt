package dk.nota.flutterreadium.protection

import android.content.Context

/** Release builds cannot open the bundled development fixture: it needs the development device key. */
internal object HarivuProtectedFixture {
    const val OPAQUE_ID = "harivu-protected-fixture-v1"

    @Suppress("UNUSED_PARAMETER")
    fun prepare(
        context: Context,
        opaqueId: String,
        assets: HarivuProtectedFixtureAssets?,
    ): HarivuPreparedPublication = throw HarivuProtectionException(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable)
}
