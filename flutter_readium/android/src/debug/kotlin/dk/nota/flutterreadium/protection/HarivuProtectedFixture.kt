package dk.nota.flutterreadium.protection

import android.content.Context
import java.io.File
import java.io.IOException
import java.util.zip.ZipException

/** DEBUG BUILDS ONLY. Opens the bundled protected fixture with the development device and signing key. */
internal object HarivuProtectedFixture {
    const val OPAQUE_ID = "harivu-protected-fixture-v1"

    fun prepare(
        context: Context,
        opaqueId: String,
        assets: HarivuProtectedFixtureAssets?,
    ): HarivuPreparedPublication {
        if (opaqueId != OPAQUE_ID || assets == null) {
            fail(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable)
        }
        try {
            val directory = File(context.noBackupFilesDir, "harivu-protected-publications")
            if (!directory.exists() && !directory.mkdirs()) {
                fail(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable)
            }
            val publicationFile = File(directory, "phase2-protected-reader-fixture.epub")
            context.assets.open(assets.epubAssetKey).use { input ->
                publicationFile.outputStream().use(input::copyTo)
            }
            val licenseJws =
                context.assets
                    .open(assets.licenseAssetKey)
                    .bufferedReader()
                    .use { it.readText() }
            return HarivuDownloadedPublication.open(
                publicationFile = publicationFile,
                licenseJws = licenseJws,
                device = HarivuDevelopment.DEVICE,
                deviceKey = HarivuSoftwareDeviceKey(HarivuDevelopment.devicePrivateKeyBytes()),
                trustedKeys = HarivuTrustedSigningKeys(HarivuDevelopment.trustedSigningKeys),
            )
        } catch (error: HarivuProtectionException) {
            throw error
        } catch (_: ZipException) {
            fail(HarivuProtectionErrorCode.ProtectedPackageTampered)
        } catch (_: IOException) {
            fail(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable)
        }
    }

    private fun fail(code: HarivuProtectionErrorCode): Nothing = throw HarivuProtectionException(code)
}
