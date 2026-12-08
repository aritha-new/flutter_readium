package dk.nota.flutterreadium.protection

import org.readium.r2.shared.publication.protection.ContentProtection
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipException
import java.util.zip.ZipFile

internal data class HarivuProtectedFixtureAssets(
    val epubAssetKey: String,
    val licenseAssetKey: String,
)

internal data class HarivuPreparedPublication(
    val file: File,
    val contentProtection: ContentProtection,
)

internal object HarivuDownloadedPublication {
    /**
     * Verifies the license against [trustedKeys], unwraps the content key with [deviceKey] for [device] and
     * builds the Readium protection for an on-disk protected package. Every argument is required: there is
     * no development default.
     */
    fun open(
        publicationFile: File,
        licenseJws: String,
        device: HarivuDeviceIdentity,
        deviceKey: HarivuDeviceKeyAgreement,
        trustedKeys: HarivuTrustedSigningKeys,
    ): HarivuPreparedPublication {
        try {
            val manifest =
                ZipFile(publicationFile).use { zip ->
                    val entry =
                        zip.getEntry("META-INF/harivu-protection.json")
                            ?: fail(HarivuProtectionErrorCode.ProtectedPackageTampered)
                    zip.getInputStream(entry).use { it.readBytes() }
                }
            val resolver =
                HarivuProtectionSessionResolver(
                    trustedKeys = trustedKeys,
                    deviceKey = deviceKey,
                    expectedDeviceId = device.deviceId,
                    expectedDeviceKeyId = device.deviceKeyId,
                )
            val session = resolver.resolve(manifest = manifest, licenseJws = licenseJws)
            val protection =
                HarivuContentProtection { openedManifest ->
                    if (!MessageDigest.isEqual(manifest, openedManifest)) {
                        fail(HarivuProtectionErrorCode.ProtectedPackageTampered)
                    }
                    session
                }
            return HarivuPreparedPublication(publicationFile, protection)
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
