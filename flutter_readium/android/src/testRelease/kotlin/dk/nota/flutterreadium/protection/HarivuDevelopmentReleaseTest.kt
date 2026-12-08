package dk.nota.flutterreadium.protection

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** Release builds trust no development key and cannot open the development fixture. */
@RunWith(RobolectricTestRunner::class)
class HarivuDevelopmentReleaseTest {
    @Test
    fun `release builds add no development signing key`() {
        assertEquals(emptyMap<String, ByteArray>(), HarivuDevelopment.trustedSigningKeys)
    }

    @Test
    fun `with no host keys a release build trusts no key at all`() {
        assertEquals(emptySet<String>(), HarivuTrustedSigningKeys.forHostEntries(emptyList()).kids)
    }

    @Test
    fun `the development fixture does not open in a release build`() {
        val error =
            assertThrows(HarivuProtectionException::class.java) {
                HarivuProtectedFixture.prepare(
                    context = RuntimeEnvironment.getApplication(),
                    opaqueId = HarivuProtectedFixture.OPAQUE_ID,
                    assets = HarivuProtectedFixtureAssets("fixture.epub", "fixture.jws"),
                )
            }

        assertEquals(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable, error.code)
    }
}
