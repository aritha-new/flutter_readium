package dk.nota.flutterreadium.protection

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Debug builds keep the development device and trust the development signing key. */
class HarivuDevelopmentDebugTest {
    @Test
    fun `the development signing key decodes to an uncompressed P-256 point`() {
        val key = HarivuDevelopment.signingPublicKey()

        assertEquals(65, key.size)
        assertEquals(0x04, key[0].toInt())
    }

    @Test
    fun `debug builds trust the development key on top of the host's keys`() {
        val keys = HarivuTrustedSigningKeys.forHostEntries(emptyList())

        assertTrue(HarivuDevelopment.SIGNING_KEY_ID in keys.kids)
    }

    @Test
    fun `the development device keeps its recorded ids`() {
        assertEquals("harivu-dev-device-v1", HarivuDevelopment.DEVICE.deviceId)
        assertEquals("harivu-dev-device-key-v1", HarivuDevelopment.DEVICE.deviceKeyId)
    }
}
