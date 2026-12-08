package dk.nota.flutterreadium.protection

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class HarivuTrustedSigningKeysTest {
    private val point = ByteArray(65).also { it[0] = 0x04 }
    private val encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(point)

    @Test
    fun `parses kid=key entries`() {
        val keys = HarivuTrustedSigningKeys.parse(listOf("k1=$encoded", " k2 = $encoded "))

        assertEquals(setOf("k1", "k2"), keys.kids)
        assertArrayEquals(point, keys.publicKeyFor("k1"))
    }

    @Test
    fun `an unknown kid has no key`() {
        assertNull(HarivuTrustedSigningKeys.parse(listOf("k1=$encoded")).publicKeyFor("k3"))
    }

    @Test
    fun `an empty set trusts nothing`() {
        val keys = HarivuTrustedSigningKeys.parse(emptyList())

        assertEquals(emptySet<String>(), keys.kids)
    }

    @Test
    fun `malformed entries fail closed`() {
        for (bad in listOf(
            "no-separator",
            "=$encoded",
            "../x=$encoded",
            "k1=not base64!",
            "k1=" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(64)),
        )) {
            val error = assertThrows(bad, HarivuProtectionException::class.java) { HarivuTrustedSigningKeys.parse(listOf(bad)) }
            assertEquals(bad, HarivuProtectionErrorCode.OfflineAuthorizationUnavailable, error.code)
        }
    }

    @Test
    fun `a duplicated kid fails closed`() {
        val error =
            assertThrows(HarivuProtectionException::class.java) {
                HarivuTrustedSigningKeys.parse(listOf("k1=$encoded", "k1=$encoded"))
            }
        assertEquals(HarivuProtectionErrorCode.OfflineAuthorizationUnavailable, error.code)
    }

    @Test
    fun `merging keeps both sets and rejects a kid in both`() {
        val merged = HarivuTrustedSigningKeys.parse(listOf("k1=$encoded")).plus(mapOf("k2" to point))
        assertEquals(setOf("k1", "k2"), merged.kids)

        assertThrows(HarivuProtectionException::class.java) {
            HarivuTrustedSigningKeys.parse(listOf("k1=$encoded")).plus(mapOf("k1" to point))
        }
    }

    @Test
    fun `returned keys are copies`() {
        val keys = HarivuTrustedSigningKeys.parse(listOf("k1=$encoded"))
        keys.publicKeyFor("k1")!![1] = 9

        assertEquals(0.toByte(), keys.publicKeyFor("k1")!![1])
    }
}
