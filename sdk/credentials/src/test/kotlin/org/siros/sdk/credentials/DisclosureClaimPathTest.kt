package org.siros.sdk.credentials

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DisclosureClaimPathTest {
    @Test
    fun `round trip preserves every segment without separator ambiguity`() {
        val path = listOf("org.example:namespace/with.dots", "given:name/1.2", "leaf")
        assertEquals(path, DisclosureClaimPath.decode(DisclosureClaimPath.encode(path)))
        assertNull(DisclosureClaimPath.decode("given_name"))
    }

    @Test
    fun `malformed encoded paths are not treated as structured selections`() {
        assertNull(DisclosureClaimPath.decode("dcql-path-v1:5:abc"))
        assertNull(DisclosureClaimPath.decode("dcql-path-v1:x:value"))
        assertNull(DisclosureClaimPath.decode("dcql-path-v1:"))
    }
}
