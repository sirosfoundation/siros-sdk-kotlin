// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.siros.sdk.credentials.DisclosureClaimPath

class SdJwtDisclosureFilterTest {
    /** Security audit fix: selecting a nested claim cannot reveal its plaintext siblings. */
    @Test
    fun nestedObjectSelectionRefusesPlaintextSiblingExposure() {
        val address = disclosure("""["address-salt","address",{"street":"1 Main St","city":"Stockholm","national_id":"SE-12345678"}]""")
        val credential = credential(JsonObject(mapOf("_sd" to JsonArray(listOf(JsonPrimitive(digest(address)))))), address)

        assertThrows(IllegalArgumentException::class.java) {
            SdJwtDisclosureFilter.select(credential, listOf(path("address", "street")))
        }

        assertEquals(listOf(address), SdJwtDisclosureFilter.select(
            credential,
            listOf(path("address", "street"), path("address", "city"), path("address", "national_id")),
        ))
    }

    @Test
    fun nestedArrayElementSelectionRefusesPlaintextSiblingExposure() {
        val element = disclosure("""["element-salt",{"street":"1 Main St","national_id":"SE-12345678"}]""")
        val credential = credential(
            JsonObject(mapOf("addresses" to JsonArray(listOf(JsonObject(mapOf("..." to JsonPrimitive(digest(element)))))))),
            element,
        )

        assertThrows(IllegalArgumentException::class.java) {
            SdJwtDisclosureFilter.select(credential, listOf(path("addresses", "0", "street")))
        }

        assertEquals(listOf(element), SdJwtDisclosureFilter.select(credential, listOf(path("addresses", "0"))))
    }

    private fun disclosure(json: String): String = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(json.toByteArray(Charsets.UTF_8))

    private fun digest(disclosure: String): String = Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(disclosure.toByteArray(Charsets.US_ASCII)),
    )

    private fun credential(payload: JsonElement, vararg disclosures: String): String {
        val encode = { value: String -> Base64.getUrlEncoder().withoutPadding().encodeToString(value.toByteArray()) }
        return "${encode("{\"alg\":\"ES256\"}")}.${encode(payload.toString())}.sig~" +
            disclosures.joinToString("") { "$it~" }
    }

    private fun path(vararg components: String): String = DisclosureClaimPath.encode(components.toList())
}
