// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import org.siros.sdk.credentials.CredentialUtils
import org.siros.sdk.credentials.DisclosureClaimPath
import java.security.MessageDigest
import java.util.Base64

/** Selects SD-JWT disclosures by their signed placement path, not just their leaf name. */
internal object SdJwtDisclosureFilter {
    private data class Disclosure(val segment: String, val name: String?, val value: JsonElement)
    private data class Placement(val disclosure: Disclosure, val path: List<String>)

    fun select(credential: String, disclosedClaims: List<String>?): List<String> {
        val parts = credential.split("~")
        val disclosures = parts.drop(1).filter { it.isNotEmpty() }
        if (disclosedClaims == null) return disclosures
        if (disclosedClaims.isEmpty()) return emptyList()

        val legacyNames = disclosedClaims.filter { DisclosureClaimPath.decode(it) == null }.toSet()
        val requestedPaths = disclosedClaims.mapNotNull(DisclosureClaimPath::decode)
        val placements = placements(parts.first(), disclosures.mapNotNull(::decode))
        val selected = disclosures.filter { segment ->
            val placement = placements[segment]
            if (placement != null) {
                (placement.disclosure.name in legacyNames) || requestedPaths.any { requested ->
                    pathsOverlap(requested, placement.path)
                }
            } else if (requestedPaths.isNotEmpty()) {
                // A structured selection may never fall back to a leaf-only guess.
                false
            } else {
                // Backwards-compatible leaf filtering for direct keystore callers.
                decode(segment)?.name in legacyNames
            }
        }

        // A disclosure is an indivisible, digest-signed byte string. Including
        // one for a nested selection also reveals every plaintext sibling in
        // its value. An ancestor is therefore safe only when the selection
        // authorizes its complete plaintext exposure closure.
        require(selected.all { segment ->
            val placement = placements[segment] ?: return@all true
            placement.disclosure.name in legacyNames || plaintextLeaves(placement.disclosure.value, placement.path).all { exposed ->
                requestedPaths.any { requested -> covers(requested, exposed) }
            }
        }) { "The selection would expose plaintext claims outside the consented paths" }
        return selected
    }

    private fun plaintextLeaves(value: JsonElement, path: List<String>): List<List<String>> = when (value) {
        is JsonObject -> {
            if (value.size == 1 && value["..."] is JsonPrimitive) {
                emptyList()
            } else {
                value.filterKeys { it != "_sd" && it != "_sd_alg" }.flatMap { (name, child) ->
                    plaintextLeaves(child, path + name)
                }
            }
        }
        is JsonArray -> value.flatMapIndexed { index, child -> plaintextLeaves(child, path + index.toString()) }
        else -> listOf(path)
    }

    private fun covers(selected: List<String>, exposed: List<String>): Boolean =
        selected.size <= exposed.size && selected == exposed.take(selected.size)

    private fun pathsOverlap(a: List<String>, b: List<String>): Boolean {
        val shortest = minOf(a.size, b.size)
        return a.take(shortest) == b.take(shortest)
    }

    private fun decode(segment: String): Disclosure? {
        return try {
            val text = String(Base64.getUrlDecoder().decode(segment), Charsets.UTF_8)
            val array = kotlinx.serialization.json.Json.parseToJsonElement(text) as? JsonArray ?: return null
            when (array.size) {
                2 -> Disclosure(segment, null, array[1])
                3 -> Disclosure(
                    segment,
                    (array[1] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull ?: return null,
                    array[2],
                )
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    /** Map disclosure segment to the path at which the issuer's `_sd`/`...` digest places it. */
    private fun placements(issuerJwt: String, disclosures: List<Disclosure>): Map<String, Placement> {
        val payload = CredentialUtils.parseJwtPayload(issuerJwt) ?: return emptyMap()
        if ((payload["_sd_alg"] as? JsonPrimitive)?.contentOrNull?.let { it != "sha-256" } == true) return emptyMap()
        val byDigest = disclosures.map { disclosure ->
            val digest = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(disclosure.segment.toByteArray(Charsets.US_ASCII)),
            )
            digest to disclosure
        }.toMap()
        val result = mutableMapOf<String, Placement>()

        fun walk(element: JsonElement, prefix: List<String>) {
            when (element) {
                is JsonObject -> {
                    val digests = (element["_sd"] as? JsonArray)?.mapNotNull {
                        (it as? JsonPrimitive)?.contentOrNull
                    }.orEmpty()
                    for (digest in digests) {
                        val disclosure = byDigest[digest] ?: continue
                        val name = disclosure.name ?: continue
                        val path = prefix + name
                        result[disclosure.segment] = Placement(disclosure, path)
                        walk(disclosure.value, path)
                    }
                    for ((name, value) in element) {
                        if (name != "_sd" && name != "_sd_alg") walk(value, prefix + name)
                    }
                }
                is JsonArray -> element.forEachIndexed { index, value ->
                    val digest = (value as? JsonObject)?.get("...")?.let { (it as? JsonPrimitive)?.contentOrNull }
                    val disclosure = digest?.let(byDigest::get)
                    if (disclosure != null) {
                        val path = prefix + index.toString()
                        result[disclosure.segment] = Placement(disclosure, path)
                        walk(disclosure.value, path)
                    } else {
                        walk(value, prefix + index.toString())
                    }
                }
                else -> Unit
            }
        }
        walk(payload, emptyList())
        return result
    }
}
