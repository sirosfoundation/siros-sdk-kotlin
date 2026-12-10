// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials.interop

import com.nimbusds.jose.jwk.JWK
import java.security.MessageDigest
import java.util.Base64
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull

/**
 * The RFC 7638 required-member sets - the ONE table every surface that
 * canonicalizes or thumbprints a JWK reads (#480): EC, RSA and `oct` per
 * RFC 7638 §3.2, OKP per RFC 8037 §2 (`crv`, `kty`, `x`), AKP per
 * RFC 9964 §6 (`alg`, `kty`, `pub` - that lexicographic order, so `alg`
 * leads, unlike every other key type, because an AKP public key is raw
 * bytes whose meaning only `alg` fixes).
 *
 * The lists ARE the order RFC 7638 §3.3 hashes the members in -
 * lexicographic - so the one building a canonical form from them emits
 * it without sorting anything.
 *
 * This table is the same one wallet-core's `rfc7638_thumbprint`
 * (siros-wallet-core #353), go-wmp's `proof.JWKThumbprint` (#81),
 * wmp-js's `jwkThumbprint` (#64) and siros-wscd-manager's
 * `jwk_thumbprint` (#176) hash: a key's `kid` must be the same bytes on
 * every side of a handshake, whatever its key type. A key type missing
 * here has no thumbprint anywhere in the family - refusing, never
 * hashing the members that remain.
 */
internal val RFC7638_REQUIRED_MEMBERS: Map<String, List<String>> = linkedMapOf(
    "EC" to listOf("crv", "kty", "x", "y"),
    "RSA" to listOf("e", "kty", "n"),
    "oct" to listOf("k", "kty"),
    "OKP" to listOf("crv", "kty", "x"),
    "AKP" to listOf("alg", "kty", "pub"),
)

/**
 * The JWK SHA-256 thumbprint (RFC 7638): the base64url, unpadded digest
 * of the key's required members only, in their lexicographic order, with
 * no whitespace - the one thumbprint helper every site that names a key
 * by its RFC 7638 thumbprint calls, whatever the key type (#480).
 *
 * The required members are the key type's own - see
 * [RFC7638_REQUIRED_MEMBERS]. A JWK that also carries `alg`, `use`,
 * `kid` or WebCrypto bookkeeping (`ext`, `key_ops`) thumbprints exactly
 * like the same key without them (RFC 7638 §3.2.2), and a PRIVATE JWK
 * thumbprints as its public half (§3.2.1): no private member is in any
 * type's set, so it never reaches the hash input either way. A JWK of
 * any other key type has no thumbprint, and a JWK missing - or carrying
 * a non-string value for - one of its type's members has no thumbprint
 * at all: never one over the members that remain.
 *
 * @throws IllegalStateException for a `kty` whose members no thumbprint
 *   names, or a required member that is absent or not a string - the
 *   same idiom [canonicalPublicJwk] uses for a JWK it cannot
 *   canonicalize. Callers that can fail already wrap this in
 *   `runCatching`.
 */
fun jwkThumbprint(publicKeyJwk: JsonObject): String {
    val kty = (publicKeyJwk["kty"] as? JsonPrimitive)?.contentOrNull
    val required = RFC7638_REQUIRED_MEMBERS[kty]
        ?: error("the key type '$kty' has no thumbprint members (RFC 7638 §3.2)")
    // The canonical form (RFC 7638 §3.1, §3.3): the required members
    // only, in the table's lexicographic order, no whitespace, every
    // one of them a string. Member names and thumbprint member values
    // are registered, printable-ASCII names and base64url strings
    // (RFC 7638 §6), so nothing in the input needs escaping.
    val canonical = buildJsonObject {
        for (name in required) {
            val member = (publicKeyJwk[name] as? JsonPrimitive)?.takeIf { it.isString }
                ?: error("the $kty JWK has no '$name' member (RFC 7638 §3.2) - a thumbprint over the members that remain would not identify the key")
            put(name, member)
        }
    }
    val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toString().toByteArray(Charsets.UTF_8))
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
}

/** [jwkThumbprint] over a JWK given as a JSON string. */
fun jwkThumbprint(publicKeyJwkJson: String): String =
    jwkThumbprint(kotlinx.serialization.json.Json.parseToJsonElement(publicKeyJwkJson).let {
        it as? JsonObject ?: error("a JWK is a JSON object, not a ${it::class.simpleName}")
    })

/**
 * [jwkThumbprint] over a Nimbus [JWK] - the same one table, so a key one
 * caller holds parsed and another holds as JSON thumbs to the same
 * bytes. For EC, RSA, `oct` and OKP keys this equals Nimbus's own
 * `computeThumbprint` (its required-params table is the same); it
 * extends to AKP keys, which Nimbus cannot parse (RFC 9964's `kty`
 * postdates it), and it keeps the refusal for everything else.
 */
fun jwkThumbprint(key: JWK): String = jwkThumbprint(nimbusJwkToJson(key))

/** A Nimbus JWK's members as a kotlinx [JsonObject], values carried over faithfully. */
private fun nimbusJwkToJson(key: JWK): JsonObject {
    val members = key.toJSONObject()
    return buildJsonObject {
        for ((name, value) in members) {
            put(name, nimbusMemberToJson(value))
        }
    }
}

/** One Nimbus JWK member value as its JSON element. */
private fun nimbusMemberToJson(value: Any?): JsonElement = when (value) {
    is String -> JsonPrimitive(value)
    is Long -> JsonPrimitive(value)
    is Int -> JsonPrimitive(value)
    is Boolean -> JsonPrimitive(value)
    null -> JsonNull
    is List<*> -> buildJsonArray { for (item in value) add(nimbusMemberToJson(item)) }
    is Map<*, *> -> buildJsonObject {
        for ((name, item) in value) {
            put(name as String, nimbusMemberToJson(item))
        }
    }
    // Nimbus emits these for a few members (e.g. `x5t` as Base64URL);
    // none of them is a thumbprint member, so their exact JSON shape
    // never reaches a hash input - string form is faithful enough.
    else -> JsonPrimitive(value.toString())
}
