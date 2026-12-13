// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.SignedJWT
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.security.MessageDigest
import java.util.Base64

/** Independent pre-storage authentication of an SD-JWT VC and all delivered disclosures. */
internal class SdJwtIssuerVerifier(
    private val resolveIssuerKey: suspend (issuer: String, kid: String?) -> JWK?,
) {
    suspend fun refusal(raw: String, expectedIssuer: String?, expectedVct: String?): String? {
        val jwt = runCatching { SignedJWT.parse(raw.substringBefore('~')) }.getOrNull()
            ?: return "Issued SD-JWT could not be parsed"
        val algorithm = jwt.header.algorithm?.name
        if (algorithm !in ALLOWED_ALGORITHMS) return "Issued SD-JWT uses a disallowed signature algorithm"
        jwt.header.type?.type?.let {
            if (it !in SD_JWT_TYPES) return "Issued SD-JWT has an unexpected JOSE type"
        }
        val issuer = jwt.jwtClaimsSet.issuer
        if (expectedIssuer.isNullOrBlank() || issuer != expectedIssuer) {
            return "Issued SD-JWT issuer does not match the authorised issuer"
        }
        val vct = jwt.jwtClaimsSet.getStringClaim("vct")
        if (vct.isNullOrBlank() || (expectedVct != null && vct != expectedVct)) {
            return "Issued SD-JWT type does not match the authorised credential type"
        }
        disclosureRefusal(raw, jwt.payload.toJSONObject())?.let { return it }
        val key = resolveIssuerKey(issuer, jwt.header.keyID)
            ?: return "The issued SD-JWT issuer key could not be resolved"
        val verifier = runCatching { verifierFor(key) }.getOrNull()
            ?: return "The issued SD-JWT issuer key type is unsupported"
        if (!runCatching { jwt.verify(verifier) }.getOrDefault(false)) {
            return "Issued SD-JWT issuer signature verification failed"
        }
        return null
    }

    private fun verifierFor(jwk: JWK): JWSVerifier = when (jwk) {
        is ECKey -> ECDSAVerifier(jwk)
        is RSAKey -> RSASSAVerifier(jwk)
        else -> throw IllegalArgumentException("unsupported issuer key")
    }

    companion object {
        private val ALLOWED_ALGORITHMS = setOf(
            "ES256", "ES384", "ES512",
            "RS256", "RS384", "RS512",
            "PS256", "PS384", "PS512",
        )
        private val SD_JWT_TYPES = setOf("dc+sd-jwt", "vc+sd-jwt")

        /** Every delivered disclosure must decode and be bound by a signed digest. */
        internal fun disclosureRefusal(raw: String, payload: Map<String, Any?>): String? {
            if (raw.substringBefore('~').isEmpty()) return "Issued SD-JWT has no issuer JWT"
            val sdAlg = payload["_sd_alg"] as? String
            if (sdAlg != null && sdAlg != "sha-256") return "Issued SD-JWT uses an unsupported disclosure digest"
            val signedDigests = mutableSetOf<String>()
            fun walk(value: Any?) {
                when (value) {
                    is Map<*, *> -> {
                        (value["_sd"] as? List<*>)?.forEach {
                            (it as? String)?.let(signedDigests::add)
                        }
                        value["..."]?.let { if (it is String) signedDigests += it }
                        value.forEach { (key, child) -> if (key != "_sd" && key != "...") walk(child) }
                    }
                    is List<*> -> value.forEach(::walk)
                }
            }
            walk(payload)
            val delivered = raw.split('~').drop(1).filter { it.isNotEmpty() }
            val seen = mutableSetOf<String>()
            for (segment in delivered) {
                if (!seen.add(segment)) return "Issued SD-JWT contains a duplicate disclosure"
                val decoded = runCatching {
                    String(Base64.getUrlDecoder().decode(segment), Charsets.UTF_8)
                }.getOrNull() ?: return "Issued SD-JWT contains an unreadable disclosure"
                val array = runCatching {
                    kotlinx.serialization.json.Json.parseToJsonElement(decoded) as? JsonArray
                }.getOrNull() ?: return "Issued SD-JWT contains a malformed disclosure"
                if (array.size !in 2..3) return "Issued SD-JWT contains a wrongly shaped disclosure"
                if (array.size == 3 && (array[1] as? JsonPrimitive)?.isString != true) {
                    return "Issued SD-JWT disclosure has no valid claim name"
                }
                val digest = Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(segment.toByteArray(Charsets.US_ASCII)),
                )
                if (digest !in signedDigests) return "Issued SD-JWT disclosure is not bound by the issuer signature"
            }
            return null
        }
    }
}
