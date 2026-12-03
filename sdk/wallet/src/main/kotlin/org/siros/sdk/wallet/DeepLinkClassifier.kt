// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import android.net.Uri

/**
 * Classification of an incoming deep link URI.
 *
 * Host apps should call [classifyDeepLink] to determine how to handle an
 * incoming URI rather than performing their own string matching.
 */
sealed class DeepLinkType {
    /** OAuth authorization callback with code and state parameters, and
     *  the response's `iss` (RFC 9207) when the redirect carried one. */
    data class AuthCallback(val code: String, val state: String, val iss: String? = null) : DeepLinkType()

    /** OID4VCI credential offer (issuance flow). */
    data class CredentialOffer(val uri: String) : DeepLinkType()

    /** OID4VP presentation request. */
    data class PresentationRequest(val uri: String) : DeepLinkType()

    /**
     * A WMP invitation (issue #77): the out-of-band bootstrap for a
     * wallet-to-wallet session — the `wmp://invite?data=<base64url>` QR /
     * deep-link form, or the `https://<provider>/wmp/invite#<base64url>`
     * fallback. The wallet consumes it single-use
     * ([SirosWallet.consumeInvitation]).
     */
    data class Invitation(val uri: String) : DeepLinkType()

    /** URI does not match any known wallet protocol. */
    object Unknown : DeepLinkType()
}

/**
 * Classify a deep link URI for wallet protocol routing.
 *
 * Validates and categorizes incoming URIs using proper scheme/host/parameter
 * parsing rather than substring matching, preventing overly permissive
 * acceptance of attacker-controlled URLs.
 *
 * @param uri The incoming Android [Uri].
 * @param redirectScheme The custom scheme configured for OAuth callbacks.
 * @return A [DeepLinkType] indicating how the URI should be handled.
 */
fun classifyDeepLink(uri: Uri, redirectScheme: String): DeepLinkType {
    return classifyDeepLink(uri.toString(), redirectScheme)
}

/**
 * Classify a deep link URI string for wallet protocol routing.
 *
 * This overload accepts a plain string and uses [java.net.URI] for parsing,
 * making it usable in unit tests without Robolectric.
 *
 * @param uriString The incoming URI string.
 * @param redirectScheme The custom scheme configured for OAuth callbacks.
 * @return A [DeepLinkType] indicating how the URI should be handled.
 */
fun classifyDeepLink(uriString: String, redirectScheme: String): DeepLinkType {
    val jUri = try {
        java.net.URI(uriString)
    } catch (_: Exception) {
        return DeepLinkType.Unknown
    }

    val scheme = jUri.scheme?.lowercase() ?: return DeepLinkType.Unknown

    // 1. OAuth callback: custom-scheme://callback?code=...&state=...
    if (scheme == redirectScheme.lowercase() && jUri.host == "callback") {
        val params = parseQueryParams(jUri.rawQuery)
        val code = params["code"]
        val state = params["state"]
        if (code != null && state != null) {
            return DeepLinkType.AuthCallback(code = code, state = state, iss = params["iss"])
        }
        // An issuer that requires a presentation before it will issue - a
        // company credential that must be authorised by presenting a PID, say -
        // sends the OpenID4VP request to the redirect_uri the wallet gave it,
        // which is this same callback. It arrives with the request rather than
        // an authorization code, and used to be discarded here, leaving the
        // issuance parked at the authorization step until it timed out.
        //
        // Same rule as the https case below, and the request is normalised to
        // the wallet-scheme form the presentation flow parses; the parameters
        // are not trusted any further for arriving on this URI than they would
        // be on any other - the request object is fetched and verified exactly
        // as it is for openid4vp://.
        if (params.containsKey("request_uri") || params.containsKey("client_id")) {
            return DeepLinkType.PresentationRequest(uri = "openid4vp://?" + (jUri.rawQuery ?: ""))
        }
        // And the same for an offer. An issuer that knows the wallet by its
        // registered redirect URI - which is how a same-device offer chooser
        // hands one to an installed app - sends the offer here rather than to
        // `openid-credential-offer:`. Without this the offer was Unknown, and
        // an app that falls back to presentation for anything it cannot place
        // sent it down the wrong flow entirely.
        if (params.containsKey("credential_offer") || params.containsKey("credential_offer_uri")) {
            return DeepLinkType.CredentialOffer(uri = uriString)
        }
        return DeepLinkType.Unknown
    }

    // 2. OID4VCI: openid-credential-offer://...
    if (scheme == "openid-credential-offer") {
        return DeepLinkType.CredentialOffer(uri = uriString)
    }

    // 3. OID4VP: openid4vp://... or mdoc-openid4vp://... (ISO 18013-7 Annex
    // B's mdoc-specific scheme, same wire shape as plain OID4VP).
    if (scheme == "openid4vp" || scheme == "mdoc-openid4vp") {
        return DeepLinkType.PresentationRequest(uri = uriString)
    }

    // 4. HAIP presentation: haip://... (early draft scheme) or haip-vp://...
    // (HAIP 1.0 final's replacement - see the manifest's intent-filter comment
    // for why both are still recognized).
    if (scheme == "haip" || scheme == "haip-vp") {
        return DeepLinkType.PresentationRequest(uri = uriString)
    }

    // 5. HAIP issuance: haip-vci://... (HAIP 1.0 final).
    if (scheme == "haip-vci") {
        return DeepLinkType.CredentialOffer(uri = uriString)
    }

    // 4b. WMP invitation (issue #77): wmp://invite?data=<base64url> — the
    // QR/deep-link form the engine's POST /wmp/invitation answers.
    if (scheme == "wmp" && jUri.host == "invite") {
        return DeepLinkType.Invitation(uri = uriString)
    }

    // 5. HTTPS with OID4VCI/OID4VP query parameters
    if (scheme == "https" || scheme == "http") {
        // The invitation's HTTPS fallback form first (issue #77):
        // https://<provider>/wmp/invite#<base64url> — the provider's own
        // domain, the path the engine publishes, the data in the
        // fragment.
        val path = jUri.path?.lowercase() ?: ""
        if (path.endsWith("/wmp/invite") && !jUri.rawQuery.isNullOrEmpty()) {
            return DeepLinkType.Invitation(uri = uriString)
        }
        if (path.endsWith("/wmp/invite") && uriString.contains('#')) {
            return DeepLinkType.Invitation(uri = uriString)
        }
        val params = parseQueryParams(jUri.rawQuery)
        if (params.containsKey("credential_offer_uri") ||
            params.containsKey("credential_offer")
        ) {
            return DeepLinkType.CredentialOffer(uri = uriString)
        }
        if (params.containsKey("request_uri") ||
            params.containsKey("client_id")
        ) {
            return DeepLinkType.PresentationRequest(uri = uriString)
        }
    }

    return DeepLinkType.Unknown
}

internal fun parseQueryParams(query: String?): Map<String, String> {
    if (query.isNullOrEmpty()) return emptyMap()
    return query.split("&").associate { param ->
        val parts = param.split("=", limit = 2)
        val key = java.net.URLDecoder.decode(parts[0], "UTF-8")
        val value = if (parts.size > 1) java.net.URLDecoder.decode(parts[1], "UTF-8") else ""
        key to value
    }
}
