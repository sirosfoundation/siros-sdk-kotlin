// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import org.siros.sdk.credentials.NonDisclosurePolicy
import org.siros.sdk.wallet.dcapi.ExpectedOriginsMode
import org.siros.sdk.wallet.dcapi.DCAPIRequestRules

/** Which claims the wallet never matches, registers, presents or displays; see [WalletConfig.nonDisclosurePolicy]. */
enum class NonDisclosureMode(val policy: NonDisclosurePolicy) {
    /** The built-in protection of the nym_auth `ssc` and `psc`. */
    DEFAULT(NonDisclosurePolicy.DEFAULT),

    /** No protected claims anywhere. For testing only. */
    NONE(NonDisclosurePolicy.NONE),
}

/** Which DC API requests must be signed and name the calling origin; see [WalletConfig.dcApiRequiresSignedRequest]. */
enum class SignedRequestRule {
    /**
     * Only a request with a `zkp_req` query (the default). A proof-format request is never
     * answerable by this wallet - the ZKP capability is the Rust wallet core's - but a
     * request naming the format still carries the signed-request requirement.
     */
    CIRCUIT_ZK_ONLY,

    /** Every request. */
    ALWAYS,
}

/**
 * The wallet's request-handling policy as plain data, for a host that lets
 * the user (or a deployment) choose it: [applyTo] turns it into the
 * [WalletConfig] fields it governs. A wallet reads its [WalletConfig] once,
 * at construction, so a change takes effect on the next wallet a host
 * builds.
 *
 * The defaults reproduce [WalletConfig]'s own defaults.
 */
data class WalletPolicyOptions(
    val nonDisclosure: NonDisclosureMode = NonDisclosureMode.DEFAULT,
    val expectedOrigins: ExpectedOriginsMode = ExpectedOriginsMode.REQUIRED,
    val signedRequest: SignedRequestRule = SignedRequestRule.CIRCUIT_ZK_ONLY,
) {
    /**
     * [base] with this policy applied.
     */
    fun applyTo(base: WalletConfig): WalletConfig = base.copy(
        nonDisclosurePolicy = nonDisclosure.policy,
        dcApiExpectedOrigins = expectedOrigins,
        dcApiRequiresSignedRequest = when (signedRequest) {
            SignedRequestRule.CIRCUIT_ZK_ONLY -> DCAPIRequestRules.DEFAULT_REQUIRES_SIGNED_REQUEST
            SignedRequestRule.ALWAYS -> ALWAYS_SIGNED
        },
    )

    /**
     * The options as flat strings, for a host that persists them (shared
     * preferences, a settings file). [fromStored] reads them back.
     */
    fun toStored(): Map<String, String> = mapOf(
        KEY_NON_DISCLOSURE to nonDisclosure.name,
        KEY_EXPECTED_ORIGINS to expectedOrigins.name,
        KEY_SIGNED_REQUEST to signedRequest.name,
    )

    companion object {
        private const val KEY_NON_DISCLOSURE = "non_disclosure"
        private const val KEY_EXPECTED_ORIGINS = "expected_origins"
        private const val KEY_SIGNED_REQUEST = "signed_request"

        private val ALWAYS_SIGNED: (kotlinx.serialization.json.JsonObject?) -> Boolean = { true }

        /**
         * Reads what [toStored] wrote, through [get]. A value that is missing or not
         * recognised falls back to the default for that one option, so a stale or
         * damaged setting never blocks the wallet from starting.
         */
        fun fromStored(get: (String) -> String?): WalletPolicyOptions {
            val d = WalletPolicyOptions()
            return WalletPolicyOptions(
                nonDisclosure = get(KEY_NON_DISCLOSURE).asEnum<NonDisclosureMode>() ?: d.nonDisclosure,
                expectedOrigins = get(KEY_EXPECTED_ORIGINS).asEnum<ExpectedOriginsMode>() ?: d.expectedOrigins,
                signedRequest = get(KEY_SIGNED_REQUEST).asEnum<SignedRequestRule>() ?: d.signedRequest,
            )
        }

        private inline fun <reified E : Enum<E>> String?.asEnum(): E? =
            this?.let { name -> enumValues<E>().firstOrNull { it.name == name } }
    }
}
