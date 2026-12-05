// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials

import com.upokecenter.cbor.CBORObject
import java.time.LocalDate
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit
import java.util.Base64
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull

/**
 * The FROZEN bbs_cd spine: the plan model, the rulebook v0.4 rules and the
 * response self-checks that [org.siros.sdk.keystore.BbsCdPresenter] - the
 * SDK's experimental `bbs_cd` (BBS-CD) presenter - compiles and tests
 * against.
 *
 * The ZKP retirement (the pre-core Kotlin proof stack's deletion) removed
 * the wallet's whole `zkp_req` pipeline from this SDK: the planner, the
 * mso_mdoc validator, the predicate declarations, the pseudonym derivation,
 * the circuit catalog and the presenter that served the nym_auth flow. The
 * Rust wallet core owns all of it now. This file is what could NOT go with
 * them: the review's P2 item 9 keeps `BbsProofSystem`/`BbsCdPresenter`
 * frozen "until the core lands the BBS-CD system (item 6), then retire them
 * with the rest of §6", and the frozen presenter needs exactly these
 * types. They are reduced to the `bbs_cd` source format (the mso_mdoc
 * branches are gone with the mdoc ZK path) and carry no nym_auth flow: no
 * planner, no circuit source, no witness chain, no consent building.
 *
 * When the core lands BBS-CD and the presenter retires (the review's P1
 * item 6), this file goes with it.
 */

/** One function of a bbs_cd request: its id, the handle its result is returned under, and its raw parameters. */
data class CircuitZkFunction(
    val id: String,
    val handle: String,
    val params: kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(emptyMap()),
)

/**
 * A request's circuit list: the verifier's two independent lists
 * (`proof_system_values`, `system_id_values`), kept as two lists. A list the
 * verifier did not send is null and constrains nothing, and a list sent empty admits nothing.
 */
data class CircuitZkCircuitFilter(val proofSystems: List<String>?, val circuitIds: List<String>?)

/**
 * What a bbs_cd credential query asks for, as plain data: the plan, without
 * its types. [circuitFilter] is the verifier's own list of acceptable
 * circuits: null means the verifier named none (nothing can be answered -
 * fail closed), and an EMPTY list in either of its two lists means it named
 * an empty list, which nothing satisfies. [raw] is the credential query the
 * plan was made from.
 */
data class CircuitZkPlan(
    val functions: List<CircuitZkFunction>,
    val circuitFilter: CircuitZkCircuitFilter? = null,
    val raw: kotlinx.serialization.json.JsonObject = kotlinx.serialization.json.JsonObject(emptyMap()),
) {
    /**
     * `meta.source_format`: the format of the attestation the proof is made over. For the frozen
     * bbs_cd presenter only `"bbs_cd"` is answerable; a plan without the member is read as none.
     */
    val sourceFormat: String?
        get() = ((raw["meta"] as? kotlinx.serialization.json.JsonObject)?.get("source_format") as? JsonPrimitive)?.takeIf { it.isString }?.content
}

/** The verdict on a plan. [AccessDenied.ruleId] is for local logs and tests only. */
sealed interface CircuitZkVerdict {
    /** The plan is satisfiable. */
    object Ok : CircuitZkVerdict

    /** The plan is not. */
    class AccessDenied(val ruleId: String? = null) : CircuitZkVerdict
}

/** Where the bbs_cd rules run. Injected into the frozen presenter. */
fun interface CircuitZkRequestValidator {
    /** The verdict for [plan]. */
    fun validate(plan: CircuitZkPlan): CircuitZkVerdict
}

/** A rule over the whole plan: [holds] false makes the request unsatisfiable, reported as [id]. */
class CircuitZkPlanRule(val id: String, val holds: (CircuitZkPlan) -> Boolean)

/** A rule over one function item of the plan. */
class CircuitZkFunctionRule(val id: String, val holds: (CircuitZkFunction) -> Boolean)

/**
 * The rules of one function id: at most [maxItems] items per request (null =
 * unlimited, rule id [countRuleId]) and the [rules] each item must satisfy.
 */
class CircuitZkFunctionRules(
    val maxItems: Int?,
    val countRuleId: String,
    val rules: List<CircuitZkFunctionRule>,
)

/**
 * The rulebook v0.4 rules as the frozen bbs_cd presenter needs them: the
 * plan rules and the `pseudonym`/`age_check` function rules for the
 * `bbs_cd` source format only. The rule ids are the stable codes of the
 * matcher's `zkp_req` vectors. A function id that is not a key of
 * [functions] is a known function; any other function id is unsatisfiable.
 */
class CircuitZkRuleSet(
    val planRules: List<CircuitZkPlanRule>,
    val functions: Map<String, CircuitZkFunctionRules>,
) {
    companion object {
        const val PSEUDONYM = "pseudonym"
        const val AGE_CHECK = "age_check"

        /** The one source format of this rule set. */
        private const val SOURCE_FORMAT = "bbs_cd"
        private const val PRF_HASHDH = "hashdh-bls12381g1"
        private const val SSC_CONFIG = "known-offender-matching-ssc"

        /** How a pseudonym config uses `verifier_input` and `verifier_context` (rulebook v0.4). */
        class PseudonymConfig(val id: String, val usesVerifierInput: Boolean, val requiresVerifierContext: Boolean)

        /** The rulebook's configurations. */
        val RULEBOOK_PSEUDONYM_CONFIGS: List<PseudonymConfig> = listOf(
            PseudonymConfig("known-offender-matching-ssc", usesVerifierInput = true, requiresVerifierContext = false),
            PseudonymConfig("known-offender-matching-psc", usesVerifierInput = true, requiresVerifierContext = false),
            PseudonymConfig("account-recovery-ssc", usesVerifierInput = true, requiresVerifierContext = true),
            PseudonymConfig("user-managed-pseudonym-xsite-ssc", usesVerifierInput = false, requiresVerifierContext = false),
        )

        private const val MAX_CONTEXT_BYTES = 64
        private val FULL_DATE = Regex("\\d{4}-\\d{2}-\\d{2}")

        /** A strict RFC 3339 full-date (`YYYY-MM-DD`), or null. */
        private fun date(s: String?): LocalDate? =
            s?.takeIf { FULL_DATE.matches(it) }?.let { try { LocalDate.parse(it) } catch (e: DateTimeParseException) { null } }

        private fun str(params: kotlinx.serialization.json.JsonObject, key: String): String? =
            (params[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

        /** The rulebook v0.4 rules for the `bbs_cd` source format. */
        fun rulebookV04BbsCd(pseudonymConfigs: List<PseudonymConfig> = RULEBOOK_PSEUDONYM_CONFIGS): CircuitZkRuleSet {
            val byId = pseudonymConfigs.associateBy { it.id }
            return CircuitZkRuleSet(
                planRules = listOf(
                    CircuitZkPlanRule("source_format_unsupported") { plan -> plan.sourceFormat == SOURCE_FORMAT },
                    CircuitZkPlanRule("meta_type_value_invalid") { plan ->
                        val meta = plan.raw["meta"] as? kotlinx.serialization.json.JsonObject
                        // Exactly the type value of the source format, and never `vct_values`.
                        meta != null && !meta.containsKey("vct_values") &&
                            meta.containsKey("schema_id_value") && !meta.containsKey("doctype_value")
                    },
                    CircuitZkPlanRule("holder_binding_waived") { plan ->
                        val v = plan.raw["require_cryptographic_holder_binding"]
                        v == null || (v is JsonPrimitive && !v.isString && v.booleanOrNull == true)
                    },
                ),
                functions = mapOf(
                    PSEUDONYM to CircuitZkFunctionRules(
                        maxItems = 1,
                        countRuleId = "pseudonym_repeated",
                        rules = listOf(
                            CircuitZkFunctionRule("pseudonym_config_missing") { f -> f.params.containsKey("config") },
                            CircuitZkFunctionRule("pseudonym_config_unknown") { f -> str(f.params, "config")?.let { it in byId } == true },
                            CircuitZkFunctionRule("pseudonym_ver_missing") { f -> f.params.containsKey("ver") },
                            CircuitZkFunctionRule("pseudonym_ver_unsupported") { f ->
                                val ver = f.params["ver"] as? JsonPrimitive
                                ver != null && !ver.isString && ver.content == "1"
                            },
                            CircuitZkFunctionRule("pseudonym_prf_missing") { f -> f.params.containsKey("prf") },
                            CircuitZkFunctionRule("pseudonym_prf_unsupported") { f ->
                                str(f.params, "prf") == PRF_HASHDH && str(f.params, "config") == SSC_CONFIG
                            },
                            CircuitZkFunctionRule("verifier_context_invalid") { f ->
                                val cfg = byId[str(f.params, "config")] ?: return@CircuitZkFunctionRule true
                                if (cfg.requiresVerifierContext != f.params.containsKey("verifier_context")) return@CircuitZkFunctionRule false
                                if (!f.params.containsKey("verifier_context")) return@CircuitZkFunctionRule true
                                val bytes = str(f.params, "verifier_context")?.toByteArray(Charsets.UTF_8)?.size
                                bytes != null && bytes in 1..MAX_CONTEXT_BYTES
                            },
                        ),
                    ),
                    AGE_CHECK to CircuitZkFunctionRules(
                        maxItems = 1,
                        countRuleId = "age_check_repeated",
                        rules = listOf(
                            CircuitZkFunctionRule("age_check_no_bound") { f ->
                                f.params.containsKey("ge") || f.params.containsKey("le")
                            },
                            CircuitZkFunctionRule("age_check_bad_date") { f ->
                                (str(f.params, "ge") == null || date(str(f.params, "ge")) != null) &&
                                    (str(f.params, "le") == null || date(str(f.params, "le")) != null)
                            },
                            CircuitZkFunctionRule("age_check_inverted") { f ->
                                val lo = date(str(f.params, "ge")) ?: return@CircuitZkFunctionRule true
                                val hi = date(str(f.params, "le")) ?: return@CircuitZkFunctionRule true
                                !hi.isBefore(lo)
                            },
                            CircuitZkFunctionRule("age_check_span_too_short") { f ->
                                val lo = date(str(f.params, "ge")) ?: return@CircuitZkFunctionRule true
                                val hi = date(str(f.params, "le")) ?: return@CircuitZkFunctionRule true
                                ChronoUnit.DAYS.between(lo, hi) + 1 >= 365
                            },
                        ),
                    ),
                ),
            )
        }
    }
}

/**
 * The rulebook v0.4 satisfiability rules for a planned bbs_cd request, as the frozen presenter's
 * default [CircuitZkRequestValidator]. Every failure is [CircuitZkVerdict.AccessDenied]; its
 * `ruleId` is for local logs and tests, never the verifier.
 */
class RulebookCircuitZkValidator(
    private val rules: CircuitZkRuleSet = CircuitZkRuleSet.rulebookV04BbsCd(),
) : CircuitZkRequestValidator {
    override fun validate(plan: CircuitZkPlan): CircuitZkVerdict {
        for (rule in rules.planRules) {
            if (!rule.holds(plan)) return CircuitZkVerdict.AccessDenied(rule.id)
        }
        for (function in plan.functions) {
            if (function.id !in rules.functions) return CircuitZkVerdict.AccessDenied("function_unknown")
        }
        for ((id, entry) in rules.functions) {
            val items = plan.functions.filter { it.id == id }
            val max = entry.maxItems
            if (max != null && items.size > max) return CircuitZkVerdict.AccessDenied(entry.countRuleId)
            for (item in items) {
                for (rule in entry.rules) {
                    if (!rule.holds(item)) return CircuitZkVerdict.AccessDenied(rule.id)
                }
            }
        }
        return CircuitZkVerdict.Ok
    }
}

/** One value of `results`: a pseudonym or a predicate outcome. */
sealed interface ResultValue {
    /** A pseudonym: a byte string whose length the item's `prf` sets (48 for `hashdh-bls12381g1`). */
    class Pseudonym(bytes: ByteArray) : ResultValue {
        /** A copy of the pseudonym bytes. */
        val bytes: ByteArray = bytes.copyOf()

        init {
            require(bytes.size == SHA256_SIZE || bytes.size == HASHDH_SIZE) { "A pseudonym is $SHA256_SIZE or $HASHDH_SIZE bytes, got ${bytes.size}" }
        }

        override fun equals(other: Any?) = other is Pseudonym && bytes.contentEquals(other.bytes)

        override fun hashCode(): Int = bytes.contentHashCode()

        override fun toString(): String = "Pseudonym(${bytes.size} bytes)"

        companion object {
            /** The size for `prf` `sha-256`, in bytes. */
            const val SHA256_SIZE = 32

            /** The size for `prf` `hashdh-bls12381g1`, in bytes. */
            const val HASHDH_SIZE = 48
        }
    }

    /** `true`: a predicate that holds. There is no `false`. */
    object Predicate : ResultValue {
        override fun toString(): String = "Predicate(true)"
    }
}

/** The exact 20-byte `proof_time` form (`YYYY-MM-DDThh:mm:ssZ`), or null. */
private val PROOF_TIME_FORM = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

/**
 * A `ZkpPresentation` of the rulebook v0.4 ("Presentation encoding"), the value of one element of `vp_token[queryId]`
 * once base64url-encoded (without padding):
 *
 * ```
 * ZkpPresentation = {
 *   "system_id" => tstr, "proof" => bstr, "issuer_key_set" => [+ bstr],
 *   ? "proof_time" => tdate, "results" => { + tstr => ResultValue } }
 * ```
 *
 * @property systemId A `system_id` the request OFFERED (`system_id_values`); the verifier's registry maps it to a proof system.
 * @property proof The proof bytes, opaque here.
 * @property issuerKeySet The DER issuer certificates (a set, not a chain): at most [MAX_KEYS] of at most [MAX_KEY_BYTES] bytes each.
 * @property proofTime The circuit's time input in the exact 20-byte form; OPTIONAL for `bbs_cd`.
 * @property results One result per `return` handle of the request, none skipped.
 */
class CircuitZkResponsePresentation(
    val systemId: String,
    proof: ByteArray,
    issuerKeySet: List<ByteArray>,
    val proofTime: String?,
    results: Map<String, ResultValue>,
) {
    val proof: ByteArray = proof.copyOf()
    val issuerKeySet: List<ByteArray> = issuerKeySet.map { it.copyOf() }
    val results: Map<String, ResultValue> = LinkedHashMap(results)

    init {
        require(systemId.isNotEmpty()) { "system_id is non-empty" }
        require(proof.isNotEmpty()) { "an empty proof" }
        require(issuerKeySet.size in 1..MAX_KEYS) { "issuer_key_set has ${issuerKeySet.size} elements (1..$MAX_KEYS)" }
        require(issuerKeySet.all { it.size in 1..MAX_KEY_BYTES }) { "an issuer_key_set element is empty or over $MAX_KEY_BYTES bytes" }
        require(proofTime == null || PROOF_TIME_FORM.matches(proofTime)) { "proof_time is not the exact 20-byte form" }
        require(results.isNotEmpty()) { "no results" }
    }

    /** The CBOR encoding: definite lengths, `results` keys sorted by their UTF-8 bytes. */
    fun encode(): ByteArray {
        val map = CBORObject.NewOrderedMap()
        map[CBORObject.FromObject("system_id")] = CBORObject.FromObject(systemId)
        map[CBORObject.FromObject("proof")] = CBORObject.FromObject(proof)
        map[CBORObject.FromObject("issuer_key_set")] = CBORObject.NewArray().also { a -> issuerKeySet.forEach { a.Add(CBORObject.FromObject(it)) } }
        proofTime?.let { map[CBORObject.FromObject("proof_time")] = CBORObject.FromObjectAndTag(it, 0) }
        val out = CBORObject.NewOrderedMap()
        results.entries.sortedWith { a, b -> compareUtf8(a.key, b.key) }.forEach { (handle, value) ->
            out[CBORObject.FromObject(handle)] = when (value) {
                is ResultValue.Pseudonym -> CBORObject.FromObject(value.bytes)
                ResultValue.Predicate -> CBORObject.True
            }
        }
        map[CBORObject.FromObject("results")] = out
        return map.EncodeToBytes()
    }

    /** [encode] as base64url without padding: the element of `vp_token[queryId]`. */
    fun toBase64Url(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(encode())

    /** The element as the JSON string a `vp_token` array holds. */
    fun toJson(): JsonPrimitive = JsonPrimitive(toBase64Url())

    override fun toString(): String = "CircuitZkResponsePresentation(systemId=$systemId, results=${results.keys})"

    companion object {
        /** Most elements of `issuer_key_set`. */
        const val MAX_KEYS = 8

        /** Largest element of `issuer_key_set`, in bytes. */
        const val MAX_KEY_BYTES = 4096

        private fun compareUtf8(a: String, b: String): Int {
            val x = a.toByteArray(Charsets.UTF_8)
            val y = b.toByteArray(Charsets.UTF_8)
            for (i in 0 until minOf(x.size, y.size)) {
                val d = (x[i].toInt() and 0xff) - (y[i].toInt() and 0xff)
                if (d != 0) return d
            }
            return x.size - y.size
        }
    }
}

/**
 * The stable refusal codes of the `zkp_req` response conformance vectors
 * (`spec/zkp-req-vectors/zkp_req_response`, from siros-dc-matcher `docs/zkp_req_response.md`).
 */
enum class CircuitZkResponseError(val code: String) {
    RESPONSE_NOT_PARSEABLE("response_not_parseable"),
    DUPLICATE_MEMBER("duplicate_member"),
    QUERY_ID_MISSING("query_id_missing"),
    PRESENTATIONS_NOT_ARRAY("presentations_not_array"),
    PRESENTATIONS_EMPTY("presentations_empty"),
    PRESENTATIONS_MULTIPLE_NOT_ALLOWED("presentations_multiple_not_allowed"),
    PRESENTATION_NOT_STRING("presentation_not_string"),
    PRESENTATION_NOT_BASE64URL("presentation_not_base64url"),
    CBOR_MALFORMED("cbor_malformed"),
    CBOR_INDEFINITE_LENGTH("cbor_indefinite_length"),
    CBOR_TRAILING_BYTES("cbor_trailing_bytes"),
    CBOR_DUPLICATE_KEY("cbor_duplicate_key"),
    PRESENTATION_NOT_MAP("presentation_not_map"),
    PRESENTATION_KEY_NOT_TEXT("presentation_key_not_text"),
    PRESENTATION_UNKNOWN_MEMBER("presentation_unknown_member"),
    PRESENTATION_MEMBER_MISSING("presentation_member_missing"),
    PRESENTATION_MEMBER_WRONG_TYPE("presentation_member_wrong_type"),
    SYSTEM_ID_NOT_OFFERED("system_id_not_offered"),
    PROOF_EMPTY("proof_empty"),
    ISSUER_KEY_SET_EMPTY("issuer_key_set_empty"),
    ISSUER_KEY_SET_TOO_MANY("issuer_key_set_too_many"),
    ISSUER_KEY_NOT_BYTES("issuer_key_not_bytes"),
    ISSUER_KEY_EMPTY("issuer_key_empty"),
    ISSUER_KEY_TOO_LARGE("issuer_key_too_large"),
    PROOF_TIME_NOT_TDATE("proof_time_not_tdate"),
    PROOF_TIME_FORM("proof_time_form"),
    RESULT_KEY_NOT_TEXT("result_key_not_text"),
    RESULT_HANDLE_UNEXPECTED("result_handle_unexpected"),
    RESULT_HANDLE_MISSING("result_handle_missing"),
    RESULT_FUNCTION_UNKNOWN("result_function_unknown"),
    RESULT_WRONG_TYPE("result_wrong_type"),
    RESULT_NOT_SATISFIED("result_not_satisfied"),
    PSEUDONYM_PRF_UNKNOWN("pseudonym_prf_unknown"),
    PSEUDONYM_WRONG_LENGTH("pseudonym_wrong_length"),
}

/**
 * Checks the bbs_cd `zkp_req` entry of a `vp_token` against the request it answers: shape and binding to the
 * request, not the proof or any certificate (a mirror of the response half of the rulebook's checks; the first
 * rule broken, in the spec's order, is the one reported). The frozen presenter runs it on the response it built,
 * so it never returns one a verifier must refuse. Strict everywhere: CBOR `null` and JSON `null` are type
 * errors, repeated members and keys are refused, no item type is skipped.
 *
 * @param predicateFunctionIds Ids of the predicate functions whose result is `true` (default: `age_check`).
 */
object CircuitZkResponseValidator {
    private val MEMBERS = listOf("system_id", "proof", "issuer_key_set", "proof_time", "results")
    private val REQUIRED = listOf("system_id", "proof", "issuer_key_set", "results")
    private const val PRF_SHA256 = "sha-256"
    private const val PRF_HASHDH = "hashdh-bls12381g1"

    /** The first rule [vpTokenText] breaks against [plan] (the query is `plan.raw`), or null when it is valid. */
    fun validate(
        plan: CircuitZkPlan,
        vpTokenText: String,
        predicateFunctionIds: Set<String> = setOf(CircuitZkRuleSet.AGE_CHECK),
    ): CircuitZkResponseError? {
        val token = StrictJson.parse(vpTokenText) as? StrictJson.Obj ?: return CircuitZkResponseError.RESPONSE_NOT_PARSEABLE
        if (token.members.map { it.first }.toSet().size != token.members.size) return CircuitZkResponseError.DUPLICATE_MEMBER
        val queryId = (plan.raw["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return CircuitZkResponseError.QUERY_ID_MISSING
        val entry = token.members.firstOrNull { it.first == queryId }?.second ?: return CircuitZkResponseError.QUERY_ID_MISSING
        val presentations = (entry as? StrictJson.Arr)?.items ?: return CircuitZkResponseError.PRESENTATIONS_NOT_ARRAY
        if (presentations.isEmpty()) return CircuitZkResponseError.PRESENTATIONS_EMPTY
        // DCQL: `multiple` omitted means false, i.e. at most one presentation.
        if (presentations.size > 1 && (plan.raw["multiple"] as? JsonPrimitive)?.takeIf { !it.isString }?.content != "true") {
            return CircuitZkResponseError.PRESENTATIONS_MULTIPLE_NOT_ALLOWED
        }
        for (p in presentations) checkPresentation(plan, p, predicateFunctionIds)?.let { return it }
        return null
    }

    private fun checkPresentation(plan: CircuitZkPlan, element: StrictJson, predicates: Set<String>): CircuitZkResponseError? {
        val text = (element as? StrictJson.Str)?.value ?: return CircuitZkResponseError.PRESENTATION_NOT_STRING
        if (!isUnpaddedBase64Url(text)) return CircuitZkResponseError.PRESENTATION_NOT_BASE64URL
        val bytes = Base64.getUrlDecoder().decode(text)
        val decoded = StrictCbor.decode(bytes)
        val item = decoded.getOrElse { e ->
            return when ((e as StrictCbor.Failed).failure) {
                StrictCbor.Failure.MALFORMED -> CircuitZkResponseError.CBOR_MALFORMED
                StrictCbor.Failure.INDEFINITE -> CircuitZkResponseError.CBOR_INDEFINITE_LENGTH
                StrictCbor.Failure.TRAILING -> CircuitZkResponseError.CBOR_TRAILING_BYTES
                StrictCbor.Failure.DUPLICATE_KEY -> CircuitZkResponseError.CBOR_DUPLICATE_KEY
            }
        }
        val map = item as? StrictCbor.Map ?: return CircuitZkResponseError.PRESENTATION_NOT_MAP
        val members = ArrayList<Pair<String, StrictCbor>>()
        for ((k, v) in map.entries) {
            members.add((k as? StrictCbor.Text ?: return CircuitZkResponseError.PRESENTATION_KEY_NOT_TEXT).value to v)
        }
        if (members.any { it.first !in MEMBERS }) return CircuitZkResponseError.PRESENTATION_UNKNOWN_MEMBER
        fun find(name: String) = members.firstOrNull { it.first == name }?.second
        for (m in REQUIRED) if (find(m) == null) return CircuitZkResponseError.PRESENTATION_MEMBER_MISSING
        val wrong = CircuitZkResponseError.PRESENTATION_MEMBER_WRONG_TYPE
        val systemId = (find("system_id") as? StrictCbor.Text ?: return wrong).value
        val proof = (find("proof") as? StrictCbor.Bytes ?: return wrong).value
        val keys = (find("issuer_key_set") as? StrictCbor.Arr ?: return wrong).items
        val results = (find("results") as? StrictCbor.Map ?: return wrong).entries

        // Binding to the offer, fail closed: a request that stated no `system_id_values` offered nothing.
        if (plan.circuitFilter?.circuitIds?.contains(systemId) != true) return CircuitZkResponseError.SYSTEM_ID_NOT_OFFERED
        if (proof.isEmpty()) return CircuitZkResponseError.PROOF_EMPTY
        checkIssuerKeySet(keys)?.let { return it }
        checkProofTime(find("proof_time"))?.let { return it }
        return checkResults(plan, results, predicates)
    }

    private fun checkIssuerKeySet(keys: List<StrictCbor>): CircuitZkResponseError? {
        if (keys.isEmpty()) return CircuitZkResponseError.ISSUER_KEY_SET_EMPTY
        if (keys.size > CircuitZkResponsePresentation.MAX_KEYS) return CircuitZkResponseError.ISSUER_KEY_SET_TOO_MANY
        for (k in keys) {
            val bytes = (k as? StrictCbor.Bytes ?: return CircuitZkResponseError.ISSUER_KEY_NOT_BYTES).value
            if (bytes.isEmpty()) return CircuitZkResponseError.ISSUER_KEY_EMPTY
            if (bytes.size > CircuitZkResponsePresentation.MAX_KEY_BYTES) return CircuitZkResponseError.ISSUER_KEY_TOO_LARGE
        }
        return null
    }

    /** `proof_time` is optional for `bbs_cd`; when present it must be the tagged exact 20-byte form. */
    private fun checkProofTime(item: StrictCbor?): CircuitZkResponseError? {
        if (item == null) return null
        val tag = item as? StrictCbor.Tag
        if (tag == null || tag.tag != 0L) return CircuitZkResponseError.PROOF_TIME_NOT_TDATE
        val text = (tag.item as? StrictCbor.Text ?: return CircuitZkResponseError.PROOF_TIME_NOT_TDATE).value
        return if (PROOF_TIME_FORM.matches(text)) null else CircuitZkResponseError.PROOF_TIME_FORM
    }

    private fun checkResults(plan: CircuitZkPlan, results: List<Pair<StrictCbor, StrictCbor>>, predicates: Set<String>): CircuitZkResponseError? {
        val named = results.map { (k, v) -> (k as? StrictCbor.Text ?: return CircuitZkResponseError.RESULT_KEY_NOT_TEXT).value to v }
        val wanted = plan.functions.map { it.handle }.toSet()
        if (named.any { it.first !in wanted }) return CircuitZkResponseError.RESULT_HANDLE_UNEXPECTED
        if (plan.functions.any { f -> named.none { it.first == f.handle } }) return CircuitZkResponseError.RESULT_HANDLE_MISSING
        for (function in plan.functions) {
            val value = named.first { it.first == function.handle }.second
            when {
                function.id == CircuitZkRuleSet.PSEUDONYM -> {
                    val want = when ((function.params["prf"] as? JsonPrimitive)?.takeIf { it.isString }?.content) {
                        PRF_SHA256 -> ResultValue.Pseudonym.SHA256_SIZE
                        PRF_HASHDH -> ResultValue.Pseudonym.HASHDH_SIZE
                        else -> return CircuitZkResponseError.PSEUDONYM_PRF_UNKNOWN
                    }
                    val bytes = (value as? StrictCbor.Bytes ?: return CircuitZkResponseError.RESULT_WRONG_TYPE).value
                    if (bytes.size != want) return CircuitZkResponseError.PSEUDONYM_WRONG_LENGTH
                }
                function.id in predicates -> when ((value as? StrictCbor.Bool)?.value) {
                    true -> Unit
                    // An unsatisfiable predicate is a decline, not a result.
                    false -> return CircuitZkResponseError.RESULT_NOT_SATISFIED
                    null -> return CircuitZkResponseError.RESULT_WRONG_TYPE
                }
                else -> return CircuitZkResponseError.RESULT_FUNCTION_UNKNOWN
            }
        }
        return null
    }

    /** Strict unpadded base64url (alphabet `A-Z a-z 0-9 - _`, canonical final character), not decoded. */
    internal fun isUnpaddedBase64Url(s: String): Boolean {
        if (s.length % 4 == 1 || !s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return false
        val last = s.lastOrNull() ?: return true
        val v = when (last) {
            in 'A'..'Z' -> last - 'A'
            in 'a'..'z' -> last - 'a' + 26
            in '0'..'9' -> last - '0' + 52
            '-' -> 62
            else -> 63
        }
        return when (s.length % 4) {
            2 -> v and 0x0F == 0
            3 -> v and 0x03 == 0
            else -> true
        }
    }
}
