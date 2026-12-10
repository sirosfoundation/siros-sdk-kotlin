// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.OctetKeyPair
import java.util.Base64
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import org.siros.sdk.credentials.KeystoreException
import org.siros.sdk.credentials.interop.jwkThumbprint

/**
 * The key *form* a key pair takes - the JWK `kty` it is stored as and the
 * `COSE_Key` `kty` it encodes to, whatever its algorithm (#480): EC2, OKP
 * or AKP. This is the wscd-manager FFI's own vocabulary (its `FfiKeyForm`,
 * siros-wscd-manager #178 - the same three forms its `FfiPublicKey` and
 * `decodeCosePublicKey` carry, and wallet-core's codec `PublicKey`
 * variants), fed straight in through [KeyForm.of].
 *
 * The form is coarser than the algorithm: it says which MEMBERS the key has
 * (a two-coordinate point, an octet public key, an algorithm-key pair),
 * not which algorithm it signs with - see [StoredKeypair.algorithmName]
 * for that.
 */
enum class KeyForm(
    /** The JWK `kty` (RFC 7517 §4.1; RFC 8037 §2; RFC 9964 §3). */
    val jwkKty: String,
    /** The `COSE_Key` `kty` (RFC 9053 §13.1; RFC 9964 §8.1.2). */
    val coseKty: Int,
) {
    /** A two-coordinate EC point - JWK `kty` `EC` (RFC 7518 §6.2), COSE_Key kty 2 (RFC 9053 §7.1). */
    EC2("EC", 2),

    /** An octet key pair - JWK `kty` `OKP` (RFC 8037 §2), COSE_Key kty 1 (RFC 9053 §7.2). */
    OKP("OKP", 1),

    /** An algorithm key pair - JWK `kty` `AKP` (RFC 9964 §3), COSE_Key kty 7 with `pub` at label -1 (§8.1.3). */
    AKP("AKP", 7),

    ;

    companion object {
        /** The form a JWK `kty` names, or null when no form does. */
        fun ofJwkKty(kty: String?): KeyForm? = entries.firstOrNull { it.jwkKty == kty }

        /**
         * The form the wscd-manager FFI names - `FfiKeyForm` and this
         * vocabulary are the same three forms by construction
         * (siros-wscd-manager #178), so a plugin's `supportedKeyForms`
         * report maps member for member.
         */
        fun of(ffi: uniffi.siros_wscd_manager.FfiKeyForm): KeyForm = when (ffi) {
            uniffi.siros_wscd_manager.FfiKeyForm.EC2 -> EC2
            uniffi.siros_wscd_manager.FfiKeyForm.OKP -> OKP
            uniffi.siros_wscd_manager.FfiKeyForm.AKP -> AKP
        }
    }
}

/**
 * The ML-DSA parameter sets of the AKP key form (RFC 9964 §5, after FIPS
 * 204 Table 2): the JOSE `alg` that names the set (REQUIRED on every AKP
 * JWK, RFC 9964 §3), the COSE algorithm value (§8.1.1), and the sizes the
 * set fixes. `priv` is ALWAYS the 32-byte seed (RFC 9964 §4); the sizes in
 * the table are bytes.
 *
 * No fixed-size buffers anywhere these travel: an ML-DSA-87 signature is
 * 4,627 bytes and its public key 2,592 - roughly fifty times an `ES256`
 * signature, the wmp-core §5.4a warning.
 */
internal enum class MlDsaParameterSet(
    /** The JOSE `alg` (RFC 9964 §8.1.4). */
    val joseAlg: String,
    /** The COSE algorithm value (RFC 9964 §8.1.1). */
    val coseAlg: Long,
    /** The size of `pub` (RFC 9964 §5 Table 1, FIPS 204 Table 2). */
    val publicKeyBytes: Int,
) {
    ML_DSA_44("ML-DSA-44", -48, 1312),
    ML_DSA_65("ML-DSA-65", -49, 1952),
    ML_DSA_87("ML-DSA-87", -50, 2592),

    ;

    companion object {
        /** The set a JOSE `alg` names, or null for a name this SDK does not (RFC 9964 §5: an unregistered value is refused, never defaulted). */
        fun ofJoseAlg(alg: String?): MlDsaParameterSet? = entries.firstOrNull { it.joseAlg == alg }
    }
}

/** The `crv` values of the OKP form that SIGN (RFC 8037 §3.1) - the agreement curves (`X25519`, `X448`, §3.2) are refused, exactly as siros-wscd-manager's COSE decoder refuses them. */
private val SIGNING_OKP_CRVS = setOf("Ed25519", "Ed448")

/** The RFC 9964 §4 seed size of an AKP `priv` member, bytes. */
private const val ML_DSA_SEED_BYTES = 32

/**
 * A key pair this keystore holds, in whichever of the three key forms the
 * algorithm registry (wmp-core §5.4a) names: EC2 (EC P-256/P-384), OKP
 * (Ed25519/Ed448) or AKP (ML-DSA-44/65/87) - the abstraction over "keys
 * are `ECKey`s" (#480).
 *
 * The storage form is the JWK the container carries (`S.keypairs`), and
 * every operation the keystore performs on a held key goes through this
 * type: [publicJwk] (the JWK export), [thumbprint] (RFC 7638, over the ONE
 * member table), the `did:jwk` derivation (a pure function of [publicJwk]),
 * and [algorithmName] (the fully-specified registry identifier the key
 * signs with, carried with the key). A key outside the three forms is
 * refused at [parse], never reshaped into one; a key of a form this
 * keystore has no signer for is still stored, exported and identified - it
 * just cannot be signed here (see [asEc2]).
 *
 * EC2 and OKP wrap their Nimbus `JWK` representations ([ECKey],
 * [OctetKeyPair]), so every existing Nimbus operation on them keeps
 * working unchanged; AKP has no Nimbus representation (RFC 9964 postdates
 * Nimbus), so it is carried as its members and validated per
 * [MlDsaParameterSet] - the raw public key in `pub`, its meaning fixed
 * only by `alg` (RFC 9964 §7.4).
 */
sealed class StoredKeypair {

    /** The key form - [KeyForm]. */
    abstract val form: KeyForm

    /**
     * The fully-specified algorithm registry identifier (wmp-core §5.4a)
     * the key signs with, carried with the key: `ES256`/`ES384` for EC2,
     * `Ed25519`/`Ed448` for OKP (the polymorphic `EdDSA` is legacy,
     * RFC 8037 §3.1 names the variant by the key's `crv`), the
     * `ML-DSA-*` JOSE name for AKP (RFC 9964 §8.1.4). This is what the
     * container's `S.keypairs[].alg` member says and what
     * `KeystoreManager.listKeys` reports.
     */
    abstract val algorithmName: String

    /** The stored `kid`, if the JWK carries one. */
    abstract val keyId: String?

    /** The same key pair, its `kid` set to [kid]. */
    abstract fun withKeyId(kid: String): StoredKeypair

    /**
     * The public JWK: the members that identify the public key, plus
     * `kid` - private material (`d`, `priv`) stripped, never exported.
     */
    abstract fun publicJwk(): JsonObject

    /**
     * The full private JWK as stored - for the ENCRYPTED container only
     * (privatedata-spec's `S.keypairs[].privateKey`), never a proof, a
     * log line or an export outside it.
     */
    abstract fun privateJwk(): JsonObject

    /**
     * The RFC 7638 thumbprint of the key - the one thumbprint helper
     * over [publicJwk], so a key of every form thumbs to the same bytes
     * its `kid` says on every other side of a handshake.
     */
    fun thumbprint(): String = jwkThumbprint(publicJwk())

    /**
     * The EC key, for the paths only an EC2 key serves (the JWS paths
     * this software keystore signs with Nimbus's `ECDSASigner`); null
     * for the other two forms. A returned key signs `ES256`/`ES384`
     * per its own curve - see [EcCurve].
     */
    fun asEc2(): ECKey? = (this as? Ec2)?.ecKey

    /** An EC2 key pair on a curve [EcCurve] names (P-256/P-384). */
    data class Ec2(val ecKey: ECKey) : StoredKeypair() {
        override val form get() = KeyForm.EC2
        override val algorithmName: String get() = EcCurve.of(ecKey).jwsAlgorithm
        override val keyId: String? get() = ecKey.keyID
        override fun withKeyId(kid: String): StoredKeypair =
            Ec2(com.nimbusds.jose.jwk.ECKey.Builder(ecKey).keyID(kid).build())
        override fun publicJwk(): JsonObject = ecKey.toPublicJWK().toJsonObject()
        override fun privateJwk(): JsonObject = ecKey.toJsonObject()
    }

    /** An OKP key pair - `crv` `Ed25519` or `Ed448` (RFC 8037 §2: the curve is a REQUIRED member; an Ed448 key is `crv` `Ed448`, never a bare `x`). The agreement curves are refused at [parse]. */
    data class Okp(val okpKey: OctetKeyPair) : StoredKeypair() {
        override val form get() = KeyForm.OKP
        // The crv of a parsed key is always a signing one (parse refused
        // the agreement curves), and the fully-specified registry name of
        // an OKP key IS its curve (wmp-core §5.4a; RFC 8037 §3.1's
        // `EdDSA` is the legacy polymorphic alias).
        override val algorithmName: String get() = okpKey.curve.name
        override val keyId: String? get() = okpKey.keyID
        override fun withKeyId(kid: String): StoredKeypair =
            Okp(OctetKeyPair.Builder(okpKey).keyID(kid).build())
        override fun publicJwk(): JsonObject = okpKey.toPublicJWK().toJsonObject()
        override fun privateJwk(): JsonObject = okpKey.toJsonObject()
    }

    /**
     * An AKP key pair (RFC 9964 §3): `alg` REQUIRED - one of the
     * [MlDsaParameterSet] JOSE names - `pub` REQUIRED, the raw public
     * key at the size its `alg` fixes, and `priv` when private: the
     * 32-byte seed (§4), without which this is a public key only.
     */
    class Akp internal constructor(
        /** The members as parsed (`kty`, `alg`, `pub`, `priv`?, `kid`?) - validated by [parse]. */
        val members: JsonObject,
        private val parameterSet: MlDsaParameterSet,
    ) : StoredKeypair() {
        override val form get() = KeyForm.AKP
        override val algorithmName: String get() = parameterSet.joseAlg
        override val keyId: String? get() = (members["kid"] as? JsonPrimitive)?.contentOrNull
        override fun withKeyId(kid: String): StoredKeypair =
            Akp(kotlinx.serialization.json.buildJsonObject {
                for ((name, value) in members) put(name, value)
                put("kid", JsonPrimitive(kid))
            }, parameterSet)

        override fun publicJwk(): JsonObject = kotlinx.serialization.json.buildJsonObject {
            // `priv` MUST NOT be present in a public AKP key (RFC 9964 §3).
            for ((name, value) in members) if (name != "priv") put(name, value)
        }

        override fun privateJwk(): JsonObject = members

        // Equality over the parsed members (parameterSet is derived from
        // `alg`), so a container entry round-trips as the same key.
        override fun equals(other: Any?): Boolean = other is Akp && other.members == members
        override fun hashCode(): Int = members.hashCode()
    }

    companion object {
        /**
         * Parse a stored key pair's JWK - private or public, whichever of
         * the three key forms it takes (#480).
         *
         * Every member is validated against the key's OWN form: an EC
         * curve this module cannot sign ([EcCurve]: P-256/P-384), an OKP
         * curve that signs ([SIGNING_OKP_CRVS] - `X25519`/`X448` are
         * agreement curves), an AKP `alg` no [MlDsaParameterSet] names,
         * or a `pub`/`priv` at any size but the parameter set's
         * (RFC 9964 §5, §4) - each is refused, never read as a
         * different key.
         *
         * @throws KeystoreException `unsupported_algorithm` for a `kty`,
         *   curve, `alg` or member size outside the three forms - the
         *   fail-closed refusal [JweKeystore] has always given an
         *   algorithm it cannot make, never a reshaped or defaulted key.
         */
        fun parse(jwk: String): StoredKeypair = parse(
            Json.parseToJsonElement(jwk).let {
                it as? JsonObject ?: throw KeystoreException(
                    "a keypair JWK is a JSON object, not a ${it::class.simpleName}",
                    errorCode = "unsupported_algorithm",
                )
            },
        )

        /** [parse] over an already-parsed JWK. */
        fun parse(jwk: JsonObject): StoredKeypair = when ((jwk["kty"] as? JsonPrimitive)?.contentOrNull) {
            "EC" -> Ec2(
                try {
                    com.nimbusds.jose.jwk.ECKey.parse(jwk.toString())
                } catch (e: java.text.ParseException) {
                    throw KeystoreException("Not an EC key pair JWK", e, errorCode = "unsupported_algorithm")
                }.also { key ->
                    // A curve this module cannot sign is refused, not
                    // stored under an algorithm it does not sign.
                    EcCurve.of(key)
                },
            )
            "OKP" -> Okp(
                try {
                    OctetKeyPair.parse(jwk.toString())
                } catch (e: java.text.ParseException) {
                    throw KeystoreException("Not an OKP key pair JWK", e, errorCode = "unsupported_algorithm")
                }.also { key ->
                    if (key.curve.name !in SIGNING_OKP_CRVS) {
                        throw unsupported("the OKP curve ${key.curve.name} (RFC 8037 §3.1 signs Ed25519/Ed448 only)")
                    }
                },
            )
            "AKP" -> parseAkp(jwk)
            // Not a form this keystore names: the refusal, never a
            // reshaped key (an RSA key read as EC was the old world's
            // crash; unknown is unknown).
            else -> throw unsupported("the JWK key type ${(jwk["kty"] as? JsonPrimitive)?.contentOrNull}")
        }

        /**
         * The key pair a wscd-manager FFI-decoded public key names -
         * `decodeCosePublicKey`'s answer, fed straight in (#480's "fed by
         * the wscd-manager FFI key form"). The FFI variant fields ARE
         * the JWK members under their registered names, so the JWK is
         * rebuilt with no mapping table and re-validated through [parse]
         * - the Rust side already refused what it cannot name, and this
         * side refuses anything that nonetheless does not parse (e.g. an
         * EC2 `BLS12381G1` key: a real COSE form, but not one this
         * module signs).
         */
        fun fromFfi(key: uniffi.siros_wscd_manager.FfiPublicKey): StoredKeypair {
            val b64u = Base64.getUrlEncoder().withoutPadding()
            val jwk = buildJsonObject {
                when (key) {
                    is uniffi.siros_wscd_manager.FfiPublicKey.Ec2 -> {
                        put("kty", JsonPrimitive("EC"))
                        put("crv", JsonPrimitive(key.crv))
                        put("x", JsonPrimitive(b64u.encodeToString(key.x)))
                        put("y", JsonPrimitive(b64u.encodeToString(key.y)))
                    }
                    is uniffi.siros_wscd_manager.FfiPublicKey.Okp -> {
                        put("kty", JsonPrimitive("OKP"))
                        put("crv", JsonPrimitive(key.crv))
                        put("x", JsonPrimitive(b64u.encodeToString(key.x)))
                    }
                    is uniffi.siros_wscd_manager.FfiPublicKey.Akp -> {
                        put("kty", JsonPrimitive("AKP"))
                        put("alg", JsonPrimitive(key.alg))
                        put("pub", JsonPrimitive(b64u.encodeToString(key.`pub`)))
                    }
                }
            }
            return parse(jwk)
        }

        private fun parseAkp(jwk: JsonObject): Akp {
            val parameterSet = MlDsaParameterSet.ofJoseAlg((jwk["alg"] as? JsonPrimitive)?.contentOrNull)
                ?: throw unsupported(
                    "the AKP algorithm ${(jwk["alg"] as? JsonPrimitive)?.contentOrNull}" +
                        " (RFC 9964 §5 names ML-DSA-44/65/87)",
                )
            val pub = (jwk["pub"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
                ?: throw KeystoreException(
                    "an AKP JWK has no 'pub' member (RFC 9964 §3 REQUIRED)",
                    errorCode = "unsupported_algorithm",
                )
            val pubBytes = try {
                Base64.getUrlDecoder().decode(pub)
            } catch (e: IllegalArgumentException) {
                throw KeystoreException("the AKP 'pub' member is not base64url", e, errorCode = "unsupported_algorithm")
            }
            if (pubBytes.size != parameterSet.publicKeyBytes) {
                throw KeystoreException(
                    "a ${parameterSet.joseAlg} public key is ${parameterSet.publicKeyBytes} bytes, not ${pubBytes.size}" +
                        " (RFC 9964 §5 Table 1)",
                    errorCode = "unsupported_algorithm",
                )
            }
            // `priv` is the 32-byte seed when present (RFC 9964 §4);
            // absent is a public key, which stores fine - it just cannot
            // sign any more than a public EC JWK can.
            (jwk["priv"] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull?.let { priv ->
                val privBytes = try {
                    Base64.getUrlDecoder().decode(priv)
                } catch (e: IllegalArgumentException) {
                    throw KeystoreException("the AKP 'priv' member is not base64url", e, errorCode = "unsupported_algorithm")
                }
                if (privBytes.size != ML_DSA_SEED_BYTES) {
                    throw KeystoreException(
                        "an ML-DSA private key is the $ML_DSA_SEED_BYTES-byte seed, not ${privBytes.size} bytes" +
                            " (RFC 9964 §4)",
                        errorCode = "unsupported_algorithm",
                    )
                }
            }
            return Akp(jwk, parameterSet)
        }

        private fun unsupported(what: String) = KeystoreException(
            "This keystore does not support $what",
            errorCode = "unsupported_algorithm",
        )
    }
}

/** The Nimbus JWK serialized and parsed back as a kotlinx [JsonObject] - members and order carried over verbatim. */
private fun com.nimbusds.jose.jwk.JWK.toJsonObject(): JsonObject =
    Json.parseToJsonElement(toJSONString()).jsonObject
