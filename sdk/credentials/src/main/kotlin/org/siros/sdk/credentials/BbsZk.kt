// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials

/**
 * The carriers of the frozen BBS experiment (`BbsProofSystem`, the blind
 * JWP BBS, and the bbs_cd presenter in the keystore module).
 *
 * The ZKP retirement deleted the pre-core Kotlin proof stack these types
 * once shared with the Longfellow and Vega mdoc circuits (`ZkProofSystem`,
 * `ZkProofSystemRegistry`, the pseudonym deriver and the whole `mso_mdoc_zk`
 * path: the review's §8 "retired with the mdoc ZK path" row). The BBS pair
 * stays, FROZEN, per the review's P2 item 9: "Keep the SDK
 * `BbsProofSystem`/`BbsCdPresenter` frozen until the core lands the BBS-CD
 * system, then retire them with the rest of §6." Nothing here evolves; the
 * wallet core has no BBS-CD system yet, and when it lands (the review's P1
 * item 6) this file retires with the experiment it carries.
 *
 * What was deliberately NOT kept from the old shared surface: the
 * `ZkProofSystem` interface (the registry that dispatched through it is
 * gone, and "proof system choice" is the Rust core's now), and the
 * `VerifierIdentity` pseudonym binding members `ppidContext`/`sessionId`
 * (the PPID context is retired everywhere - the client identifier alone
 * survives, as the JWP audience).
 */

/**
 * Who a presentation is for: the verifier's client identifier, as the
 * audience of the presentation's key binding. The pre-core PPID binding
 * members (`ppidContext`, the verifier's session id) are gone with the
 * mdoc ZK path; a BBS presentation uses only the audience.
 */
data class VerifierIdentity(
    val clientId: String,
)

/**
 * A verifier's request for one ZK proof system: a generic id/system/params
 * bag rather than a fixed typed shape, so each proof system defines its own
 * matching semantics without forcing every implementation to understand
 * every other system's parameters.
 */
data class ZkSystemSpec(
    val id: String,
    val system: String,
    val params: Map<String, String> = emptyMap(),
) {
    fun getParam(key: String): String? = params[key]
}

/**
 * Whether a proof system honored a pseudonym request. Not every ZK system
 * has a pseudonym concept - a system that can't produce one must say so
 * explicitly rather than silently dropping the request or fabricating a
 * value that isn't actually bound to anything.
 */
enum class PseudonymOutcome { PROVIDED, NOT_SUPPORTED_BY_SYSTEM }

/**
 * The result of a proof generation.
 *
 * @param proofBytes the opaque proof, in whatever encoding the issuing
 *   system uses - never interpreted outside that system's own verifier.
 * @param nextState updated `priorState` to feed the next call for this same
 *   credential+system, for systems that support a rerandomizable-witness
 *   reuse path. `null` for systems that don't have or need one.
 * @param pseudonym the derived pseudonym bytes, present only when
 *   [pseudonymOutcome] is [PseudonymOutcome.PROVIDED].
 * @param publicValues whatever output values this system's verify-equivalent
 *   asserts.
 */
data class ZkProofResult(
    val proofBytes: ByteArray,
    val nextState: ByteArray? = null,
    val pseudonym: ByteArray? = null,
    val pseudonymOutcome: PseudonymOutcome = PseudonymOutcome.NOT_SUPPORTED_BY_SYSTEM,
    val publicValues: Map<String, Any> = emptyMap(),
    /** The exact RFC 3339 timestamp string this proof was generated against. */
    val timestamp: String = "",
)

/**
 * What a credential *is*: a format plus the type identifier that format
 * uses - an mdoc's doctype, an SD-JWT VC's `vct`.
 *
 * Reuses [CredentialFormat], the enum the credential store already keys
 * on, rather than introducing a second notion of "format" alongside it.
 */
data class CredentialTypeRef(
    val format: CredentialFormat,
    val typeId: String,
)

/**
 * A credential's stored bytes, tagged with how to read them.
 *
 * Deliberately still bytes rather than a parsed model: they are a private
 * witness fed to a local prover and never sent to the verifier, and each
 * proof system's native crate parses them itself - so a shared parsed
 * representation here would be a translation layer every implementation
 * immediately undoes.
 */
sealed class CredentialDocument {
    abstract val bytes: ByteArray

    /** A DocumentResponse-shaped CBOR envelope. */
    data class Mdoc(override val bytes: ByteArray) : CredentialDocument() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Mdoc && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    /** A `~`-delimited SD-JWT VC, as issued. */
    data class SdJwtVc(override val bytes: ByteArray) : CredentialDocument() {
        override fun equals(other: Any?): Boolean =
            this === other || (other is SdJwtVc && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = bytes.contentHashCode()
    }

    /**
     * A JWP in Compact Serialization, issued form - the UTF-8 bytes of the
     * three dot-separated parts.
     */
    data class Jwp(override val bytes: ByteArray) : CredentialDocument() {
        constructor(compact: String) : this(compact.toByteArray(Charsets.UTF_8))

        val compact: String get() = bytes.toString(Charsets.UTF_8)

        override fun equals(other: Any?): Boolean =
            this === other || (other is Jwp && bytes.contentEquals(other.bytes))

        override fun hashCode(): Int = bytes.contentHashCode()
    }
}

/**
 * A ZK system that must take part in ISSUANCE, not only presentation.
 *
 * Blind BBS is not a post-issuance transform: the wallet commits to
 * messages the issuer never sees, and to the public key of a device-held
 * key binding key, and the issuer signs that commitment - so a credential
 * that was not issued this way can never be presented this way.
 */
interface ZkIssuanceParticipant {
    /** The owning system's id, for diagnostics. */
    val systemId: String

    /**
     * Do whatever this system requires before a credential can be
     * requested, and return what the request must carry.
     *
     * @param holderClaimsJson a JSON object of claims the holder
     *   contributes and the issuer never sees.
     * @param keybindPublicKeys device-held key binding public keys to bind
     *   the credential to, in whatever encoding the system defines. Empty
     *   for an unbound credential.
     * @param signer signs whatever challenge the system produces - for BBS
     *   the authenticator signs a commit challenge, which is why this is
     *   suspending and why it carries an algorithm (see [ZkWitnessSigner]).
     */
    suspend fun prepare(
        holderClaimsJson: String,
        keybindPublicKeys: List<ByteArray>,
        signer: ZkWitnessSigner,
    ): ZkIssuancePreparation
}

/**
 * The wallet-facing half of what [ZkIssuanceParticipant.prepare] produced.
 *
 * Implementations carry their own follow-up alongside this - see
 * `BbsIssuancePreparation.accept`, which validates the issued credential
 * and yields the state to store next to it.
 */
interface ZkIssuancePreparation {
    /**
     * Members to merge into the OID4VCI credential request object, as
     * already-encoded JSON values keyed by member name.
     *
     * Pre-encoded rather than typed because this crosses into whatever
     * JSON library the request builder uses, and re-encoding a value that
     * a signature covers is how the two ends stop agreeing.
     */
    val credentialRequestFields: Map<String, String>
}
