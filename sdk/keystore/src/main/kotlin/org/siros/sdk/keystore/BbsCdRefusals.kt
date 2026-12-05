// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import org.siros.sdk.credentials.SirosException

/**
 * The refusal vocabulary of the FROZEN bbs_cd presenter ([BbsCdPresenter]) -
 * kept, reduced, with the ZKP retirement per the review's P2 item 9 (see
 * `BbsCdRulebook.kt` in the credentials module for the spine's story). When
 * the core lands BBS-CD and the presenter retires, this file goes with it.
 */

/**
 * Why a bbs_cd presentation was not produced. A refusal carries no
 * description and nothing that identifies a rule or a reason: the rulebook
 * answers with `access_denied` and no `error_description`, and what a verifier
 * could learn from a reason (that a predicate is false, say) must not leave
 * the wallet.
 */
sealed class CircuitZkError(message: String, errorCode: String) : SirosException(message, errorCode = errorCode) {
    /** The request is malformed in a way that is independent of the holder's data. */
    class InvalidRequest internal constructor() : CircuitZkError("circuit_zk request invalid", "circuit_zk_invalid_request")

    /** Everything else: answered with `access_denied`, no description. */
    class AccessDenied internal constructor(
        /** The step that refused. Internal: for local diagnostics and tests, never part of the message. */
        internal val step: CircuitZkStep,
        /** Why, when a prover knows. Internal like [step]: the verifier only ever sees the bare refusal. */
        internal val reason: CircuitZkRefusalReason = CircuitZkRefusalReason.GENERIC,
    ) : CircuitZkError("circuit_zk request refused", "circuit_zk_access_denied")
}

/**
 * Why a prover refused, for local diagnostics and for a wallet that wants to tell the user something (never sent
 * to the verifier, which gets the bare `access_denied`). No value is ever attached.
 */
internal enum class CircuitZkRefusalReason {
    GENERIC,

    /** The circuit is well-formed but this build of the app cannot prove it (its shapes/circuit are not on the approved list): "update the app". */
    CIRCUIT_UNSUPPORTED_BY_APP,
    INVALID_INPUT, INVALID_CIRCUIT, SEED_MISMATCH, ISSUER_SIGNATURE, DEVICE_SIGNATURE, CREDENTIAL, UNSATISFIED,
    PROVER_FAILED, PROOF_INVALID, MISMATCH, INTERNAL,
}

/** The steps of [BbsCdPresenter.present], in order. Internal. */
internal enum class CircuitZkStep { VALIDATE, DOCTYPE, NAMESPACE, WITNESS, COMMITMENT, SECRET_COMMITMENT, PREDICATE, CIRCUIT, ISSUER_KEY, PROVE, BUILD }
