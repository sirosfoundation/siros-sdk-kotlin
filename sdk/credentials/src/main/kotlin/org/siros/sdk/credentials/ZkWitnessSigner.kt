// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials

/**
 * Signs raw bytes with a credential's device key, mid-proof-generation.
 *
 * Replaces the bare `suspend (ByteArray) -> ByteArray` the pre-core proof
 * systems used to take. The reason is [algorithm]: a Longfellow witness needs
 * an ES256 signature over a witness DeviceResponse, while a BBS key binding
 * key signs with Schnorr over BLS12-381 G1 - a different key, on a different
 * curve, that only some authenticators can produce at all. A bare lambda
 * cannot say which it wants, so the wallet had to guess, and guessing wrong
 * yields a signature that fails verification with nothing to point at.
 *
 * Implementations must return a raw (not DER) signature - the same contract
 * `MdocDeviceResponseBuilder`'s own `signer` parameter has.
 *
 * The ZKP retirement (the pre-core Kotlin proof stack's deletion) kept this
 * seam: it is the host's device-signing leg of the prover surface the Rust
 * wallet core drives (the review's "legitimate host surface" - the same role
 * `NymAuthBinding` plays for the native provers), not an implementation of
 * any rule the core owns. The core's presenter, when its Android surface
 * lands, calls the host to sign exactly as the wasm host does.
 */
fun interface ZkWitnessSigner {
    /**
     * @param algorithm the signature algorithm required, as a COSE
     *   identifier (e.g. `-7` for ES256). A signer that cannot produce it
     *   must throw rather than substitute another - a wallet that quietly
     *   signs with the wrong key produces a credential that cannot be
     *   presented.
     */
    suspend fun sign(algorithm: Long, data: ByteArray): ByteArray
}

/** COSE algorithm identifier for ES256 (RFC 8152 §8.1). */
const val COSE_ALG_ES256: Long = -7
