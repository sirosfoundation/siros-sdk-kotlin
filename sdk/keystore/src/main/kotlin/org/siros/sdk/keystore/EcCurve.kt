// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import java.math.BigInteger
import java.security.interfaces.ECKey as JcaECKey
import org.siros.sdk.credentials.KeystoreException

/**
 * The ECDSA curves this module signs with, and everything that depends on the curve: the JOSE/COSE algorithm, the JCA
 * names, and the group order. This is the module's single dispatch point for curve-specific values. Every key carries
 * its curve, and code asks the key for it ([of]), never assumes P-256.
 *
 * This table is deliberately EC2-form-specific (JWK `kty` `EC`): the OTHER key forms' vocabularies - OKP
 * (Ed25519/Ed448) and AKP (ML-DSA) - live in [KeyForm]/[StoredKeypair] (#480), which name them by
 * `crv`/`alg` rather than by a curve's group order.
 *
 * An algorithm or curve not listed here is refused with `unsupported_algorithm`, never mapped to a default.
 */
internal enum class EcCurve(
    /** JWK `crv` (RFC 7518 §6.2.1.1). */
    val jwkCrv: String,
    /** JWS `alg` (RFC 7518 §3.4). */
    val jwsAlgorithm: String,
    /** COSE `alg` (RFC 9053 §2.1). */
    val coseAlgorithm: Long,
    /** The JCA `ECGenParameterSpec` name. */
    val jcaCurve: String,
    /** The JCA `Signature` name, DER output. */
    val jcaSignature: String,
    /** The group order n. */
    val order: BigInteger,
) {
    P256(
        jwkCrv = "P-256",
        jwsAlgorithm = "ES256",
        coseAlgorithm = -7,
        jcaCurve = "secp256r1",
        jcaSignature = "SHA256withECDSA",
        order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16),
    ),
    P384(
        jwkCrv = "P-384",
        jwsAlgorithm = "ES384",
        coseAlgorithm = -35,
        jcaCurve = "secp384r1",
        jcaSignature = "SHA384withECDSA",
        order = BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
            16,
        ),
    ),
    ;

    /** The byte length of one scalar (`r`, `s`) and of one affine coordinate. */
    val scalarBytes: Int get() = (order.bitLength() + 7) / 8

    /** The Nimbus JWS algorithm. */
    val jws: JWSAlgorithm get() = JWSAlgorithm.parse(jwsAlgorithm)

    /** The Nimbus JWK curve. */
    val nimbusCurve: Curve get() = Curve.parse(jwkCrv)

    companion object {
        /** The curve of [key], read from its domain parameters. */
        fun of(key: JcaECKey): EcCurve = entries.firstOrNull { it.order == key.params.order }
            ?: throw unsupported("an EC key whose curve has order ${key.params.order.toString(16)}")

        /** The curve of [key], read from its JWK `crv`. */
        fun of(key: ECKey): EcCurve = fromJwkCrv(key.curve?.name)

        /** The curve a JWK `crv` names. */
        fun fromJwkCrv(crv: String?): EcCurve = entries.firstOrNull { it.jwkCrv == crv }
            ?: throw unsupported("the curve $crv")

        /** The curve a JWS `alg` (case-insensitive) names. */
        fun fromJwsAlgorithm(algorithm: String): EcCurve =
            entries.firstOrNull { it.jwsAlgorithm.equals(algorithm, ignoreCase = true) }
                ?: throw unsupported("the algorithm $algorithm")

        private fun unsupported(what: String) =
            KeystoreException("This keystore does not support $what", errorCode = "unsupported_algorithm")
    }
}
