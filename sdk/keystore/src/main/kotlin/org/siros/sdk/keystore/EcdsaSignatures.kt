// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.keystore

import java.math.BigInteger
import java.security.interfaces.ECPublicKey
import java.util.Base64
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.siros.sdk.credentials.KeystoreException

/**
 * ECDSA signature encodings for any [EcCurve]: the DER `ECDSA-Sig-Value` that `java.security.Signature` and the
 * Android Keystore produce, and the raw `r || s` (two scalars of [EcCurve.scalarBytes] each: 64 bytes for P-256, 96 for
 * P-384) that JWS (RFC 7518 §3.4) and COSE (RFC 9053 §2.1) carry and that [Signer.sign] returns. The curve is always
 * passed in or read from the key, never assumed.
 */
internal object EcdsaSignatures {

    /**
     * The raw `r || s` of a DER signature on [curve], with `s` in the lower half of the group order (`s' = n - s` when
     * `s > n/2`). Both forms verify; the low one is the canonical form some verifiers and circuits insist on, so this
     * signer never hands out the other.
     *
     * @throws KeystoreException when [der] is not a well-formed `ECDSA-Sig-Value` on [curve].
     */
    fun derToRawLowS(der: ByteArray, curve: EcCurve): ByteArray {
        val (r, s) = parseDer(der, curve)
        val sLow = if (s > curve.order.shiftRight(1)) curve.order - s else s
        return fixed(r, curve) + fixed(sLow, curve)
    }

    /** The DER `ECDSA-Sig-Value` of a raw `r || s` on [curve] (for verifying with `java.security`). */
    fun rawToDer(raw: ByteArray, curve: EcCurve): ByteArray {
        val n = curve.scalarBytes
        require(raw.size == 2 * n) { "A ${curve.jwkCrv} signature is ${2 * n} bytes, not ${raw.size}" }
        val r = derInteger(BigInteger(1, raw.copyOfRange(0, n)))
        val s = derInteger(BigInteger(1, raw.copyOfRange(n, 2 * n)))
        val body = r + s
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    /**
     * The public JWK (RFC 7518 §6.2.1) of an EC key: `kty`, `crv` (the key's own curve), `x`, `y` (each
     * [EcCurve.scalarBytes] long), and `kid` when given. `WscdKeystoreAdapter` embeds this JWK unchanged into a
     * credential proof, and `SirosWallet.extractProofKeyId` reads [kid] back from it to recover the holder key a
     * multi-key mdoc batch was proved with - omitting it loses that binding.
     *
     * EC2-form by construction: this is the ECDSA-only signer's export, the JWK half of
     * [EcdsaSignatures] itself. The key-form-generic storage and identity surfaces (OKP, AKP)
     * live in [StoredKeypair] (#480); the Android Keystore plugin that calls this makes EC
     * keys only.
     *
     * [kid] is JSON-escaped (via [buildJsonObject], not raw string interpolation): the key id a custom `newAlias`
     * produces is not guaranteed to be a clean UUID, and an unescaped `"` would corrupt the exported JSON while a
     * `\` could silently change the decoded id and break the proof's key binding.
     *
     * @throws KeystoreException `unsupported_algorithm` when the key is not on a supported [EcCurve].
     */
    fun publicJwk(key: ECPublicKey, kid: String? = null): String {
        val curve = EcCurve.of(key)
        val enc = Base64.getUrlEncoder().withoutPadding()
        val x = enc.encodeToString(fixed(key.w.affineX, curve))
        val y = enc.encodeToString(fixed(key.w.affineY, curve))
        return buildJsonObject {
            put("kty", JsonPrimitive("EC"))
            put("crv", JsonPrimitive(curve.jwkCrv))
            put("x", JsonPrimitive(x))
            put("y", JsonPrimitive(y))
            if (kid != null) put("kid", JsonPrimitive(kid))
        }.toString()
    }

    /** [value] as exactly [EcCurve.scalarBytes] big-endian bytes. */
    private fun fixed(value: BigInteger, curve: EcCurve): ByteArray {
        val n = curve.scalarBytes
        val bytes = value.toByteArray()
        return when {
            bytes.size == n -> bytes
            bytes.size == n + 1 && bytes[0] == 0.toByte() -> bytes.copyOfRange(1, bytes.size)
            bytes.size < n -> ByteArray(n - bytes.size) + bytes
            else -> throw KeystoreException("A ${curve.jwkCrv} scalar does not fit in $n bytes", errorCode = "invalid_signature")
        }
    }

    private fun derInteger(value: BigInteger): ByteArray {
        val bytes = value.toByteArray() // minimal two's complement: a leading 0x00 keeps it positive
        return byteArrayOf(0x02, bytes.size.toByte()) + bytes
    }

    /**
     * `SEQUENCE { INTEGER r, INTEGER s }`, strict DER: short-form lengths (a P-384 signature is at most 104 bytes, so
     * every supported curve fits), minimal integers, `0 < r, s < n`.
     */
    private fun parseDer(der: ByteArray, curve: EcCurve): Pair<BigInteger, BigInteger> {
        fun bad(): Nothing = throw KeystoreException("Not a DER ${curve.jwkCrv} ECDSA signature", errorCode = "invalid_signature")
        if (der.size < 8 || der[0] != 0x30.toByte()) bad()
        val seqLen = der[1].toInt() and 0xFF
        if (seqLen >= 0x80 || seqLen != der.size - 2) bad()
        val (r, afterR) = readDerInteger(der, 2, curve) ?: bad()
        val (s, end) = readDerInteger(der, afterR, curve) ?: bad()
        if (end != der.size) bad()
        if (r.signum() == 0 || s.signum() == 0 || r >= curve.order || s >= curve.order) bad()
        return r to s
    }

    /**
     * The non-negative, minimally encoded DER `INTEGER` at [pos], at most one byte wider than the curve's scalar, and
     * the position after it; null when there is none.
     */
    private fun readDerInteger(der: ByteArray, pos: Int, curve: EcCurve): Pair<BigInteger, Int>? {
        if (pos + 2 > der.size || der[pos] != 0x02.toByte()) return null
        val len = der[pos + 1].toInt() and 0xFF
        if (len == 0 || len > curve.scalarBytes + 1 || pos + 2 + len > der.size) return null
        val bytes = der.copyOfRange(pos + 2, pos + 2 + len)
        val negative = bytes[0].toInt() and 0x80 != 0
        val notMinimal = bytes.size > 1 && bytes[0] == 0.toByte() && bytes[1].toInt() and 0x80 == 0
        if (negative || notMinimal) return null
        return BigInteger(1, bytes) to pos + 2 + len
    }
}
