// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import com.upokecenter.cbor.CBORObject
import org.siros.sdk.credentials.mdoc.DocumentMdoc
import org.siros.sdk.credentials.mdoc.MdocCbor
import java.security.MessageDigest

/** ISO 18013-5 MSO value-digest binding for every issuer-signed item present. */
internal object MdocValueDigestValidator {
    /** Null when every presented item is bound by the signed MSO; otherwise a refusal reason. */
    fun refusal(document: DocumentMdoc): String? = runCatching {
        val mso = MdocCbor.decodeMso(document.issuerSigned.issuerAuth)
            ?: return "mdoc MSO could not be decoded"
        val algorithm = when (mso["digestAlgorithm"]?.AsString()) {
            "SHA-256" -> "SHA-256"
            "SHA-384" -> "SHA-384"
            "SHA-512" -> "SHA-512"
            else -> return "mdoc MSO uses an unsupported digest algorithm"
        }
        val valueDigests = mso["valueDigests"] ?: return "mdoc MSO has no value digests"
        for ((namespace, items) in document.issuerSigned.nameSpaces) {
            val namespaceDigests = valueDigests[CBORObject.FromObject(namespace)]
                ?: return "mdoc MSO has no digests for a presented namespace"
            for (item in items) {
                val expected = namespaceDigests[CBORObject.FromObject(item.item.digestId)]?.GetByteString()
                    ?: return "mdoc MSO has no digest for a presented item"
                val actual = MessageDigest.getInstance(algorithm).digest(item.original.EncodeToBytes())
                if (!MessageDigest.isEqual(expected, actual)) {
                    return "mdoc item value does not match its signed MSO digest"
                }
            }
        }
        null
    }.getOrElse { "mdoc MSO value-digest validation failed" }
}
