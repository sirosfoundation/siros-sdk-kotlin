package org.siros.sdk.wallet

import com.upokecenter.cbor.CBORObject
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.siros.sdk.credentials.mdoc.DocumentMdoc
import org.siros.sdk.credentials.mdoc.IssuerSignedItem
import org.siros.sdk.credentials.mdoc.IssuerSignedMdoc
import org.siros.sdk.credentials.mdoc.NamespaceItem
import java.security.MessageDigest

class MdocValueDigestValidatorTest {
    private val namespace = "org.example"

    private fun item(value: String): NamespaceItem {
        val decoded = CBORObject.NewMap().apply {
            this["digestID"] = CBORObject.FromObject(1)
            this["random"] = CBORObject.FromObject(ByteArray(16))
            this["elementIdentifier"] = CBORObject.FromObject("given_name")
            this["elementValue"] = CBORObject.FromObject(value)
        }
        val original = CBORObject.FromObjectAndTag(decoded.EncodeToBytes(), 24)
        return NamespaceItem(IssuerSignedItem(1, ByteArray(16), "given_name", CBORObject.FromObject(value)), original)
    }

    private fun document(item: NamespaceItem, digestFor: NamespaceItem): DocumentMdoc {
        val digests = CBORObject.NewMap().apply {
            this[CBORObject.FromObject(1)] = CBORObject.FromObject(MessageDigest.getInstance("SHA-256").digest(digestFor.original.EncodeToBytes()))
        }
        val mso = CBORObject.NewMap().apply {
            this["digestAlgorithm"] = CBORObject.FromObject("SHA-256")
            this["valueDigests"] = CBORObject.NewMap().apply { this[CBORObject.FromObject(namespace)] = digests }
        }
        val issuerAuth = CBORObject.NewArray().apply {
            Add(CBORObject.FromObject(ByteArray(0)))
            Add(CBORObject.NewMap())
            Add(CBORObject.FromObject(mso.EncodeToBytes()))
            Add(CBORObject.FromObject(ByteArray(0)))
        }
        return DocumentMdoc("org.example.doc", IssuerSignedMdoc(mapOf(namespace to listOf(item)), issuerAuth))
    }

    @Test
    fun `presented item must match its signed MSO digest`() {
        val issued = item("Alice")
        assertNull(MdocValueDigestValidator.refusal(document(issued, issued)))
        assertNotNull(MdocValueDigestValidator.refusal(document(item("Mallory"), issued)))
    }
}
