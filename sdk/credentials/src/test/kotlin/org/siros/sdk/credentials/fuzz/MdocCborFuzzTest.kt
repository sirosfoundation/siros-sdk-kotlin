// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.credentials.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import com.upokecenter.cbor.CBORException
import com.upokecenter.cbor.CBORObject
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.credentials.mdoc.MdocCbor

/**
 * Coverage-guided fuzz target for the stored mdoc credential parser
 * (`MdocCbor.parseStoredCredential`) - the holder-side ingestion of
 * issuer-produced credential bytes (the `documents[]` envelope or a bare
 * `IssuerSigned` structure).
 *
 * Property: every input either parses or is refused by a parse-level
 * exception (`CBORException` / `IllegalArgumentException` - the parser's
 * documented refusal channel). Any other throwable leaking out is a finding.
 *
 * Regression mode replays the seeds below + checked-in crash inputs during
 * plain `./gradlew test`; `JAZZER_FUZZ=1` switches to live fuzzing (fuzz.yml).
 */
class MdocCborFuzzTest {

    companion object {
        /**
         * Seed: a minimal `documents[]` envelope with the shapes the parser
         * walks (`docType`, `issuerSigned.nameSpaces`, `issuerAuth`), plus a
         * bare-`IssuerSigned` shape. Deep `issuerAuth` COSE structure is left
         * for coverage-guided mutation to explore - the seeds here pin the
         * envelope walk.
         */
        @JvmStatic
        fun storedCredentialShaped(): Stream<Arguments> {
            val emptyNamespace = CBORObject.NewMap().apply {
                set(CBORObject.FromObject("org.iso.18013.5.1"), CBORObject.NewArray())
            }
            val document = CBORObject.NewMap().apply {
                set(CBORObject.FromObject("docType"), CBORObject.FromObject("org.iso.18013.5.1.mDL"))
                set(CBORObject.FromObject("issuerSigned"), CBORObject.NewMap().apply {
                    set(CBORObject.FromObject("nameSpaces"), emptyNamespace)
                    set(CBORObject.FromObject("issuerAuth"), CBORObject.NewArray())
                })
            }
            val enveloped = CBORObject.NewMap().apply {
                set(CBORObject.FromObject("documents"), CBORObject.NewArray().apply { Add(document) })
            }
            val bareIssuerSigned = CBORObject.NewMap().apply {
                set(CBORObject.FromObject("nameSpaces"), emptyNamespace)
                set(CBORObject.FromObject("issuerAuth"), CBORObject.NewArray())
            }
            return listOf(enveloped.EncodeToBytes(), bareIssuerSigned.EncodeToBytes(), ByteArray(0))
                .map { Arguments.of(it) }.stream()
        }
    }

    @MethodSource("storedCredentialShaped")
    @FuzzTest(maxDuration = "90s")
    fun parseStoredCredential_neverLeaksUnexpectedThrowables(bytes: ByteArray) {
        try {
            MdocCbor.parseStoredCredential(bytes)
        } catch (e: Exception) {
            assertTrue(
                e is CBORException || e is IllegalArgumentException,
            ) { "${e.javaClass.name} leaked out of the mdoc parser for fuzz input: ${e.message}" }
        }
    }
}
