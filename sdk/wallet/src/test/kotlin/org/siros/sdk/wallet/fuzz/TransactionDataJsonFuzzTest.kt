package org.siros.sdk.wallet.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import java.util.Base64
import java.util.stream.Stream
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import org.siros.sdk.credentials.TransactionDataError
import org.siros.sdk.wallet.transaction.TransactionDataDecoder
import org.siros.sdk.wallet.transaction.TransactionDataEntry

/** Fuzzes strict JSON/base64url/UTF-8 decoding of verifier-supplied transaction_data (#488). */
class TransactionDataJsonFuzzTest {
    companion object {
        @JvmStatic
        fun encodedJson(): Stream<Arguments> = listOf(
            """{"type":"payment","credential_ids":["q"],"payload":{"amount":"1.00"}}""",
            """{"type":"payment","credential_ids":["q"],"payload":{},"transaction_data_hashes_alg":["sha-256"]}""",
            """{"type":"payment","type":"other","credential_ids":["q"],"payload":{}}""",
            """{"type":"","credential_ids":[],"payload":null}""",
            """{"type":"payment","credential_ids":["q"],"payload":{""",
            "[]",
            "",
            "not json",
        ).map { Arguments.of(it.toByteArray(Charsets.UTF_8)) }.stream()
    }

    @MethodSource("encodedJson")
    @FuzzTest(maxDuration = "90s")
    fun decode_neverLeaksAnythingButTheTypedRefusal(data: ByteArray) {
        val raw = Base64.getUrlEncoder().withoutPadding().encodeToString(data)
        try {
            TransactionDataDecoder.decode(TransactionDataEntry(raw))
        } catch (e: Exception) {
            assertTrue(e is TransactionDataError) {
                "${e.javaClass.name} leaked out of strict transaction-data decoding: ${e.message}"
            }
        }
    }
}
