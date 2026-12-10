// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.transport.wmp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The WMP error-code range (WMP Core Section 3.8, after spec #91): -31000 to
 * -31099, the base and the `wmp` profile — the constants here are the table
 * member for member. `-31021` is RESERVED ("Not assigned. Reserved; an
 * implementation MUST NOT use it for another meaning"): no constant is
 * defined for it, and none may ever be.
 */
class WmpErrorCodesTest {

    @Test
    fun theConstantsAreWmpCoreSection38sTable() {
        // JSON-RPC 2.0's own block.
        assertEquals(-32700, WmpErrorCodes.PARSE_ERROR)
        assertEquals(-32600, WmpErrorCodes.INVALID_REQUEST)
        assertEquals(-32601, WmpErrorCodes.METHOD_NOT_FOUND)
        assertEquals(-32602, WmpErrorCodes.INVALID_PARAMS)
        assertEquals(-32603, WmpErrorCodes.INTERNAL_ERROR)
        // WMP Core Section 3.8's table, member for member.
        assertEquals(-31000, WmpErrorCodes.SESSION_NOT_FOUND)
        assertEquals(-31001, WmpErrorCodes.SESSION_EXPIRED)
        assertEquals(-31002, WmpErrorCodes.NOT_AUTHORIZED)
        assertEquals(-31003, WmpErrorCodes.ENCRYPTION_REQUIRED)
        assertEquals(-31004, WmpErrorCodes.MLS_ERROR)
        assertEquals(-31005, WmpErrorCodes.CAPABILITY_NOT_SUPPORTED)
        assertEquals(-31006, WmpErrorCodes.FLOW_ERROR)
        assertEquals(-31007, WmpErrorCodes.RATE_LIMITED)
        assertEquals(-31008, WmpErrorCodes.PARTICIPANT_NOT_FOUND)
        assertEquals(-31009, WmpErrorCodes.EVIDENCE_REQUIRED)
        assertEquals(-31010, WmpErrorCodes.SIGNATURE_INVALID)
        assertEquals(-31011, WmpErrorCodes.TIMESTAMP_INVALID)
        assertEquals(-31012, WmpErrorCodes.IDENTITY_ASSERTION_INVALID)
        assertEquals(-31013, WmpErrorCodes.VERSION_NOT_SUPPORTED)
        assertEquals(-31014, WmpErrorCodes.QUEUE_FULL)
        assertEquals(-31015, WmpErrorCodes.DELEGATION_INVALID)
        assertEquals(-31016, WmpErrorCodes.CONSIGNMENT_MODE_UNSUPPORTED)
        assertEquals(-31017, WmpErrorCodes.ASSURANCE_LEVEL_UNSUPPORTED)
        assertEquals(-31018, WmpErrorCodes.POLICY_UNSUPPORTED)
        assertEquals(-31019, WmpErrorCodes.PLAINTEXT_HASH_MISMATCH)
        assertEquals(-31020, WmpErrorCodes.ISSUER_NOT_ENTITLED)
        assertEquals(-31022, WmpErrorCodes.GROUP_NOT_FOUND)
    }

    @Test
    fun minus31021IsReservedNeverDefinedAndNoCodeLivesOutsideTheRange() {
        // Every public Int constant of the object, by reflection: the whole WMP
        // range is -31000 to -31099, -31021 is not among them (it is reserved,
        // not assigned - do not define or use it), and the invented -32000-series
        // codes of earlier drafts are gone.
        val codes = WmpErrorCodes::class.java.declaredFields
            .filter { it.type == Integer.TYPE || it.type == java.lang.Integer::class.java }
            .associate { it.name to it.getInt(null) }
        assertTrue("the table is non-empty (${codes.size})", codes.size >= 27)
        codes.forEach { (name, code) ->
            val inJsonRpc = code in -32700..-32600
            val inWmp = code in -31099..-31000
            assertTrue("$name ($code) is outside JSON-RPC's and WMP's ranges", inJsonRpc || inWmp)
        }
        assertFalse("a constant is defined for the reserved -31021", -31021 in codes.values)
        // -31020 and -31022 exist (the table's neighbours of the reserved hole).
        assertTrue(-31020 in codes.values)
        assertTrue(-31022 in codes.values)
        // No implementation-defined server-error range codes remain.
        assertTrue(codes.values.none { it in -32000..-32099 })
    }
}
