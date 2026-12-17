package org.siros.sdk.wallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.credentials.CredentialMatcher
import org.siros.sdk.credentials.WalletException
import java.lang.reflect.InvocationTargetException

class ConsentClaimPathsTest {
    private val match = CredentialMatcher.MatchResult(
        queryId = "pid",
        format = "dc+sd-jwt",
        candidates = emptyList(),
        requestedClaims = listOf(listOf("given_name"), listOf("birth_date")),
    )

    private fun wallet(): SirosWallet {
        val unsafeClass = Class.forName("sun.misc.Unsafe")
        val field = unsafeClass.getDeclaredField("theUnsafe")
        field.isAccessible = true
        return unsafeClass.getMethod("allocateInstance", Class::class.java)
            .invoke(field.get(null), SirosWallet::class.java) as SirosWallet
    }

    private fun call(
        returned: PresentationConsentSelection,
        claimAware: Boolean,
        hasDcqlQuery: Boolean = true,
    ): Collection<List<String>>? {
        val method = SirosWallet::class.java.getDeclaredMethod(
            "consentClaimPaths",
            PresentationConsentSelection::class.java,
            Boolean::class.javaPrimitiveType,
            CredentialMatcher.MatchResult::class.java,
            Boolean::class.javaPrimitiveType,
        )
        method.isAccessible = true
        return try {
            @Suppress("UNCHECKED_CAST")
            method.invoke(wallet(), returned, claimAware, match, hasDcqlQuery) as Collection<List<String>>?
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }
    }

    @Test
    fun legacySelectionAloneInheritsDcqlOnlyWhenThereIsAQuery() {
        val returned = PresentationConsentSelection(7, null, null)
        assertEquals(match.requestedClaims, call(returned, claimAware = false))
        assertNull(call(returned, claimAware = false, hasDcqlQuery = false))
        assertNull(call(returned.copy(queryId = "pid"), claimAware = false))
    }

    @Test
    fun claimAwareSelectionPreservesNullEmptyAndPartialAnswersWithoutAQueryId() {
        assertNull(call(PresentationConsentSelection(7, null, null), claimAware = true))
        assertEquals(
            emptySet<List<String>>(),
            call(PresentationConsentSelection(7, null, emptySet()), claimAware = true),
        )
        assertEquals(
            setOf(listOf("given_name")),
            call(PresentationConsentSelection(7, null, setOf(listOf("given_name"))), claimAware = true),
        )
    }

    @Test
    fun claimAwareSelectionRejectsAClaimOutsideTheResolvedQuery() {
        val e = assertThrows(WalletException::class.java) {
            call(PresentationConsentSelection(7, null, setOf(listOf("national_id"))), claimAware = true)
        }
        assertTrue(e.message!!.contains("not requested"))
    }
}
