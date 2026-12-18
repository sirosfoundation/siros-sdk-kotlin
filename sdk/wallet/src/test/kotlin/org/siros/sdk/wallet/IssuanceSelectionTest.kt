package org.siros.sdk.wallet

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertNull
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.siros.sdk.credentials.CredentialOffer

class IssuanceSelectionTest {
    private val offered = listOf("pid", "mdl", "diploma")

    @Test
    fun `plural offer retains every id and legacy single offer defaults its list`() {
        val plural = CredentialOffer(
            credentialConfigurationId = "pid",
            credentialIssuerIdentifier = "https://issuer.example",
            credentialName = "PID",
            issuerName = "Issuer",
            credentialConfigurationIds = offered,
        )
        assertEquals(offered, plural.credentialConfigurationIds)

        val single = plural.copy(credentialConfigurationId = "pid", credentialConfigurationIds = listOf("pid"))
        assertEquals(listOf("pid"), single.credentialConfigurationIds)
    }

    @Test
    fun `malformed plural offers and offered-id lists are refused`() {
        assertThrows(IllegalArgumentException::class.java) {
            CredentialOffer(
                credentialConfigurationId = "pid",
                credentialIssuerIdentifier = "https://issuer.example",
                credentialName = "PID",
                issuerName = "Issuer",
                credentialConfigurationIds = emptyList(),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            CredentialOffer(
                credentialConfigurationId = "mdl",
                credentialIssuerIdentifier = "https://issuer.example",
                credentialName = "mDL",
                issuerName = "Issuer",
                credentialConfigurationIds = offered,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            CredentialOffer(
                credentialConfigurationId = "pid",
                credentialIssuerIdentifier = "https://issuer.example",
                credentialName = "PID",
                issuerName = "Issuer",
                credentialConfigurationIds = listOf("pid", "pid"),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            validatedIssuanceSelection(emptyList(), listOf("pid"), IssuanceSelectionPolicy.CHOOSE)
        }
        assertThrows(IllegalArgumentException::class.java) {
            validatedIssuanceSelection(listOf("pid", "pid"), listOf("pid"), IssuanceSelectionPolicy.CHOOSE)
        }
    }

    @Test
    fun `issuance consent defaults to a closed refusal`() = runBlocking {
        val listener = object : WalletEventListener {
            override suspend fun onCredentialSelectionRequired(request: PresentationRequest): List<Long> = emptyList()
        }
        assertNull(listener.onIssuanceConsentRequired(pluralOfferForTest()))
    }

    private fun pluralOfferForTest() = CredentialOffer(
        credentialConfigurationId = "pid",
        credentialIssuerIdentifier = "https://issuer.example",
        credentialName = "PID",
        issuerName = "Issuer",
        credentialConfigurationIds = offered,
    )

    @Test
    fun `issue all accepts only the complete offer in issuer order`() {
        assertEquals(
            offered,
            validatedIssuanceSelection(offered, offered.reversed(), IssuanceSelectionPolicy.ISSUE_ALL),
        )
        assertThrows(IllegalArgumentException::class.java) {
            validatedIssuanceSelection(offered, listOf("pid"), IssuanceSelectionPolicy.ISSUE_ALL)
        }
    }

    @Test
    fun `choose accepts a subset but declining or inventing ids fails closed`() {
        assertEquals(
            listOf("pid", "diploma"),
            validatedIssuanceSelection(offered, listOf("diploma", "pid"), IssuanceSelectionPolicy.CHOOSE),
        )
        for (answer in listOf(null, emptyList(), listOf("unknown"), listOf("pid", "pid"))) {
            assertThrows(IllegalArgumentException::class.java) {
                validatedIssuanceSelection(offered, answer, IssuanceSelectionPolicy.CHOOSE)
            }
        }
    }
}
