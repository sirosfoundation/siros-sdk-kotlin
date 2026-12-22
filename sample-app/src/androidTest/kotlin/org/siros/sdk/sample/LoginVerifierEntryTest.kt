// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.sample

import androidx.compose.material3.SnackbarHostState
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class LoginVerifierEntryTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun verifierIsAvailableWithoutAnAccount() {
        var opened = false
        compose.setContent {
            LoginScreen(
                cachedAccounts = emptyList(),
                backendUrl = "https://wallet.example",
                tenantId = "default",
                engineUrl = "",
                useWmpProtocol = false,
                wmpEngineMode = org.siros.sdk.wallet.WmpEngineMode.LEGACY_WS,
                wmpSendUrl = "",
                wmpSseUrl = "",
                showPreLoginSettings = false,
                isLoading = false,
                snackbarHostState = SnackbarHostState(),
                onLogin = {},
                onLoginAccount = {},
                onForgetAccount = {},
                onRegister = {},
                onVerify = { opened = true },
                onUpdateBackendUrl = {},
                onUpdateTenantId = {},
                onUpdateEngineUrl = {},
                onUpdateUseWmpProtocol = {},
                onUpdateWmpEngineMode = { _, _, _ -> },
            )
        }

        compose.onNodeWithContentDescription("Settings").assertDoesNotExist()
        compose.onNodeWithText("Verify nearby mdoc (no account required)")
            .assertIsDisplayed()
            .performClick()

        assertTrue(opened)
    }

    @Test
    fun settingsGearManagesBackendProfiles() {
        val current = BackendProfile(id = "current", name = "Current", backendUrl = "https://current.example")
        val other = BackendProfile(id = "other", name = "Other", backendUrl = "https://other.example")
        var saved: BackendProfile? = null
        var switched: String? = null
        var deleted: String? = null
        compose.setContent {
            LoginScreen(
                cachedAccounts = emptyList(),
                backendUrl = "https://wallet.example",
                tenantId = "default",
                engineUrl = "",
                useWmpProtocol = false,
                wmpEngineMode = org.siros.sdk.wallet.WmpEngineMode.LEGACY_WS,
                wmpSendUrl = "",
                wmpSseUrl = "",
                backends = listOf(current, other),
                currentBackendId = current.id,
                onSwitchBackend = { switched = it },
                onSaveBackend = { saved = it },
                onDeleteBackend = { deleted = it },
                showPreLoginSettings = true,
                isLoading = false,
                snackbarHostState = SnackbarHostState(),
                onLogin = {},
                onLoginAccount = {},
                onForgetAccount = {},
                onRegister = {},
                onVerify = {},
                onUpdateBackendUrl = {},
                onUpdateTenantId = {},
                onUpdateEngineUrl = {},
                onUpdateUseWmpProtocol = {},
                onUpdateWmpEngineMode = { _, _, _ -> },
            )
        }

        compose.onNodeWithContentDescription("Settings")
            .assertIsDisplayed()
            .performClick()
        compose.onNodeWithText("Connection Settings").assertIsDisplayed()

        compose.onNodeWithContentDescription("Use Other").performClick()
        assertEquals(other.id, switched)
        compose.onNodeWithText("Switch backend?").assertDoesNotExist()

        compose.onAllNodesWithText("Edit")[1].performClick()
        compose.onNodeWithText("Name").performTextClearance()
        compose.onNodeWithText("Name").performTextInput("Other renamed")
        compose.onNodeWithText("Save").performClick()
        assertEquals("Other renamed", saved?.name)

        compose.onAllNodesWithText("Delete")[1].performClick()
        assertEquals(other.id, deleted)

        compose.onNodeWithText("Add backend").performClick()
        compose.onNodeWithText("Name").performTextInput("Sandbox")
        compose.onAllNodesWithText("Backend URL")[1].performTextClearance()
        compose.onAllNodesWithText("Backend URL")[1].performTextInput("https://sandbox.example")
        compose.onNodeWithText("Save").performClick()
        assertEquals("Sandbox", saved?.name)
        assertEquals("https://sandbox.example", saved?.backendUrl)
    }
}
