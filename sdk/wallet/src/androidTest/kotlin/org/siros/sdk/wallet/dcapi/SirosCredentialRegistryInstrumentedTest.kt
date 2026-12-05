// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet.dcapi

import androidx.credentials.registry.provider.ClearCredentialRegistryRequest
import androidx.credentials.registry.provider.RegistryManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Does the platform accept a matcher the SDK supplies, and does the blob it
 * registers decode?
 *
 * On a device rather than in Robolectric because neither answer can be faked:
 * one is Play Services' own acceptance of our bytes, the other needs the real
 * native library behind the UniFFI bindings, which a JVM test cannot load at
 * all.
 *
 * Needs no wallet login and no credentials, which is what makes it automatable
 * when the full picker flow is not.
 */
@RunWith(AndroidJUnit4::class)
class SirosCredentialRegistryInstrumentedTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext


}
