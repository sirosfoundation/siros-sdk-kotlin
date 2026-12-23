// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
package org.siros.sdk.wallet

import io.mockk.Runs
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.slot
import io.mockk.verify
import java.security.MessageDigest
import java.util.Base64
import kotlin.reflect.full.callSuspend
import kotlin.reflect.full.declaredMemberFunctions
import kotlin.reflect.jvm.isAccessible
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.siros.sdk.auth.BackendApiClient
import org.siros.sdk.auth.keyAttestationNotQualifyingReason
import org.siros.sdk.credentials.BackendApiException
import org.siros.sdk.credentials.InMemoryCredentialStore
import org.siros.sdk.credentials.StoredCredential
import org.siros.sdk.keystore.AttestationChain
import org.siros.sdk.keystore.KeyInfo
import org.siros.sdk.keystore.KeystoreManager
import org.siros.sdk.keystore.UserAuthenticator
import org.siros.sdk.keystore.WscdKeystoreAdapter
import org.siros.sdk.keystore.WscdManager

/** Instance-key evidence in the WIA flow (go-wallet-backend pull 486): one key per challenge, a NEW key and challenge on failure. */
@OptIn(ExperimentalCoroutinesApi::class)
class InstanceKeyEvidenceFlowTest {
    private val chain1 = AttestationChain(listOf(byteArrayOf(-1, -1, -1, -5, -17, -66), byteArrayOf(4, 5), byteArrayOf(6)), ByteArray(0), AttestationChain.FORMAT_ANDROID_KEY)
    private val chain2 = AttestationChain(listOf(byteArrayOf(9, 9, 9), byteArrayOf(8)), ByteArray(0), AttestationChain.FORMAT_ANDROID_KEY)

    private class Rig(
        val wallet: SirosWallet,
        val keystore: KeystoreManager,
        val api: BackendApiClient,
        val stored: () -> String?,
        val clock: LongArray,
        val setStored: (String?) -> Unit = {},
        val setAccount: (String?) -> Unit = {},
        val fingerprint: Array<String> = arrayOf("os-1"),
    )

    private var jwtCounter = 0

    /** A WIA-shaped JWT; [tag] makes it distinguishable. */
    private fun jwt(tag: String = "wia${jwtCounter++}"): String {
        val b = { s: String -> Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray()) }
        return b("""{"alg":"none"}""") + "." + b("""{"exp":${System.currentTimeMillis() / 1000 + 3600},"tag":"$tag"}""") + ".sig"
    }

    private fun rig(
        capable: Boolean = true,
        existingKey: String? = null,
        challenges: List<String> = listOf("C-1", "C-2", "C-3"),
        credentials: List<StoredCredential> = emptyList(),
    ): Rig {
        var stored: String? = existingKey
        var account: String? = "acct-A"
        val sessionStore = mockk<SessionStore>(relaxed = true)
        every { sessionStore.activeAccountId } answers { account }
        every { sessionStore.instanceKeyId } answers { stored }
        every { sessionStore.instanceKeyId = any() } answers { stored = firstArg() }
        val keystore = mockk<KeystoreManager>(relaxed = true)
        every { keystore.supportsAttestedKeyGeneration } returns capable
        val live = mutableListOf<String>()
        existingKey?.let { live += it }
        every { keystore.listKeys() } answers { live.map { KeyInfo(it, "ES256", 0L) } }
        coEvery { keystore.generateKey(any()) } answers { "plain-key".also { live += it } }
        var n = 0
        coEvery { keystore.generateAttestedKey(any(), any()) } answers { "attested-${++n}".also { live += it } }
        coEvery { keystore.attestationChain("attested-1") } returns chain1
        coEvery { keystore.attestationChain("attested-2") } returns chain2
        coEvery { keystore.generateKeyProof(keyId = any(), typ = any(), issuer = any(), audience = any(), extraClaims = any()) } returns "pop"
        val api = mockk<BackendApiClient>(relaxed = true)
        var c = 0
        coEvery { api.requestWIAChallenge() } answers { buildJsonObject { put("challenge", JsonPrimitive(challenges[c++])) } }
        val clock = longArrayOf(1_000_000L)
        val wallet = SirosWalletTest().newWallet(
            "_state" to MutableStateFlow<WalletState>(WalletState.Ready(userId = "u", displayName = "A")),
            "scope" to CoroutineScope(SupervisorJob()),
            "sessionStore" to sessionStore,
            "keystore" to keystore,
            "apiClient" to api,
            "instanceKeyMutex" to kotlinx.coroutines.sync.Mutex(),
            "wiaMutex" to kotlinx.coroutines.sync.Mutex(),
            "dpopBoundInstanceKeys" to java.util.concurrent.ConcurrentHashMap.newKeySet<String>(),
            "credentialStore" to InMemoryCredentialStore().apply {
                credentials.forEach { credential -> runBlocking { save(credential) } }
            },
            "config" to WalletConfig(backendUrl = "https://wallet.example.com", redirectUri = "siros-sample://callback"),
        )
        wallet.instanceKeyClock = { clock[0] }
        val fingerprint = arrayOf("os-1")
        wallet.deviceStateFingerprint = { fingerprint[0] }
        return Rig(wallet, keystore, api, { stored }, clock, { stored = it }, { account = it }, fingerprint)
    }

    private fun obtain(wallet: SirosWallet): String? {
        val m = SirosWallet::class.declaredMemberFunctions.first { it.name == "ensureWalletInstanceAttestation" }
        m.isAccessible = true
        val tree = object : timber.log.Timber.Tree() {
            override fun log(priority: Int, tag: String?, message: String, t: Throwable?) { if (t != null) System.err.println("TIMBER: $message $t ${t.stackTrace.take(4)}") }
        }
        timber.log.Timber.plant(tree)
        try { return runBlocking { m.callSuspend(wallet) as String? } } finally { timber.log.Timber.uproot(tree) }
    }

    private fun x5c(o: JsonObject) = o["x5c"]!!.jsonArray.map { Base64.getDecoder().decode(it.jsonPrimitive.content) }

    @Test
    fun aCapableKeystore_generatesTheKeyForTheChallengeFirst_andSendsTheChainWithThatVeryChallenge() {
        val r = rig()
        val challengeBytes = slot<ByteArray>()
        coEvery { r.keystore.generateAttestedKey("ES256", capture(challengeBytes)) } returns "attested-1"
        val evidence = slot<JsonObject>()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = capture(evidence)) } returns jwt()
        assertNotNull(obtain(r.wallet))
        assertArrayEquals(InstanceKeyEvidence.challengeHash("C-1"), challengeBytes.captured)
        coVerify(exactly = 1) { r.api.requestWIAChallenge() } // C is fetched once and reused for the PoP and the request
        assertEquals("android_key", evidence.captured["type"]!!.jsonPrimitive.content)
        assertEquals(chain1.certificates.map { it.toList() }, x5c(evidence.captured).map { it.toList() }) // leaf first, standard base64
        assertEquals("attested-1", r.stored())
    }

    @Test
    fun aKeystoreWithoutTheCapability_keepsThePlainKeyAndSendsNoEvidence() {
        val r = rig(capable = false)
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = null) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.keystore.generateAttestedKey(any(), any()) }
        coVerify(exactly = 1) { r.keystore.generateKey("ES256") }
        coVerify(exactly = 0) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = matchNullable<JsonObject> { it != null }) }
    }

    @Test
    fun anExistingInstanceKey_isNeverReplacedOrAttestedRetroactively() {
        val r = rig(existingKey = "old-key")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = null) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.keystore.generateAttestedKey(any(), any()) }
        assertEquals("old-key", r.stored())
    }

    /**
     * Review of #312: a keystore sharing one key pool between the instance key and ordinary credential keys only
     * remembers which key is the instance key in memory (WscdKeystoreAdapter.attestedKeyIds) - a RESTORED instance
     * key id (read back from SessionStore after a process restart, never freshly generated this run) must still be
     * marked, or the exclusion from credential-proof auto-selection silently stops working after every restart.
     */
    @Test
    fun aRestoredExistingInstanceKey_isStillMarkedSoCredentialProofsNeverAutoSelectIt() {
        val r = rig(existingKey = "old-key")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = null) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 1) { r.keystore.markInstanceKey("old-key") }
    }

    @Test
    fun aFreshlyGeneratedInstanceKey_isMarkedSoCredentialProofsNeverAutoSelectIt() {
        val r = rig()
        val evidence = slot<JsonObject>()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = capture(evidence)) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 1) { r.keystore.markInstanceKey("attested-1") }
    }

    @Test
    fun refusedEvidence_isRetriedOnceWithANewKeyAndANewChallenge_andTheOldKeyIsDeleted() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        val second = slot<JsonObject>()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = capture(second)) } returns jwt()
        assertNotNull(obtain(r.wallet))
        assertEquals(chain2.certificates.map { it.toList() }, x5c(second.captured).map { it.toList() })
        assertEquals("attested-2", r.stored())
        coVerify(exactly = 1) { r.keystore.deleteKey("attested-1") }
    }

    @Test
    fun anUnavailableVerdict_isRetriedOnceToo_andTwoFailuresEndAsNoWia_neverBlockingIssuance() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(503, "unavailable", """{"error":"KEY_ATTESTATION_UNAVAILABLE"}""")
        assertNull(obtain(r.wallet))
        coVerify(exactly = 2) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
    }

    @Test
    fun aBackendThatDoesNotKnowTheEvidenceType_isAskedAgainAtOnceWithoutIt_onTheSameUnconsumedChallenge() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = matchNullable<JsonObject> { it != null }) } throws
            BackendApiException(400, "unsupported", """{"error":"KEY_ATTESTATION_TYPE_UNSUPPORTED"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = null) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 1) { r.api.requestWIAChallenge() }
        assertEquals("attested-1", r.stored()) // no rotation: nothing was consumed
    }

    @Test
    fun aPolicyRefusalIsNotAnEvidenceFailure_noKeyIsRotated() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(403, "refused", """{"error":"WIA_REFUSED_BY_POLICY"}""")
        assertNull(obtain(r.wallet))
        coVerify(exactly = 1) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        coVerify(exactly = 0) { r.keystore.deleteKey(any()) }
    }

    @Test
    fun aChallengeThatWentStaleBeforeUse_isNotSpent_theKeyIsReplacedInstead() {
        val r = rig()
        // The key is created when something else needs it (a DPoP request), long before the WIA is asked for.
        val ensure = SirosWallet::class.declaredMemberFunctions.first { it.name == "ensureInstanceKeyId" }
        ensure.isAccessible = true
        runBlocking { ensure.callSuspend(r.wallet) }
        r.clock[0] += 10 * 60 * 1000
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        assertEquals("attested-2", r.stored())
    }

    /**
     * Review of #312: the local "is this challenge still fresh" heuristic used to start its clock only AFTER
     * hardware key generation finished, undercounting a slow StrongBox/attestation generation as elapsed time.
     * A challenge fetched long enough ago to go stale DURING generation must still be treated as stale at use,
     * not reused just because no further time passed between generation finishing and the WIA request.
     */
    @Test
    fun aSlowHardwareKeyGenerationCountsTowardTheChallengesAgeNotJustTheTimeAfterItFinishes() {
        val r = rig()
        var n = 0
        coEvery { r.keystore.generateAttestedKey(any(), any()) } answers {
            // Generation itself (StrongBox + attestation) takes long enough alone to exceed the freshness window,
            // even though no further time passes before the WIA is requested right after this call returns. Only
            // the FIRST attempt is slow - the replacement's own generation is normal speed, so it is used
            // successfully (see aReplacementThatAlsoGoesStaleDuringGenerationIsNeverSubmittedEither for the case
            // where it, too, is slow).
            if (n == 0) r.clock[0] += 10 * 60 * 1000
            "attested-${++n}"
        }
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        assertEquals("attested-2", r.stored())
    }

    /**
     * Review of #312 (round 2): the freshness check used to run only once, before obtainWia's retry loop started -
     * a replacement challenge generated to fix a stale one could itself go stale during ITS OWN generation and
     * still be submitted unchecked, repeating the very bug the check exists to prevent. The check must run on
     * every loop iteration, not just the first.
     */
    @Test
    fun aReplacementThatAlsoGoesStaleDuringGenerationIsNeverSubmittedEither() {
        val r = rig()
        var n = 0
        coEvery { r.keystore.generateAttestedKey(any(), any()) } answers {
            // EVERY attempt's generation - including the replacement rotateInstanceKey generates for the first
            // stale challenge - is slow enough alone to exceed the freshness window. Nothing should ever be
            // submitted, so which key id comes back does not matter.
            r.clock[0] += 10 * 60 * 1000
            "attested-${++n}"
        }
        assertNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
    }

    /**
     * Review of #312: the local freshness heuristic alone would call the first challenge fresh (no local time
     * passes before it is used) - but the backend's own `expires_at` for it had already passed as of the fetch
     * itself. The server's own expiry must be honored even when the local heuristic disagrees.
     */
    @Test
    fun theServersExpiresAtIsHonoredEvenWhenTheLocalHeuristicWouldStillCallItFresh() {
        val r = rig()
        var n = 0
        coEvery { r.api.requestWIAChallenge() } answers {
            buildJsonObject {
                put("challenge", JsonPrimitive(if (n == 0) "C-1" else "C-2"))
                if (n == 0) put("expires_at", JsonPrimitive(r.clock[0] / 1000)) // already expired as of the fetch itself
                n++
            }
        }
        // If the stale server expiry is missed, C-1 is spent directly and the (unmocked-for-C-1) backend rejects it outright.
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "rejected", """{"error":"SOME_OTHER_ERROR"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNotNull(obtain(r.wallet))
        coVerify(exactly = 0) { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        assertEquals("attested-2", r.stored())
    }

    @Test
    fun evidenceIsBuiltOnlyFromAnAndroidChainWithinTheBackendsBounds() {
        assertNotNull(InstanceKeyEvidence.androidKey(chain1))
        assertNull(InstanceKeyEvidence.androidKey(null))
        assertNull("a FIDO2 attestation object is not an x5c", InstanceKeyEvidence.androidKey(chain1.copy(format = AttestationChain.FORMAT_FIDO2_PACKED)))
        assertNull("a leaf alone", InstanceKeyEvidence.androidKey(chain1.copy(certificates = listOf(byteArrayOf(1)))))
        assertNull("too many", InstanceKeyEvidence.androidKey(chain1.copy(certificates = List(9) { byteArrayOf(1) })))
        assertNull("a certificate over 8 KiB", InstanceKeyEvidence.androidKey(chain1.copy(certificates = listOf(ByteArray(8 * 1024 + 1), byteArrayOf(1)))))
        assertNull("over 32 KiB in all", InstanceKeyEvidence.androidKey(chain1.copy(certificates = List(5) { ByteArray(7 * 1024) })))
        assertNull("an empty certificate", InstanceKeyEvidence.androidKey(chain1.copy(certificates = listOf(byteArrayOf(1), byteArrayOf()))))
        // The challenge: SHA-256("siros-instance-key-v1" || C), C as issued; the backend's own vector for "AAAA".
        assertEquals(
            "2b720816b6d9f97343b4ac4e5821bdedcf26915d1795396c869b1706f142d428",
            InstanceKeyEvidence.challengeHash("AAAA").joinToString("") { "%02x".format(it) },
        )
    }

    private fun invoke(wallet: SirosWallet, name: String): Any? {
        val m = SirosWallet::class.declaredMemberFunctions.first { it.name == name }
        m.isAccessible = true
        return runBlocking { m.callSuspend(wallet) }
    }

    @Test
    fun twoConcurrentCallers_shareOneAcquisition_neitherUsesAKeyTheOtherReplaces() {
        val r = rig()
        var calls = 0
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } coAnswers {
            kotlinx.coroutines.delay(50)
            if (++calls == 1) throw BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
            jwt()
        }
        val results = runBlocking {
            val a = async(kotlinx.coroutines.Dispatchers.Default) { invoke(r.wallet, "ensureWalletInstanceAttestation") as String? }
            val b = async(kotlinx.coroutines.Dispatchers.Default) { invoke(r.wallet, "ensureWalletInstanceAttestation") as String? }
            listOf(a.await(), b.await())
        }
        assertTrue(results.all { it != null })
        assertEquals("both callers got the one WIA", results[0], results[1])
        assertEquals("one failed attempt and its retry, no second acquisition", 2, calls)
        coVerify(exactly = 1) { r.keystore.deleteKey("attested-1") }
        assertEquals("attested-2", r.stored())
    }

    @Test
    fun aFailureAfterAnAccountSwitch_neverTouchesTheNewAccountsKey() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } coAnswers {
            // While account A's request is in flight the user switches to B, who has a key of their own.
            r.setAccount("acct-B")
            r.setStored("B-key")
            throw BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        }
        assertNull(obtain(r.wallet))
        assertEquals("B's key is untouched", "B-key", r.stored())
        coVerify(exactly = 0) { r.keystore.deleteKey(any()) }
        coVerify(exactly = 1) { r.keystore.generateAttestedKey(any(), any()) } // only A's original key
    }

    /**
     * Review of #312: an account switch racing FIRST-USE key generation (the challenge fetch, then hardware
     * generation itself) must discard the orphaned key AND its now-unreferenceable pending evidence, the same
     * discipline rotateInstanceKey already applies to a switch racing a REPLACEMENT. Without it, a switch at exactly
     * this point used to just throw and leave both behind - repeated interrupted attempts could accumulate orphaned
     * keys in finite hardware storage.
     */
    @Test
    fun anAccountSwitchDuringFirstUseGenerationDiscardsTheOrphanedKeyAndItsPendingEvidence() {
        val r = rig()
        coEvery { r.keystore.generateAttestedKey(any(), any()) } answers {
            // The account switches while THIS call (challenge already fetched, hardware generation in progress) is live.
            r.setAccount("acct-B")
            "attested-1"
        }
        assertNull("WIA acquisition is best-effort; the account-switch failure is swallowed, not thrown out", obtain(r.wallet))
        coVerify(exactly = 1) { r.keystore.deleteKey("attested-1") }
    }

    @Test
    fun theKeyForDpopIsOnlyHandedOutAfterItsInitialAttestationSettled() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        // A DPoP request is the first thing to need the instance key: it must get the REPLACEMENT, never the key that was rotated away.
        val keyForDpop = invoke(r.wallet, "settledInstanceKeyId") as String
        assertEquals("attested-2", keyForDpop)
        assertEquals("attested-2", r.stored())
    }

    @Test
    fun aKeyThatTokensAreBoundToIsRetainedWhenItIsReplaced_anUnreferencedOneIsDeleted() {
        val r = rig()
        @Suppress("UNCHECKED_CAST")
        (getFieldOf(r.wallet, "dpopBoundInstanceKeys") as MutableSet<String>).add("attested-1")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNotNull(obtain(r.wallet))
        assertEquals("attested-2", r.stored())
        coVerify(exactly = 0) { r.keystore.deleteKey("attested-1") }
    }

    @Test
    fun aKeyBoundToADiipCredentialIsRetainedWhenItIsReplaced() {
        val didJwkKid = "did:jwk:eyJrdHkiOiJFQyJ9#0"
        val r = rig(
            credentials = listOf(
                StoredCredential(id = 1L, format = "dc+sd-jwt", raw = "raw", kid = didJwkKid, batchId = 1L, instanceId = 0),
            ),
        )
        coEvery { r.keystore.credentialKidMatchesKey("attested-1", didJwkKid) } returns true
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()

        assertNotNull(obtain(r.wallet))

        coVerify(exactly = 1) { r.keystore.credentialKidMatchesKey("attested-1", didJwkKid) }
        coVerify(exactly = 0) { r.keystore.deleteKey("attested-1") }
    }

    @Test
    fun anIndeterminateCredentialKeyLookupRetainsTheReplacedKey() {
        val didJwkKid = "did:jwk:eyJrdHkiOiJFQyJ9#0"
        val r = rig(
            credentials = listOf(
                StoredCredential(id = 1L, format = "dc+sd-jwt", raw = "raw", kid = didJwkKid, batchId = 1L, instanceId = 0),
            ),
        )
        coEvery { r.keystore.credentialKidMatchesKey("attested-1", didJwkKid) } returns null
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()

        assertNotNull(obtain(r.wallet))

        coVerify(exactly = 0) { r.keystore.deleteKey("attested-1") }
    }

    @Test
    fun aCredentialKeyLookupFailureAlsoRetainsTheReplacedKey() {
        val didJwkKid = "did:jwk:eyJrdHkiOiJFQyJ9#0"
        val r = rig(
            credentials = listOf(
                StoredCredential(id = 1L, format = "dc+sd-jwt", raw = "raw", kid = didJwkKid, batchId = 1L, instanceId = 0),
            ),
        )
        coEvery { r.keystore.credentialKidMatchesKey("attested-1", didJwkKid) } throws IllegalStateException("locked")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()

        assertNotNull(obtain(r.wallet))

        coVerify(exactly = 0) { r.keystore.deleteKey("attested-1") }
    }

    private fun getFieldOf(target: Any, name: String): Any? {
        val f = target.javaClass.getDeclaredField(name)
        f.isAccessible = true
        return f.get(target)
    }

    private fun notQualifying(reason: String) = BackendApiException(
        400, "not qualifying",
        """{"error":"KEY_ATTESTATION_NOT_QUALIFYING","message":"secret-message-text","details":{"reason":"$reason"}}""",
    )

    @Test
    fun notQualifying_isAHardFailureForThatKey_noRetryNoNewKey_andOnlyTheReasonIsLogged() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws notQualifying("bootloader_unlocked")
        val logged = StringBuilder()
        val tree = object : timber.log.Timber.Tree() {
            override fun log(priority: Int, tag: String?, message: String, t: Throwable?) { logged.append(message).append('\n') }
        }
        timber.log.Timber.plant(tree)
        try {
            assertNull("best-effort: no WIA, issuance goes on", obtain(r.wallet))
        } finally {
            timber.log.Timber.uproot(tree)
        }
        coVerify(exactly = 1) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        coVerify(exactly = 1) { r.keystore.generateAttestedKey(any(), any()) }
        coVerify(exactly = 0) { r.keystore.deleteKey(any()) }
        assertTrue(logged.toString(), logged.contains("reason=bootloader_unlocked"))
        assertTrue("the message body is never logged", !logged.contains("secret-message-text"))
    }

    @Test
    fun anUnknownNotQualifyingReasonIsLoggedAsOther() {
        assertEquals("other", notQualifying("something_new").keyAttestationNotQualifyingReason())
        assertEquals("other", BackendApiException(400, "x", "not json").keyAttestationNotQualifyingReason())
        assertEquals("untrusted_root", notQualifying("untrusted_root").keyAttestationNotQualifyingReason())
    }

    @Test
    fun aNewAttemptAfterNotQualifying_needsTheDeviceStateToHaveChanged_andOneCallIsOneKey() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws notQualifying("patch_level_too_old")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNull(obtain(r.wallet))
        // Same device state: refused, nothing generated.
        assertEquals(false, runBlocking { r.wallet.retryInstanceKeyAttestation() })
        coVerify(exactly = 1) { r.keystore.generateAttestedKey(any(), any()) }
        // The device was updated: one new key and challenge.
        r.fingerprint[0] = "os-2"
        assertEquals(true, runBlocking { r.wallet.retryInstanceKeyAttestation() })
        coVerify(exactly = 2) { r.keystore.generateAttestedKey(any(), any()) }
        assertEquals("attested-2", r.stored())
    }

    @Test
    fun aSessionSwitchWhileTheReplacementIsBeingGenerated_discardsTheReplacementAndTouchesNothingOfTheOtherAccount() {
        val r = rig()
        var challenges = 0
        coEvery { r.api.requestWIAChallenge() } coAnswers {
            val n = ++challenges
            if (n == 2) { r.setAccount("acct-B"); r.setStored("B-key") } // the REPLACEMENT's challenge fetch: the user switches meanwhile
            buildJsonObject { put("challenge", JsonPrimitive("C-$n")) }
        }
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        assertNull(obtain(r.wallet))
        assertEquals("B's key is untouched", "B-key", r.stored())
        coVerify(exactly = 1) { r.keystore.deleteKey("attested-2") } // the unused replacement was discarded
        coVerify(exactly = 0) { r.keystore.deleteKey("B-key") }
    }

    @Test
    fun aDpopCallerArrivingWhileAnAcquisitionIsInFlight_waitsAndGetsTheFinalKey() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } coAnswers {
            kotlinx.coroutines.delay(150)
            throw BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        }
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        val keyForDpop = runBlocking {
            val acquisition = async(kotlinx.coroutines.Dispatchers.Default) { invoke(r.wallet, "ensureWalletInstanceAttestation") }
            kotlinx.coroutines.delay(60) // the acquisition consumed its pending marker and is waiting for the backend
            val dpop = async(kotlinx.coroutines.Dispatchers.Default) { invoke(r.wallet, "settledInstanceKeyId") as String }
            acquisition.await()
            dpop.await()
        }
        assertEquals("the DPoP caller got the key the acquisition ended with, not the one it replaced", "attested-2", keyForDpop)
    }

    @Test
    fun anExplicitRetryRunsUnderTheWiaLock_soAnInFlightAcquisitionCannotCacheAWiaForTheRetiredKey() {
        val r = rig()
        val slowOld = jwt("old-key-wia")
        val fresh = jwt("replacement-wia")
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-1", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } coAnswers {
            kotlinx.coroutines.delay(200)
            slowOld
        }
        coEvery { r.api.generateWIA(pop = any(), challenge = "C-2", clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns fresh
        r.fingerprint[0] = "os-2"
        val cached = runBlocking {
            val acquisition = async(kotlinx.coroutines.Dispatchers.Default) { invoke(r.wallet, "ensureWalletInstanceAttestation") }
            kotlinx.coroutines.delay(60)
            val retry = async(kotlinx.coroutines.Dispatchers.Default) { r.wallet.retryInstanceKeyAttestation() }
            acquisition.await()
            retry.await()
            getFieldOf(r.wallet, "cachedWia") as String?
        }
        assertEquals("the cache holds the replacement key's WIA, never the retired key's", fresh, cached)
    }

    @Test
    fun oneRotationBudgetIsSharedByTheStaleReplacementTheInvalidRetryAndTheExplicitRetry() {
        // (a) a stale challenge consumes the budget: a following INVALID does not rotate again.
        val a = rig()
        val ensure = SirosWallet::class.declaredMemberFunctions.first { it.name == "ensureInstanceKeyId" }
        ensure.isAccessible = true
        runBlocking { ensure.callSuspend(a.wallet) }
        a.clock[0] += 10 * 60 * 1000
        coEvery { a.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        assertNull(obtain(a.wallet))
        coVerify(exactly = 2) { a.keystore.generateAttestedKey(any(), any()) } // the original and the ONE replacement
        coVerify(exactly = 1) { a.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
        // (b) an explicit retry makes exactly one key even when its acquisition is refused.
        val b = rig()
        coEvery { b.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } returns jwt()
        assertNotNull(obtain(b.wallet))
        coEvery { b.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws
            BackendApiException(400, "invalid", """{"error":"KEY_ATTESTATION_INVALID"}""")
        runBlocking { b.wallet.retryInstanceKeyAttestation() } // refused: false, and no second key
        coVerify(exactly = 2) { b.keystore.generateAttestedKey(any(), any()) } // the original and the retry's ONE key, no second
    }

    @Test
    fun afterNotQualifying_noOtherAcquisitionReSendsTheSameRejectedKey() {
        val r = rig()
        coEvery { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) } throws notQualifying("bootloader_unlocked")
        assertNull(obtain(r.wallet))
        // A DPoP request (settlement) and another acquisition: the rejected key is not sent again, with or without a fresh challenge.
        invoke(r.wallet, "settledInstanceKeyId")
        assertNull(obtain(r.wallet))
        coVerify(exactly = 1) { r.api.generateWIA(pop = any(), challenge = any(), clientId = any(), nativeAttestation = any(), credentialId = any(), keyAttestation = any()) }
    }

    /**
     * generateInstanceKey()'s REAL call path with a WSCD-backed keystore (what `WscdKeystoreAdapter(UniFFISigner(...))`
     * actually is in the live app, unlike [rig]'s plain [KeystoreManager] mock above): [KeystoreManager.supportsAttestedKeyGeneration]
     * is never overridden by `UniFFISigner`, so without this wiring a live Android Keystore device would always fall
     * through to a plain, unattested key. The fix routes a WSCD-backed `keystore` (one that is ALSO a [WscdManager], exactly
     * like [org.siros.sdk.keystore.WscdKeystoreAdapter]) through [WscdManager.registerAndroidKeystorePlugin] +
     * [WscdManager.generateAndroidKeystoreKeyWithChallenge] instead, registering the plugin on [KeystoreManager] itself (never
     * a separate signer) so the resulting key stays reachable through every other call on that same `keystore` (sign,
     * attestationChain, listKeys, generateDPoPProof).
     */
    private fun wscdRig(challenge: String = "C-wscd-1", attestedKeyId: String = "android-key-1", authenticator: UserAuthenticator? = null): Pair<SirosWallet, KeystoreManager> {
        val keystore = mockk<KeystoreManager>(relaxed = true, moreInterfaces = arrayOf(WscdManager::class))
        val wscd = keystore as WscdManager
        every { wscd.registerAndroidKeystorePlugin(any(), any()) } just Runs
        coEvery { wscd.generateAndroidKeystoreKeyWithChallenge(any(), any()) } returns attestedKeyId
        val api = mockk<BackendApiClient>(relaxed = true)
        coEvery { api.requestWIAChallenge() } returns buildJsonObject { put("challenge", JsonPrimitive(challenge)) }
        val wallet = SirosWalletTest().newWallet(
            "keystore" to keystore,
            "apiClient" to api,
            "instanceKeyMutex" to kotlinx.coroutines.sync.Mutex(),
            "wiaMutex" to kotlinx.coroutines.sync.Mutex(),
            "dpopBoundInstanceKeys" to java.util.concurrent.ConcurrentHashMap.newKeySet<String>(),
            "config" to WalletConfig(
                backendUrl = "https://wallet.example.com",
                redirectUri = "siros-sample://callback",
                wscdUserAuthenticator = authenticator?.let(org.siros.sdk.keystore.WscdUserAuthenticator::Custom)
                    ?: org.siros.sdk.keystore.WscdUserAuthenticator.None,
            ),
        )
        wallet.instanceKeyClock = { 1_000_000L }
        wallet.deviceStateFingerprint = { "os-1" }
        return wallet to keystore
    }

    private fun generateInstanceKey(wallet: SirosWallet): String {
        val m = SirosWallet::class.declaredMemberFunctions.first { it.name == "generateInstanceKey" }
        m.isAccessible = true
        return runBlocking { m.callSuspend(wallet) as String }
    }

    @Test
    fun aWscdBackedKeystore_registersTheAndroidKeystorePlugin_andGeneratesTheAttestedKeyThroughIt_withTheBackendsExactChallengeDerivation() {
        val (wallet, keystore) = wscdRig(challenge = "C-wscd-1", attestedKeyId = "android-key-1")
        val wscd = keystore as WscdManager
        val challengeBytes = slot<ByteArray>()
        coEvery { wscd.generateAndroidKeystoreKeyWithChallenge(capture(challengeBytes), any()) } returns "android-key-1"

        val keyId = generateInstanceKey(wallet)

        assertEquals("android-key-1", keyId)
        // Pinned independently of InstanceKeyEvidence.challengeHash, matching go-wallet-backend's
        // InstanceKeyAttestationChallenge (internal/service/instance_key_evidence.go): SHA-256("siros-instance-key-v1" || C),
        // C as the challenge's own ASCII/UTF-8 bytes, no separator, never decoded.
        val expected = MessageDigest.getInstance("SHA-256").digest(("siros-instance-key-v1" + "C-wscd-1").toByteArray(Charsets.UTF_8))
        assertArrayEquals(expected, challengeBytes.captured)
        coVerify(exactly = 1) { wscd.registerAndroidKeystorePlugin(any(), any()) }
        coVerify(exactly = 1) { keystore.markInstanceKey("android-key-1") }
        // The legacy direct-Signer path (only ever hit by a keystore that is NOT WSCD-backed) must not also run.
        coVerify(exactly = 0) { keystore.generateAttestedKey(any(), any()) }
    }

    @Test
    fun aWscdBackedKeystore_registersTheAndroidKeystorePluginOnlyOnce_acrossRepeatedInstanceKeyGeneration() {
        val (wallet, keystore) = wscdRig(challenge = "C-wscd-1", attestedKeyId = "android-key-1")
        val wscd = keystore as WscdManager

        generateInstanceKey(wallet)
        coEvery { wscd.generateAndroidKeystoreKeyWithChallenge(any(), any()) } returns "android-key-2"
        generateInstanceKey(wallet)

        // "Register this at most once per process" (WscdManager.registerAndroidKeystorePlugin's doc comment) - a second
        // registration on the SAME keystore is neither needed nor safe to repeat, even though key generation itself
        // (a per-call operation) runs again each time.
        coVerify(exactly = 1) { wscd.registerAndroidKeystorePlugin(any(), any()) }
        coVerify(exactly = 2) { wscd.generateAndroidKeystoreKeyWithChallenge(any(), any()) }
    }

    @Test
    fun theConfiguredAuthenticator_reachesThePluginRegistration() {
        // siros-wscd-manager provisions the WIA instance key per-use user-authenticated
        // (biometric/device-credential) and expects the HOST to run that ceremony inside
        // the plugin's sign callback. The ceremony is therefore part of the registration
        // WalletConfig.androidKeystoreAuthenticator exists to carry: the null default is
        // exactly what made every sign fail "auth required: no authenticator was
        // configured" and the fallback-less proof sign fail the flow (the GDC issuance
        // regression, 2026-12-22).
        val authenticator = mockk<UserAuthenticator>()
        val (wallet, keystore) = wscdRig(authenticator = authenticator)
        val wscd = keystore as WscdManager

        generateInstanceKey(wallet)

        verify(exactly = 1) { wscd.registerAndroidKeystorePlugin(any(), authenticator) }
    }

    @Test
    fun theConfiguredKeyPolicy_reachesTheGenerationCall_verbatim() {
        // siros-wscd-manager never invents a policy (issue #183): the WalletConfig
        // setting IS what the Keystore bakes into the key and its attestation chain.
        // The windowed device-credential shape is the one-ceremony-per-flow policy the
        // eight-prompt GDC run demanded; the strict per-use shape is the default.
        val policy = org.siros.sdk.keystore.WscdKeyPolicy.biometricWindow(30)
        val keystore = mockk<KeystoreManager>(relaxed = true, moreInterfaces = arrayOf(WscdManager::class))
        val wscd = keystore as WscdManager
        every { wscd.registerAndroidKeystorePlugin(any(), any()) } just Runs
        val captured = slot<org.siros.sdk.keystore.WscdKeyPolicy>()
        coEvery { wscd.generateAndroidKeystoreKeyWithChallenge(any(), capture(captured)) } returns "android-key-1"
        val api = mockk<BackendApiClient>(relaxed = true)
        coEvery { api.requestWIAChallenge() } returns buildJsonObject { put("challenge", JsonPrimitive("C-wscd-1")) }
        val wallet = SirosWalletTest().newWallet(
            "keystore" to keystore,
            "apiClient" to api,
            "instanceKeyMutex" to kotlinx.coroutines.sync.Mutex(),
            "wiaMutex" to kotlinx.coroutines.sync.Mutex(),
            "dpopBoundInstanceKeys" to java.util.concurrent.ConcurrentHashMap.newKeySet<String>(),
            "config" to WalletConfig(
                backendUrl = "https://wallet.example.com",
                redirectUri = "siros-sample://callback",
                wscdWiaKeyPolicy = policy,
            ),
        )
        wallet.instanceKeyClock = { 1_000_000L }
        wallet.deviceStateFingerprint = { "os-1" }

        generateInstanceKey(wallet)

        assertEquals(policy, captured.captured)
    }

    // ── the plugin state's seal/restore: the 2026-12-23 instance-key churn cascade's fix ──

    /**
     * A WSCD-backed keystore that is ALSO a [WscdKeystoreAdapter] — what the live
     * app always builds — so the plugin-state seal/restore paths run ([wscdRig]'s
     * KeystoreManager+WscdManager mock bails at the `as? WscdKeystoreAdapter` cast,
     * which is exactly why those paths went untested until the churn cascade).
     *
     * [persistedPluginState]: the account container's sealed `android-keystore`
     * entry, as a previous login's [WscdKeystoreAdapter.setWscdCredentialsState]
     * wrote it. [sealThrows]/[restoreThrows] drive the two best-effort catches.
     */
    private fun adapterRig(
        persistedPluginState: String? = null,
        sealThrows: Boolean = false,
        restoreThrows: Boolean = false,
    ): Pair<SirosWallet, WscdKeystoreAdapter> {
        val adapter = mockk<WscdKeystoreAdapter>(relaxed = true)
        val sealedPluginState = ByteArray(64) { 7 }
        val stateKey = ByteArray(32) { (it + 3).toByte() }
        coEvery { adapter.exportWscdCredentialsState() } returns
            if (persistedPluginState != null) mapOf("android-keystore" to persistedPluginState) else emptyMap()
        coEvery { adapter.getOrCreateWscdStateKey() } returns stateKey
        every { adapter.exportAndroidKeystoreState(stateKey) } answers {
            if (sealThrows) throw RuntimeException("the container is sealed read-only") else sealedPluginState
        }
        if (restoreThrows) {
            every { adapter.registerAndroidKeystorePluginWithState(any(), any(), any(), any()) } throws
                RuntimeException("the persisted state did not authenticate")
        }
        coEvery { adapter.generateAndroidKeystoreKeyWithChallenge(any(), any()) } returns "android-key-1"
        val api = mockk<BackendApiClient>(relaxed = true)
        coEvery { api.requestWIAChallenge() } returns buildJsonObject { put("challenge", JsonPrimitive("C-wscd-1")) }
        val wallet = SirosWalletTest().newWallet(
            "keystore" to adapter,
            "apiClient" to api,
            "instanceKeyMutex" to kotlinx.coroutines.sync.Mutex(),
            "wiaMutex" to kotlinx.coroutines.sync.Mutex(),
            "dpopBoundInstanceKeys" to java.util.concurrent.ConcurrentHashMap.newKeySet<String>(),
            "config" to WalletConfig(
                backendUrl = "https://wallet.example.com",
                redirectUri = "siros-sample://callback",
                wscdUserAuthenticator = org.siros.sdk.keystore.WscdUserAuthenticator.None,
            ),
        )
        wallet.instanceKeyClock = { 1_000_000L }
        wallet.deviceStateFingerprint = { "os-1" }
        return wallet to adapter
    }

    @Test
    fun afterAGenerationThePluginsStateIsSealedIntoTheAccountContainer() {
        // The plugin's kid↔alias map lives only in process memory: without
        // this seal the next login regenerates a NEW instance key and every
        // stored grant (invalid_grant), DPoP binding and credential expiry
        // bound to the old key breaks — the 2026-12-23 cascade.
        val (wallet, adapter) = adapterRig()

        assertEquals("android-key-1", generateInstanceKey(wallet))

        coVerify(exactly = 1) { adapter.getOrCreateWscdStateKey() }
        coVerify(exactly = 1) { adapter.exportAndroidKeystoreState(ByteArray(32) { (it + 3).toByte() }) }
        coVerify(exactly = 1) {
            adapter.setWscdCredentialsState(
                "android-keystore",
                java.util.Base64.getEncoder().encodeToString(ByteArray(64) { 7 }),
            )
        }
    }

    @Test
    fun aSealFailureNeverFailsTheGeneration_theStateResealsOnTheNextChange() {
        val (wallet, adapter) = adapterRig(sealThrows = true)

        // Best-effort by design: the generation itself must succeed, and the
        // next change (rotation, retirement) re-seals.
        assertEquals("android-key-1", generateInstanceKey(wallet))
        coVerify(exactly = 0) { adapter.setWscdCredentialsState(any(), any()) }
    }

    @Test
    fun aPersistedPluginStateIsRestored_theWalletKeepsTheIdentityTheAccountAlreadyHas() {
        val persisted = java.util.Base64.getEncoder().encodeToString(ByteArray(64) { 9 })
        val (wallet, adapter) = adapterRig(persistedPluginState = persisted)

        assertEquals("android-key-1", generateInstanceKey(wallet))

        // Restored from the container — never a fresh registration, which
        // would make ensureInstanceKeyId's "recorded but missing" check
        // churn a new identity at every login.
        verify(exactly = 1) {
            adapter.registerAndroidKeystorePluginWithState(
                ByteArray(64) { 9 },
                ByteArray(32) { (it + 3).toByte() },
                any(),
                any(),
            )
        }
        verify(exactly = 0) { adapter.registerAndroidKeystorePlugin(any(), any()) }
    }

    @Test
    fun aFailedRestoreFallsBackToAFreshRegistration_theKeyStillGenerates() {
        val persisted = java.util.Base64.getEncoder().encodeToString(ByteArray(64) { 9 })
        val (wallet, adapter) = adapterRig(persistedPluginState = persisted, restoreThrows = true)

        assertEquals("android-key-1", generateInstanceKey(wallet))

        // The restore's failure (wrong key, modified ciphertext, legacy
        // plaintext) must degrade to the fresh path, never to no plugin.
        verify(exactly = 1) { adapter.registerAndroidKeystorePluginWithState(any(), any(), any(), any()) }
        verify(exactly = 1) { adapter.registerAndroidKeystorePlugin(any(), any()) }
    }
}
