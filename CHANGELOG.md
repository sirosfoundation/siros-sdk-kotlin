# Changelog

All notable changes to the SIROS SDK for Android will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.32.3] - 2026-12-26

### Security

- **siros-wscd-manager v0.18.1 → v0.19.0** (#523, the release-alignment pin): the apple-se policy — the apple-se twin of #183, siros-wscd-manager #185. The Android-facing FFI surface is unchanged (every android checksum identical; the delta in the regenerated vendored bindings is exactly the apple-se additions — `generateSecureEnclaveKey(policy)`, the SE callback's `requireUserPresence`); the pin keeps one release line with the Swift SDK (siros-sdk-swift #390, released as its v0.26.5). The vendored bindings regenerate from the release's `bindings.zip` (byte-verified); `apiCheck` records the SE callback's signature.

- **wallet-core v0.19.1 → v0.20.0** — ONE shared wallet core across native, browser and headless presentations (wallet-core #406, replacing #366): one Rust implementation of credential registration, matching, consent and presentation for browser, native, headless and CLI wallets, with the wallet rechecking the exact copies and disclosures the user approved before signing. The FFI is **additive** to v0.19.1's — `createEngine` gains an OPTIONAL `issuance: IssuanceHost?` (defaulting to null, so existing callers compile and behave unchanged), `FetchPurpose` gains `AS_JWKS`, and the new surface (the `Wallet`/`WalletMatcher` objects, the `IssuanceHost`/`PresentationHost`/`ProofHost`/`CircuitDownload` ports, the `Review*` consent vocabulary, `register_credential(s)`/`verify_issued`/the proof-job functions, ~90 new types) is untouched by this SDK's hand-written code — zero functions, records or types removed (verified against the v0.19.1 bindings). The vendored `uniffi.engine_adapter_sdk` bindings regenerate from the release's `bindings.zip` (byte-verified); `apiCheck` records the new surface. The new surface's adoption (the shared-core presentation path behind this SDK's wrappers) is the presentation work's next wave, deliberately not this pin.

## [0.32.2] - 2026-12-24

### Added (SDK)

- **The WIA instance key's policy is the HOST's, as settings (siros-wscd-manager #183, v0.17.0–v0.18.1).** siros-wscd-manager no longer invents or hard-codes a key policy: `WscdManager.generateAndroidKeystoreKeyWithChallenge` takes a required `WscdKeyPolicy` — the per-use user-authentication methods (`biometric`/`biometric_weak`/`device_credential`), the `authenticationValiditySeconds` window, and the unlocked-device rule — and the wallet passes `WalletConfig.wscdWiaKeyPolicy` through verbatim. The Keystore bakes exactly it into the key and its attestation chain; the backend's instance-key gate reads it back and decides. The default is the strict per-use shape (`WscdKeyPolicy.strictPerUse()`); `WscdKeyPolicy.biometricWindow(seconds)` is the one-face-prompt-per-flow shape. The generic `generateKeyForLevel` path no longer generates android-keystore keys (the plugin refuses policy-less generation).
- **The windowed-key ceremony (the eight-prompts fix's second half).** `AndroidKeyStoreBackend.generate` threads the validity window, and the sign bridge distinguishes a windowed key (try the signature first — most signs inside the window need NO ceremony; prompt only on the Keystore's own `UserNotAuthenticatedException`, without a CryptoObject) from a per-use STRONG key (the unchanged one-ceremony-per-signature CryptoObject flow, signed with the SAME `Signature` the ceremony authenticated — bind → prompt → sign). A windowed generation uses the legacy `setUserAuthenticationValidityDurationSeconds` — biometric-or-credential inside the window — because `KeyProperties` has no weak-class bit: the weak class is the SDK's policy vocabulary, expressed in the key by the timeout call, and the windowed prompt's ceremony is the face, never the lockscreen PIN pad (siros-wscd-manager #186's design correction).
- **The harmonized key settings — H0/H2/H3/H8 (docs/wscd-wia-settings-harmonization.md).** The user-facing vocabulary answers the user's question ("how often am I asked?"): Confirm every time / Confirm once per flow (with the seconds field) / Never ask / Require an unlocked phone, each description stating the cost honestly (the issuer SEES which mode you chose and may refuse it). The three authentication layers are named apart: session auth (`requireUserAuth`), the key ceremony (`WalletConfig.wscdUserAuthenticator` — new `WscdUserAuthenticator`: `PlatformDefault` / `Custom` / `None`), and the key policy (`WalletConfig.wscdWiaKeyPolicy`, renamed from `androidKeystoreWiaKeyPolicy`). The ceremony is REQUIRED with an explicit opt-out: the wallet default is the platform's own BiometricPrompt, and the null default that caused the 2026-12-22 regression is no longer reachable by omission. `WscdKeyPolicy.wireNames` is the ONE `AuthenticationMethod`↔wire-string map (pinned to the manager's accepted methods; the #187 reconciliation bug was born at exactly this boundary).

### Added (sample app)

- **The WIA Key Policy settings section** (under Settings → Security & Trust): every knob of the policy — Confirm every time (strict, the default) / Confirm once per flow (the biometric window, with the seconds field) / Never ask, and the require-unlocked-device toggle — persisted and applied at the next wallet construction. The windowed shape is one face prompt per flow, honestly disclosed in the attestation chain for the backend to judge.

### Fixed (SDK)

- **The android-keystore plugin state round-trips through the account container (the 2026-12-23 instance-key churn cascade, root-fixed).** The plugin's state (kid↔alias) lived only in process memory — `registerAndroidKeystorePluginWithState`/`exportAndroidKeystoreState` had zero callers — so every fresh process re-registered the plugin empty and the instance key CHURNED at every login, breaking everything bound to the rotated-away key across restarts: stored refresh-token grants (`invalid_grant`), the client-held DPoP asks ("unavailable"), credential expiry evaluations, the WIA bindings. After every change to the plugin's keys the wallet now seals its state with the account-derived WSCD state key into the account's container (mirroring the FIDO2 state's wiring exactly), and its one registration site restores that state first, falling back to a fresh registration only when the entry is missing or unreadable. Verified on-device: login restores the biometric-window key's state, no regeneration, the credential hydrates live.
- **The plugin is registered eagerly at login — a live diploma must not read as a shadow card.** The credential cards' key binding reads the keystore's key list at render time, but the plugin was registered (with its state) only lazily at the first instance-key use — so a fresh, never-presented credential rendered keyless/exhausted: the dashed-outline shadow card with the Renew/Delete overlay. `finishLogin` now registers the plugin eagerly, restored from the persisted state, best-effort (the lazy path remains the fallback and a failure never blocks login).
- **The per-use ceremony signs with the `Signature` it authenticated.** The #510 restructure bound its CryptoObject to one `Signature` and then signed with a different, freshly created one — the StrongBox only lets the bound object sign, so every instance-key signature failed AFTER its prompt (~8 ceremonies, then the whole issuance dead; keymaster `KEY_USER_NOT_AUTHENTICATED`). The per-use path signs with the SAME `Signature` (bind → prompt → sign); the windowed path keeps its fresh-`Signature` retry (there the first object is only half-consumed).
- **A proof-sign failure IS the flow's failure, and the UI leaves the spinner.** The proof/client-assertion sign is the one ask with no fallback; on its failure the wallet now resets its guards, returns the UI to ready and tells the listener before rethrowing (the ladder is idempotent) — the on-device run showed the engine emitting no terminal event after the cancelled ask, spinning forever. The engine-side hang is filed on wallet-core.
- **A fresh login purges the display cache's negative entries.** The diploma's display document (the SVG's source) was fetched while the broken instance key failed the issuer's auth; the fetcher negative-cached the failure for ~24h and the card's SVG never rendered long after the auth was healthy. `FileFetchCache.purgeMisses()` at `finishLogin` drops the misses (hits stay) so they refetch immediately under the fresh state.
- **A DID resolve goes out as `subject_type: "key"`.** The trust path's resolve was keyed on a long-obsolete `did_document` literal, so `did:` identifiers went out as URL subjects; the backend 400'd the scheme, the swallowed 400 became empty metadata, and every DID-schemed presentation died "the DID document is unusable: not JSON". Verified on-device against the accredify did:web verifier: presentations now reach the credential-matching stage.
- **The LOCAL engine answers wallet-core #59's client-held response-encryption asks** (`response_encryption_key`/`decrypt_credential_response`): the wallet's local-engine ask handler routes them to the same handlers the remote profile uses, so both carriers answer every ask identically (pinned by `WmpLocalEngineAskParityTest`). The interface's null default had made the in-process engine fall back to its own ephemeral pair — the engine decrypted the issuer's JWE itself, and the delivered-metadata gate refused what the wallet never opened.
- **`WscdKeystoreAdapter.signJwsSignature` throws the refusals it can name** (`key_not_found`, `unsupported_algorithm`, the WSCD's own typed errors) instead of collapsing them into the fail-closed null — the swallowed cause is what cost the GDC regression its diagnosis.

### Fixed (sample app)

- **The wallet is wired with a rotation-safe ceremony (#512).** `MainActivity` is a `FragmentActivity` and the wallet supplies `Custom` with a live-activity source (the ViewModel outlives rotations; a construction-time capture died with the first one) — the WIA instance key's per-use ceremony is a real biometric prompt at signing time. Emulators keep the deliberate `None` opt-out (a prompt can't be satisfied over ADB). The Settings → Devices description no longer leaks the internal audit designator SID-AUTH-06 (#517).

### Security

- **siros-wscd-manager v0.16.0 → v0.18.1** (v0.17.0: the host-stated key policy, #183; v0.18.0: `biometric_weak`, the window-compatible class, #186; v0.18.1: the state-restore reconciliation of the biometric classes — the biometric-window key's sealed state restores across logins; verified on-device). The vendored UniFFI bindings regenerate from the release's `bindings.zip` (byte-verified); `apiCheck` records the new surface.
- **wallet-core v0.19.0 → v0.19.1** (#506): the ECDH-ES composite negotiation reaches the local engine (wallet-core #409).

## [0.32.1] - 2026-12-22

### Added (sample app)

- **Full backend-profile management before login (#504)** — the pre-login settings sheet now supports adding, editing, deleting, and switching named backend profiles, each with its own backend URL, tenant ID, and engine override. Pre-login switches apply immediately; signed-in switches keep their logout confirmation.

### Fixed (sample app)

- **The pre-login settings gear is restored (#504)** — the shared-header redesign had replaced it with the signed-in account action. Signed-in headers are unchanged.
- **Registration-field contrast (#504)** — the display-name input, label, cursor, and supporting counter now use the dark authentication-card content color instead of low-contrast theme defaults.

## [0.32.0] - 2026-12-21

### Added (sample app)

- **The new mobile landing and navigation UX (#498)** — brand-blue background, shared wallet header, white rounded cards, the Manage Credentials / Share in-person actions, bottom navigation, side menu, proximity QR display, and credential-detail treatment.
- **The login screen joins the new UX (#502)** — the same brand-blue header and greeting, a white authentication card with dark content, a high-contrast white local-verification button, and "Powered by SIROS Foundation" pinned to the bottom. Login, registration, cached-account, verification, and pre-login settings behavior is unchanged.

### Security

- **siros-wscd-manager v0.15.1 → v0.16.0** (released 2026-12-18): the vendored UniFFI bindings regenerate from the release's `bindings.zip`. Hardware-plugin state export/restore now uses authenticated AES-256-GCM encryption with a caller-owned 32-byte key. `WscdManager` threads that key through explicitly; `SirosWallet.wscdStateKey()` derives it with domain separation from the account's permanent PRF-wrapped mainKey, so every device sharing the account derives the same key without a cross-device initialization race. Legacy v0.15 plaintext state is intentionally rejected rather than silently accepted. The production sample disables plaintext softkey file backing and stores FIDO2's sealed state as base64url.
- **The engine signing-key ask honours the asked algorithm and the batch rule (#492, part of siros-wallet-core #270's algorithm-agility review)** — `WmpEngineAskHandler.requestSigningKey` passed only the ask's `flow_id`/`key_id` to the wallet, dropping the two members the engine negotiates key selection by:
  - `algorithm`: the engine negotiates ES384 (per its key algorithms), but the host answered the default P-256 key — a key that cannot produce the signature the flow's proof header names. The ask's algorithm now travels end to end (the local carrier's `UniFfiEngineAskHost`, the remote carrier's `OpenID4xConfig.onSigningKey` — which now receives the whole `EngineSigningKeyParams` — and the wallet's `handleWmpSigningKey`), and `KeystoreManager` gains the surface that honours it: `publicKeyJwk(keyId, algorithm, fresh)`. A key of the wrong algorithm is NEVER answered (the refusal is the null JWK, the engine keeps a bare proof header) — `JweKeystore` picks/creates the default key OF the asked curve, `WscdKeystoreAdapter` picks among its held keys by algorithm, and the interface default forwards the non-fresh asks to the legacy two-argument surface (a keystore with no per-algorithm selection keeps its old answer; a `fresh` ask refuses — forwarding it would answer the one thing the batch rule forbids). The unnamed `sign` ask resolves its default key by the same algorithm (`handleWmpProofSign`), so the pair of asks stays consistent.
  - `fresh`: batch issuance got the SAME key for every credential, which makes the batch's credentials linkable. The flag now drives a fresh key per ask (per credential): both keystores generate one new key of the asked algorithm per ask, `WscdKeystoreAdapter` through the same key-operation gate and persistence as `generateKey`, so the engine's later `sign` ask naming the published kid reaches the key.
  - Guarding tests: an ES384 ask publishes a P-384 key (not the P-256 default) and that key signs ES384; a wrong-algorithm named key is refused; fresh asks never share a key; the profile passes `algorithm`+`fresh` through from the wire.
- **wallet-core v0.18.1 → v0.18.5** (the security-audit fix line) and **siros-dc-matcher v0.11.0 → v0.13.1** (the wallet-core v0.18.5 re-pin over v0.13.0's presentation-engine switch + algorithm range), both released 2026-12-14/15:
  - The vendored `uniffi.engine_adapter_sdk` bindings regenerate from the v0.18.5 release's `bindings.zip` (byte-verified against it): wmp #102's retirement lands (`MatchResult` loses `handle`, `VpParams` loses `selection_handle` — this bump is the "wallet-core bump carries its side" the #344 entry kept the inert pass-throughs for, so `EngineVpParams` loses its `selectionHandle` too), `ResponseEncryptionKeyParams` gains `required` (WMP OpenID4x §3.1.5.1, spec #32 — threaded to the wallet's blind-issuance offer instead of the hardcoded `true`), and `ConsentParams` gains the verified `verifier` (the consent UI's verifier subject keeps coming from the wallet's own trust context, the match ask's `verifier` member).
  - The vendored `uniffi.siros_dc_matcher_ffi` bindings regenerate from the v0.13.1 tag's `bindings/`: `FfiCredential` gains `credentialId`/`instanceId` (the picker's K3 pick round-trip — the SDK registers the real wallet-state ids), `SirosBlobBuilder` gains `setAlgorithms`, and `match_dcql_with_context` is retired (the SDK only ever called `match_dcql`). Adopting the per-algorithm blob fields is #474's presentation work, deliberately not here.
  - apiCheck: `api/*.api` recorded via `./gradlew apiDump` (the delta is the bindings plus the new `publicKeyJwk(keyId, algorithm, fresh)` surface).
  - `codecov.yml` (new): the vendored `uniffi/` bindings are ignored as generated code, mirroring SonarCloud's `**/uniffi/**` cpd exclusion — a wholesale bindings regeneration (37k lines on this bump) otherwise swamps the patch denominator and fails codecov/patch for every pin bump, whatever the hand-written delta's own coverage.

### Changed

- **wallet-core v0.18.5 → v0.19.0** (the client-held DPoP round + the algorithm-agility fixes, released 2026-12-16): `gradle.properties`'s `walletCoreVersion` and the AAR it pins (`org.siros:siros-wallet-core`, GitHub Packages per release tag) move with the vendored `uniffi.engine_adapter_sdk` bindings, per the #396 pairing rule.
  - The vendored `uniffi.engine_adapter_sdk` bindings regenerate from the v0.19.0 release's `bindings.zip` (byte-verified against it): `AttestationParams` and `DpopProofParams` gain `algorithms` (the JWS algorithms the PoP may use, most preferred first — the intersection of the authorization server's `client_attestation_pop_signing_alg_values_supported` / `dpop_signing_alg_values_supported` and the wallet's preference; empty = unconstrained) — the FFI side of wallet-core #404/#405, closing the gap #494's `EngineDpopProofParams`/`EngineAttestationParams` left "null until the next wallet-core release pin" (the local UniFFI carrier reads the real lists now). Wallet-core #403's agility round (#397 Ed448's COSE alg, #398 the response keys' curves, #399 the PKCS#11 key's algorithm) and #401/#402 are engine-internal — no further FFI surface.
  - The carrier pass-throughs are pure JVM (the records arrive constructed; only the engine's own callback path needs the native library): `UniFfiEngineAskHostTest` drives them directly, so the marshalling is coverage-counted in plain CI — `WmpUniFFITransportTest` skips without `WALLET_CORE_NATIVE`, and codecov/patch read the hand-written delta at 0.00% before it.
  - apiCheck: `sdk/transport/api/transport.api` recorded via `./gradlew apiDump` (the bindings are in the AAR and reachable from SDK signatures, so the dump moves with them).

## [0.31.2] - 2026-12-14

### Security

- **The full in-depth security review's remediation (#490)** — 17 findings fixed with guarding tests, covering consent/disclosure/trust and fetch/sample hardening:
  - **Consent and disclosure**: sample-app claim deselection now actually controls what is presented (previously cosmetic — the SDK rebuilt consent from the full original request); an empty SD-JWT disclosure selection no longer means "disclose all" (three states: unrestricted, disclose none, filtered); the DC API honors the OS picker's selection instead of presenting every eligible match; signed DC API requests are origin-bound (no cross-origin replay); mdoc namespaces and nested claim paths are preserved end to end, so same-named claims in another namespace are no longer disclosed; non-disclosable attributes (nym_auth secrets, VCTM `sd == "never"`) are never emitted in raw presentations; omitting the optional event listener no longer turns presentation into automatic consent.
  - **Issuer and trust verification**: SD-JWT issuer JWS is verified against the resolved trusted issuer key before storage in both completion paths (with disclosure-digest validation); the mdoc issuerAuth/COSE trust gate now runs in the WMP completion path too (previously bypassed).
  - **Sample app**: no longer auto-answers `tx_code` (prompts the user for the out-of-band code); sensitive logging is disabled/redacted in release; WMP resumption tokens and client secrets are stored encrypted; the hardcoded R2PS PIN is removed (real user-mediated PIN required).
  - **Fetch and parsing robustness**: logo, metadata, and SVG-template fetching is restricted to public HTTPS with address policies (no blind SSRF to loopback/private networks) and bounded streaming (no unbounded buffering); SVG templates go through the same sanitizer/rasterizer as logos with size and integrity checks; malformed or unrequested SD-JWT disclosures fail closed instead of being included.

## [0.31.1] - 2026-12-12

### Fixed

- **The mdoc credential parsers fail closed on malformed input (#487, found by the new coverage-guided fuzz harnesses on their first runs)** — three escapes past the parsers' documented refusal channels, all found within seconds of the first live fuzzing sessions, all now refusing cleanly with typed messages:
  - `MdocCbor.parseStoredCredential` (holder-side ingestion of issuer-produced credential bytes): a non-map `documents[]` entry or `nameSpaces`/`issuerSigned` walk into a non-array namespace entry leaked the CBOR library's `IllegalStateException` ("Not an array or map", "Not a text String type"); a Map-typed `nameSpaces[...]` entry made the walk's integer indexing return null and NPE further down; an `IssuerSignedItem` missing one of its four required members (`digestID`, `random`, `elementIdentifier`, `elementValue` — all required by ISO 18013-5 §9.1.2.5) was a bare null-deref. All three now fail closed as `IllegalArgumentException` with named messages; walk-time `IllegalStateException` is translated at the parse boundary (a type mismatch in the walk is a refusal of malformed input, not an SDK bug — but it must not escape in an exception type callers do not know to catch).
  - `DeviceRequestParser.parse` (holder-side ingestion of reader-produced proximity requests): a non-map CBOR root leaked `IllegalStateException` ("Not an array or map") — now refused with `IllegalArgumentException` naming the actual type, and the same boundary translation covers the deeper walk.
  - The crashing inputs for all findings are checked in under the harnesses' Inputs directories (`sdk/*/src/test/resources/**/*Inputs/`), so plain `./gradlew test` replays them forever — none can regress silently.

### Added

- **The coverage-guided fuzzing program (#487)** — Jazzer `@FuzzTest` harnesses for the SDK's untrusted-input parsers (the WMP codec's three decode paths, `MdocCbor`, `DeviceRequestParser`, `EcdsaSignatures.derToRawLowS`, and the verifier-side QR/NFC engagement parsers), each seeded with the real wire fixtures. Two layers: regression mode (the default) replays seeds + checked-in crash inputs inside the plain `./gradlew test` run; `JAZZER_FUZZ=1` (the `fuzz.yml` workflow) runs live coverage-guided fuzzing — 30s per harness on PRs and main, 10 minutes per harness on every release tag `v*` and nightly, corpus carried between runs. The four fuzzed modules' test suites now run on the JUnit Platform (jupiter + vintage 5.14.5 — every existing JUnit 4 test unchanged on the same platform). Test infrastructure only — nothing in this entry changes the published artifacts.

## [0.31.0] - 2026-12-10

### Changed

- **Aligns with the December 2026 WMP spec triage** (#482, part of the cross-repo wave with wmp PRs #97-#102, go-wmp #82 and wmp-js #65 — the client-side slice of this SDK's flow surfaces):
  - **For embedders (public API, the reason this is a minor — and breaking)**: the `credentials_to_include` member is REMOVED from all three sign-request surfaces (`SignSubFlowParams`, the legacy engine's `SignRequestParams`, the `sdk:flow` client's `SignParams`) — code reading it no longer compiles; `WmpErrorCodes` is wmp-core §3.8's table member for member, so the invented `-32000`-series constants are GONE (`FLOW_NOT_FOUND`, `RESOLVE_ERROR`, `SESSION_ERROR`, `AUTH_REQUIRED`, `AUTH_FAILED`, `FLOW_CANCELLED`, `CAPABILITY_ERROR`, `RELAY_ERROR`, `ENCRYPTION_ERROR` no longer exist, and `FLOW_ERROR` changed value `-32010` → `-31006`); the new additive surfaces are `SelectCredentials` (validate/build of the closed-set action params), `MatchFlowResult.validate` (+ `dcqlQueryIds`) and `WmpDeliverErrors`/`WmpDeliverRefusal` (the deliver-error classification). The internal `ConsentGuard.verify` consent-echo check is removed with the member it checked (the recorded-selection type it fed is `ConsentRecord` now — internal, so only reflection reaches it, noted for completeness); `FlowClient` no longer auto-signs a `sign_presentation` (the answer comes from the wallet's own recorded selection, which that thin client holds none of). Wire-breaking with the engine, same wave: the legacy channel's `consent` action is `select_credentials` with `{query_id}`-only selections, and the deliver is a request — both sides change together, no compatibility shim.
  - **`selection_handle` and `credentials_to_include` are gone (wmp #102, BREAKING)**: a `sign_presentation` carries no selection any more — not on the WMP sign sub-flow (`SignSubFlowParams`), not on the legacy engine's `sign_request` (`SignRequestParams`), not on the thin `sdk/flow` client (`SignParams`) — and the wallet answers from the selection IT recorded for the parent flow (its `select_credentials` record, keyed on the flow id, OpenID4x §3.2.3.1/§3.2.5). A flow with no recorded selection FAILS the sub-flow (`wmp.flow.error`, never a `rejected` refusal — the verifier must not be told the user declined something they were never asked), and the legacy transport answers the engine's request with an error before the local failure path runs. The consent-echo defence of #344 (`ConsentGuard.verify` — the check that compared the engine's echoed `credentials_to_include` against the recorded consent) is removed with the member it checked: nothing is echoed any more, so there is nothing to compare — the record is the answer's whole basis, which is the stronger form of the same defence. The wallet's `consent` flow action becomes `select_credentials` with the profile's params (`consent`, `selections` of `{query_id}` — one per consented query and NOTHING else, so the orchestrator learns neither the credential nor the claims; a stray `selection_handle` is refused as an unknown member of the closed set). The new `SelectCredentials` surface (validate + build, mirroring wmp-js `consent.ts` member for member) carries the closed set, and `siros-wallet-core`'s typed-ask mirrors (`EngineVpParams` and the UniFFI bridge) keep their inert `selection_handle` pass-through until the wallet-core bump carries its side (the pinned 0.18.1 bindings still have the field; it is read by nothing).
  - **One match closed set, chosen by the recorded flow type (wmp #97/#30)**: a `wmp.flow.complete` for a flow the peer recorded as `match` is validated against the profile's match-result closed set (OpenID4x §3.3.2/§3.3.3 — the new `MatchFlowResult.validate`, mirroring go-wmp `ValidateMatchResult` member for member): exactly `satisfiable` (boolean, required — a result that omits it is refused like any other), `satisfiable_query_ids` (unique strings, each an id of the query the start carried, which the peer records) and `code` (`no_match`/`insufficient`/`error`, required when `satisfiable` is false, absent when true); nothing else — no claim, credential, identifier or free text rides along, and the `selection_handle` of earlier drafts is refused in every form it was ever sent in. The check is selected by the flow type RECORDED for the flow id, never by the presence of `satisfiable` (§3.3.3 after #30): a completion of any other type that happens to carry the member is delivered untouched, and a non-conforming match result is not delivered at all — the flow ends as failed with a synthesized `wmp.flow.error` (-32602) that carries neither the result nor the violation text.
  - **The deliver errors (wmp #97/#29)**: `sendMessage` sends its `wmp.message.deliver` as a REQUEST (it carries an id), so the responder's answer comes back, and the two new refusal shapes are recognized apart (WMP Core §5.1) — `-31005` with `data` `{"unsupported": "messaging"}` (an orchestrator-only backend that negotiated no `messaging`; go-wallet-backend negotiates none) surfaces as `WalletException` `wmp_messaging_unsupported`, `-31008` (no participant to deliver to) as `wmp_participant_not_found`, both meaning the message was NOT delivered; only a delivered message joins the conversation's trace. The classification lives in the transport (`WmpDeliverErrors`) beside the constants.
  - **The error range (wmp #97/#91)**: `WmpErrorCodes` is WMP Core §3.8's table member for member — the WMP block is the one application range, -31000 to -31099 (the invented -32000-series constants are gone) — with `-31020` (Issuer not entitled) and `-31022` (Group not found) present and `-31021` deliberately absent: it is reserved, not assigned, and an implementation MUST NOT use it for another meaning. The peer's dispatch answers per the spec now: an unknown `flow_type` is an unsupported capability (`-31005` with `data` `{"unsupported": "<flow_type>"}`, §3.8.1 item 2 — never `-32602` or `-31006`), an action for an ended flow is `-32602` `{"reason": "flow has ended"}`, and an unsupported resolve type is `-32601`, as the reference peers answer.
  - **`credential_response_encryption.required` (wmp #97/#32)**: the member's semantics are documented on the wire type (OpenID4x §3.1.5.1) — `true` when the issuer requires encryption or the configuration's `auxiliary_data_supported.to_wallet` lists a type with Secret Values, otherwise `false` and the client MAY decline the key. The client side already declined for `false` and failed closed for `true` (`BlindIssuance.offer`); the vectors' cases stay pinned by `BlindIssuanceTest`.
  - **The shared vectors, bundled** (the published-vector discipline, as the privatedata-spec copies): `wmp-vectors/flow-lifecycle.json` and `wmp-vectors/errors.json` are verbatim copies of sirosfoundation/wmp's vectors at the triage's merge commit (see `PROVENANCE.txt`), and `WmpVectorConformanceTest` runs the ones this SDK consumes exactly as the spec's own harness judges them: every `flow-match-*` result and every `flow-select-credentials-*` params passes or is refused as its vector says (including `flow-select-credentials-refused-selection-handle`), and the two deliver-error vectors pin the -31005/-31008 recognition.

## [0.30.0] - 2026-12-10

### Changed

- **Generic key handling — keys beyond `ECKey`** (#483, part of siros-wallet-core#270's algorithm-agility family; same-line with wallet-core #353, go-wmp #81, wmp-js #64 and siros-wscd-manager #178 — the RFC 7638 thumbprint member table agrees everywhere):
  - **The one thumbprint helper** (`feat(credentials)`): `jwkThumbprint` — EC, RSA and `oct` per RFC 7638 §3.2, OKP per RFC 8037 §2 (`crv`/`kty`/`x`), AKP per RFC 9964 §6 (`alg`/`kty`/`pub` — `alg` leads, unlike every other key type, because an AKP public key is raw bytes whose meaning only the algorithm fixes). One member table for the thumbprint and the `did:jwk` canonicalization both; a JWK of any other key type has no thumbprint, and one missing a member of its set has no thumbprint at all — never one over the members that remain. The `did:jwk` gains the AKP member set (the #479 TODO resolved: an ML-DSA key gets the DID of its own key, not every AKP key's).
  - **The key abstraction** (`feat(keystore)!`): `KeyForm` (EC2/OKP/AKP — the JWK `kty` and COSE kty each name) and `StoredKeypair` over the three forms the algorithm registry (wmp-core §5.4a) names: EC2 (P-256/P-384, wrapping the Nimbus `ECKey`), OKP (Ed25519/Ed448, wrapping `OctetKeyPair`) and AKP (ML-DSA-44/65/87, validated per RFC 9964 §5 — `pub` at the parameter set's size, `priv` the 32-byte seed). Storage, JWK export, thumbprint, `did:jwk` and the fully-specified registry identifier (`ES256`/`ES384`, `Ed25519`/`Ed448`, `ML-DSA-*`) all go through it; the container's `S.keypairs[].alg` names the key's own algorithm now. The JWS paths of the software keystore sign EC2 only — a key of another form it holds is refused with `unsupported_algorithm`, never answered with another key.
  - **The WSCD key-form FFI**: siros-wscd-manager 0.15.1 (the #178 patch release — `FfiKeyForm`, the tagged `FfiPublicKey`, `decodeCosePublicKey`, the fully-specified `Ed25519`/`Ed448` variants, `supportedKeyForms`), with the vendored bindings regenerated and the per-plugin `supportedKeyForms` report surfaced on `WscdManager`. Fixes the softkey-OKP restore: an OKP key pair a softkey plugin exports now folds into privatedata and survives the restart (it previously failed the EC-only parse at `unlock`, bricking it, and was silently lost); keypairs the WSCD vocabulary cannot name (AKP) stay stored and identified in the container instead of failing the whole restore. The wscd-manager 0.15.1 release also carries its own no-alg preview-sign refusal (siros-wscd-manager #177): a previewSign key with no stated algorithm is refused, never recorded as ES256.
  - **The did:jwk refusal for key types with no member set** (#481, merged after 0.29.0): a `kty` this SDK cannot canonicalize refuses rather than degrading to a kty-only DID that collided with every other key of that type (#479) — and, with #483, a key of a known type missing one of its members refuses the same way.
  - **For embedders (public API, the reason this is a minor)**: the keystore's keypair map and every identity surface are `StoredKeypair`-typed rather than `ECKey`-typed — `importKeypairJwk` accepts OKP/AKP JWKs, `listKeys()`/`publicKeyJwk()` report any held form, and `keypairMatchesKid` gained a `JsonObject` overload; `createDidJwk` throws for a JWK of a known key type missing a required member (previously it silently degraded — a colliding identifier); an EC container entry on a curve this build cannot name (P-521) is carried verbatim instead of loaded-and-crashing `listKeys()`; a folded-in key of a non-EC2 form publishes a `did:jwk` in the container's `did` member (the legacy `did:key` versions have no multicodec for OKP/AKP).
- **The wallet core is bumped to 0.18.1** — the generic key forms wave (wallet-core #351/#353): the core's codec carries the OKP (Ed448, RFC 8037 §2) and AKP (ML-DSA-44/65/87, RFC 9964 §3) public-key forms beside EC2, each with its JWK and `COSE_Key` encode/decode and size-checked at construction, and the one RFC 7638 thumbprint helper (the same member table as #483's). **No FFI change** — the vendored UniFFI bindings are byte-for-byte v0.18.0's (verified against the v0.18.1 release's `bindings.zip`), so neither the bindings nor the transport goldfile move with this pin.

## [0.29.0] - 2026-12-09

### Changed

- **The wallet core is bumped to 0.18.0 — the algorithm-agility engine wave**:
  - **The generic types** (`feat(codec)!`): the core's signature and public-key types carry their algorithm — `SigningKeyParams` gains the `algorithm` member (the JWS algorithm the key signs with: `ES256`/P-256 or `ES384`/P-384; a host without a key of the asked algorithm refuses, never answers another). A fields-only FFI change — the public signature surface is unchanged, and the vendored UniFFI bindings regenerate from the v0.18.0 release's `bindings.zip` (the #396 rule: the AAR version and the bindings move together). The pin jumps from 0.16.0 directly (v0.17.0 carried no FFI change).
  - **The negotiation** (`feat(engine)!`): the key algorithm is chosen from what the peer advertises — never an unlisted algorithm, never a silent fallback (`proof_signing_alg_values_supported` / `crv_values_supported` per wmp-openid4x §3.1.5).
  - **The circuit catalog's algorithms**: the catalog's top-level `issuerAlg`/`deviceAlg` are read as fully-specified RFC 9864 identifiers; mixed pairs are refused with the entry named.
  - **The headless side**: siros-wscd-manager 0.15.0 — keys sign in their own algorithm; the engine-conformance runner skips and reports vectors whose requires it cannot meet.
- **ES384 end to end through the keystore** (#475, #477): ES384 (P-384) software holder keys alongside the ES256 hardware keys, and the wscd-manager 0.15.0 ES384 API through the Android Keystore callback bridge.
- **The long-press action overlay** (#473): Renew + Delete ride the lifted card in the sample app — the delete affordance the release builds were missing.

## [0.28.0] - 2026-12-07

### Changed

- **The wallet core is bumped to 0.16.0 — the #198 generalization's follow-up order complete, and the TS12 wallet's W2 surface in the bindings**:
  - **G1 — the feature library**: the claims grammar is rulebook-declared. The core's `Rulebook` trait carries a `FEATURES` table (per function: its `fn_id`, its claim rows, its parameters, its result rule) where the constants were hardcoded; a second rulebook can express its own claims, and a function no entry names breaks `FunctionUnknown`.
  - **G8 — the seed-path binding**: the issuance contract is bound. The receipt-time commitment check (the store seam's stale-seed refusal) reads the rulebook's declared seed-path — the `[doctype, claim]` derived from the rulebook's own claims table, never a handwired claim name; the wasm surface exports `seedCommits` and the store seam answers from it.
  - **G9 — the UX descriptors**: the ZK ask wording moves to the one source. The rulebook carries a `VOCABULARY` (per feature, locale-keyed, the item's parameters as slots); the ask rows carry the declared wording with RFC 4647 locale lookup, and the renderers show what the ask carries.
  - **The TS12 wallet's W2 surface in the bindings**: `VpParams` gains `dcqlQuery` — the raw DCQL query the presenter's transaction-data binding validates the entries' `credential_ids` against (wmp-openid4x §3.2.5). The apiCheck goldfile carries the new member with the bump.
  - Under it, v0.15.0's TS12 wallet fixes W1-W3: the type gate admitting EC TS12 §4.3's four transaction-data types, the KB's §3.6 claims (`jti`, `amr`, `response_mode`, `transaction_data_hashes`), and the headless presenter binding.
  - The LOCAL engine's AAR pin: 0.9.0 → 0.16.0; the vendored UniFFI bindings regenerated from the release's `bindings.zip` (the #396 rule: the AAR version and the bindings move together).

## [0.27.0] - 2026-12-05

### Removed

- **The pre-core ZKP implementation copy is retired — the Rust wallet core is the only implementation of the `nym_auth` (ZKP) capability** (the ZKP generalization's step 1, the architecture review's gap 5; the Rust core owns the capability since the engine line this SDK already ships). Everything the core replaced goes, in one deliberate breaking change (the plan's one such moment):
  - **The `mso_mdoc_zk` path, everywhere**: `ZkMdocPresentation`, `LongfellowZkProofSystem`, `VegaProofSystem`, `VegaProofCache`, `VegaProfiling` (and `WalletConfig.vegaProfilingEnabled`), `LegacyZkCircuitZkAdapter`, `CircuitZkLegacyDisclosure`, the PPID pseudonym derivation (`VerifierIdentity.ppidContext`/`sessionId`, the `verifier_session_id` members of the engine wire models and the `mso_mdoc_zk`/`zk_system_type`/`ppid_context` parsing in `CredentialMatcher`), and the `ZkProofSystemRegistry`/`ZkProofSystem` proof-system-choice layer. An `mso_mdoc_zk` or `zkp_req` DCQL query now matches nothing, and every transport refuses such a request whole (the DC API with `UNSUPPORTED_REQUEST`, the engine transports with a sign refusal the verifier sees as `access_denied`) — never a plain disclosure in a proof request's place.
  - **The circuit-ZK rule copies**: `ZkpReqPolicy` (the Kotlin re-statement of the N2 signed+encrypted rule the core's `NymAuthRequest` owns), `VerifierIdSource`/`VerifierIdRegistry`/`AuthZENSource`/`VerifierIdTypeOrder` (the `verifier_id` derivation the core's `verifier_id.rs` owns), `NymAuthFunctionHandlers`/`PredicateFunctions`/`NymPseudonym` (the rulebook's functions), `SharedCircuitZkPlanner` (the wrapper over the pre-#62 planner FFI), `RulebookCircuitZkValidator`, the `CircuitZkResponse` validators, `ProofTime`, `CircuitZkMatching`/`CircuitZkSupport`, and `ZkCircuitClient` with its catalog refresher (N5: circuits are pinned data shipped with the core, not a runtime catalog fetch). `WalletConfig` loses the whole `circuitZk*` family (including `circuitZkProfiles` — the review's "competing generalization": rules-as-configuration against the core's rules-in-code), `zkCircuitUrls` and `zkProofSystemPreference`; `WalletPolicyOptions` loses `circuitZk`, `fakeProver`, `verifierIdTypes` and `proofSystem`. The circuit-zk consent pipeline follows the rules it presented: `PresentationConsentRequest`/`ConsentItems`, `PresentationConsentHandler`/`PresentationConsentText` and the per-request consent context are gone with the flow they served.
  - **What stays is the prover host** (the architecture's "legitimate host surface"): `NymAuthBinding` over the vendored UniFFI bindings (`zk-cred-vega`, `zk-cred-longfellow`, `nymauth-native` — the native crate in this repository, `native/nymauth-native`, unchanged), `UniffiNymAuthNativeProver` with its one-resident-circuit residency, `ZkProverResidency`, `ZkWitnessSigner` (the device-signing seam the core's presenter calls), and `PrivateSeed`'s psc commitment derivation (the issuance leg, `privatedata-spec` 5.4.1). The frozen BBS-CD experiment stays too (`BbsProofSystem`, `BbsCdPresenter`, the BBS issuance half) per the review's P2 item 9 — it retires when the core lands its BBS-CD system.
  - The sample app loses the ZKP settings and the ZK demo screens; the WMP consent ask gets a plain sample-local dialog. The shared spec vectors for the retired rules (`spec/zkp-req-vectors`, the consent/pseudonym/capability vector sets and their generators) go with them; the `secret-seed-commitment` vectors stay (the delivery contract is unchanged).

## [0.26.4] - 2026-12-04

### Changed

- **The remote Rust engine is the default engine (the owner's call)**: `WalletConfig.wmpEngineMode` defaults to `HTTP_SSE` — the WMP HTTP+SSE binding over the engine-server, the same engine the deployment class runs — and the sample app's fresh-install default follows. The empty send/SSE endpoint fields DERIVE from the engine base ladder (the derivation below), so the default connects with zero endpoint configuration. `LEGACY_WS` (the Go-WebSocket path) stays selectable; installs that pinned a mode explicitly are unchanged.

### Fixed

- **The first flow_start no longer writes null fields — every issuance on the WebSocket engine failed before the browser opened (the flow_start-rejection report, 2026-12-04)**: the 0.26.2 state/iss fix added the two fields with null defaults, and the engine encoder (`encodeDefaults = true` with kotlinx's `explicitNulls` default) wrote them out — so every FIRST flow_start carried `"state": null, "iss": null`, and go-wallet-backend's RFC 9207 issuer parse (validateAuthorizationIssuerJSON) rejects a present null iss: `INVALID_MESSAGE "Invalid flow_start format"`, no flow id, the browser never opened. The two fields are `@EncodeDefault(NEVER)`-gated and the encoder sets `explicitNulls = false` — **the engine wire's class invariant: no message the SDK sends ever carries a null-valued member** (a backend parser is entitled to treat one as malformed). Two new test suites guard it: `FlowStartWireTest` (the first flow_start has no state/iss keys; the resume carries both with the redirect's real values — the 0.26.2 test verified the resume through a mocked engine and never serialized a message, which is why the null-writing got through) and `EngineWireNeverNullTest` (every client-to-server message type, the worst case with every optional field at its null default, the whole JSON tree walked for nulls).
- **The LOCAL engine's AAR pin: 0.7.8 → 0.9.0 — the modern local engine**: the in-process engine mode ships wallet-core 0.9.0's native library (everything through the realeyes pair: the did:mls parse, the ssc commitment at present time, extractClaims, the 0.8.x engine line). The vendored UniFFI bindings are unchanged — the FFI surface is identical between 0.7.8 and 0.9.0 (verified by diff), so the bump is the version string alone. This closes the tester's Spherity gap root-cause class: 0.26.2's LOCAL engine (0.7.8, which carries the §11.3/§7.3 encryption machinery since Nov 19) should have passed — but the bump guarantees the current engine regardless of the mode the tester's legs ran.
- **The connection settings are editable post-login (the tester's 2026-12-04 finding)**: the backend/tenant/engine/protocol/mode fields lived only on the pre-login sheet — a signed-in wallet could not repoint its engine (e.g. to a current remote engine) without signing out first. The Backends section gains "Connection settings": the same pre-login sheet's editors, opened from the settings menu; a dismiss that changed any connection-bearing field disconnects, and the next sign-in runs against the edit. The fields' live-apply design and the reader-trust precedent (the mid-session flip, 2026-11-16) carry over unchanged.
- **The empty URL fields derive from the backend (the tester's 2026-12-04 finding)**: the HTTP_SSE mode THREW at connect when the WMP send/SSE URLs were left empty ("needs wmpSendUrl") — an empty field now means **derive**, never a throw: the engine base ladder (`engineUrl` override > the backend's well-known discovery > the backend itself) walked once, the send `<base>/wmp` and the SSE `<base>/wmp/events` appended — the same ladder the legacy WebSocket path always walked, now shared. The editor's field labels say so ("blank = derived from the backend").
- **The sample app's settings inputs trim their text**: a URL typed with a trailing line break survived into the saved backend URL and login answered `IllegalArgumentException "Invalid URL host"` until the URL was re-entered (the report's companion finding). `updateBackendUrl` / `updateTenantId` / `updateEngineUrl` now trim, as the backend registry's own save already did.

## [0.26.3] - 2026-12-03

### Fixed

- **The two EUCC-reproduction noise sources silenced (#463, cosmetic follow-ups from the on-device reproduction)**: `parseMdocDocument` gains the format check first — an SD-JWT is not an mdoc, and the base64 decode of its dot-separated segments logged `Illegal base64 character 2e` with a full stack trace on every match (every stored SD-JWT against every mdoc-typed query); and `parseMddlSchema` recognizes VCTM-shaped documents — the `vct` key means the document is a VCTM (claims as an array of path descriptors), not an MDDL schema, so the fetcher's probe of the same URL is a routing artifact (the eu_poa type metadata), answered with a debug line, never a warn. The match and the display resolve correctly through their own paths; only the logging was wrong.

## [0.26.2] - 2026-12-03

### Added

- **The §14.2 relay — the response code reaches the starting browser (#456, verifier-core #136's gate contract)**: the engine hands `redirect_uri` + `response_code` in the completion payload (wallet-core #138, since the 0.7.1 pin), but the listener surfaced only the redirect — and the sample app opened it locally, which collects the gate only same-device. `WalletEventListener.onPresentationResponseCode(flowId, code, redirectUri)` fires beside `onFlowComplete` when the payload carried the code (additive, a default no-op so no implementor breaks); the sample app's **§14.2 sheet** shows the code as text, the completion URL as a QR (the code rides its query, so scanning collects the gate on the starting device), with the local open kept for the same-device case.
- **The wallet-core pin to 0.7.8 (#455)**: the presenter-refusal line — the 0.7.x fix line this SDK validated on-device (the expired-credential match twins #451/#452 are already in 0.26.1) plus the `did:mls` self-resolving method (wallet-core #169) and the presenter-refusal event (wallet-core #164).

### Fixed

- **The ambiguity pick narrows the consent ask (#460, found on-device, the EUCC reproduction 2026-12-03)**: with two PIDs matching one query, the user picked one in the ambiguity ask — and the consent screen still showed the requested attributes for BOTH, because the consent ask's per-credential record read the match stash the pick never narrowed. The pick now narrows the stash: only the chosen credential's claims are the consent's subject.
- **The legacy stateless resume carries the redirect's state and iss (#461, the state-mismatch report, 2026-12-03)**: after the OAuth browser round-trip, the resume sent a fresh stateless `flow_start` with no `state` member — the backend (go-wallet-backend's `validateAuthorizationResponse`, since 2026-11-13) compares `msg.State` against the original transaction's and answered `AUTHORIZATION_FAILED` "state parameter mismatch (possible CSRF)" within a second. The WMP resume is immune by construction (the state rides its action payload, the engine holds the transaction server-side). `FlowStartMessage` gains `state` + `iss` (RFC 9207), riding `WalletEngineSession.AuthorizationResponse`; `resumeIssuance`, `completeAuthorization`, the deep-link classifier and the sample app's redirect handler carry the redirect's values through.

## [0.26.1] - 2026-12-01

### Fixed

- **The presentation match does not offer expired credentials (#451, found on-device validating the SDK)**: every presentation offer site (`handleWmpMatchRequest` both arms, the legacy engine match_request collector, the credential_selection flow action, `handleDCAPIRequestSerialized`, `handleCircuitZkDcApi`) read `credentialStore.getAll()` unfiltered — an expired credential was offered in the consent and the presentation predictably failed at the sign step's validity test. All offer sites now read `getCredentials()` (the record's `expiresAt` filter; unknown expiry stays offered — never hidden for a hydration gap). The sign/batch lookup sites keep `getAll()` deliberately (already-consented ids, not offers).
- **The mdoc's own expiry — the MSO `validUntil`, read live in the filter (#452, #451's follow-up)**: the record's `expiresAt` is only ever set from the SD-JWT `exp` (issuance never sets it for mdoc), so an `mso_mdoc` credential's `expiresAt` is **always null** and #451's unknown-expiry fail-open branch kept offering the expired nym_auth credential (found on-device continuing the validation). `CredentialUtils.mdocValidUntilEpochSeconds` reads the MSO `validityInfo.validUntil` (the tag-0 RFC 3339 string) live from the credential's bytes; `getCredentials` consults it when the record's `expiresAt` is null — every offer site inherits it. **Device-validated: the expired credential is excluded from the presentation offer.**

## [0.26.0] - 2026-11-26

### Added

- **Leave a group from the UX (#445):** the group list's leave action — the
  `wmp.group.leave` call, the membership teardown, the confirmation and its
  translated strings in every locale.
- **The SSE keepalive (#448):** the engine session's SSE stream gained a
  liveness watchdog (a dead idle stream surfaces within the keepalive window
  instead of hanging silently), a reconnect-on-demand on the flow-start
  timeout, and a session-state guard that keeps a reconnect from stealing a
  live session's responses. Found live on the GDC acceptance round: hours of
  idle killed the stream and every subsequent `flow.start` orphaned.

### Fixed

- **The create names no ttl by default (#446):** the session create omits the
  `ttl` member and the engine's own default applies — a wallet-sent ttl
  shorter than the deployment's expectations expired the consignment sessions
  early.

## [0.24.5] - 2026-11-25

### Fixed

- **A restored join actually receives (#443):** the resume path never opened the SSE event stream for a
  cold-restored session — `resumeWith` seeded the session into `WmpSession` but not the transport, so a
  restored peer could poll yet never received live deliveries. Resume now calls `onSessionCreated` and opens
  the stream, and the message loop is idempotent so a reconnect's second collector pair never steals the
  first's responses.
- **The restore reuses the join's AS client (#443):** HTTPS sessions are bound to the authenticated principal,
  so a restart's fresh RFC 8414/7591 registration was a DIFFERENT principal and the engine answered the spec's
  indistinguishable `-31000`. `WmpJoinRecord` now carries the registered client (persisted by the sample); a
  `-31000` on resume falls back once to no `Authorization` — an invitation front's substituted principal is the
  one the session actually belongs to. The resumption token stays mandatory either way.
- **Groups no longer snapshots mid-restore (#443):** opening Groups waits for the restore job and always
  restarts its collector (a backend joined after the first collection streamed nowhere); the login-time wallet
  rebuild re-runs the restore on the replacement wallet. A cancelled restore propagates its
  `CancellationException` instead of being swallowed as a failure.
- **The trace renders the wallet's own sends as → after a reload (#443):** the sample's message store persists
  `WmpGroupMessage.outbound` — a reloaded record read `false` for every send, rendering the reply path inbound.



## [0.24.4] - 2026-11-25

### Added
- **Per-group opt-in WMP message trace** (#442): a persisted Trace toggle per backend, off by default. The trace
  category shows the latest six messages for the group (outbound → / inbound ←). Toggles take effect immediately and
  independently per group; messages need no restart persistence.
- **Joined-group persistence across app restarts** (#442): sessions persist their id and latest resumption token.
  On startup, joined groups resume by token (rotated on every resume), never by re-consuming a spent invitation nonce.
  Logout clears the store. Includes the startup crash fix and the API dumps for the resume surface.
- **The invite-join's create carries the invited backend's own AS token** (the DCR chain), fixing the strict-engine
  -31002 when the wallet-backend's token was sent instead.



## [0.24.3] - 2026-11-24

### Fixed
- **The mtls client presents the full certificate chain**: the load balancer needs the CA to validate the leaf against
  its trust anchor, so the chain must ride every handshake — the leaf alone left the LB unable to bind the session to
  the identity (Jochen's live feedback from the interop). The certificate PEM now carries the full chain (leaf first,
  then the CA(s)); every certificate in it enters the key store entry.

## [0.24.2] - 2026-11-24

*The transport-binding patch: the Echo-chain's working mTLS binding becomes a first-class, properly-named SDK config gate (`mtls-binding`) — no Madrid references, no Cleverbase special cases; the spec's own `mtls` auth type for deployments whose load balancer terminates TLS and verifies the subscriber certificate.*

### Added
- **The mTLS session binding behind a config gate** ([#441](https://github.com/sirosfoundation/siros-sdk-kotlin/pull/441)):
  `WmpSessionConfig.mtlsBinding` (the `MtlsBinding` PEM pair) flips the session create to `auth.type = "mtls"`
  (wmp-core §4.4.6's `ebcore` row — the certificate the transport presents at TLS is the credential, no bearer) and
  the transport's client presents the certificate on every request of the binding (wmp-transport §4.3.1's principal
  binding). `WmpEngineProvider.RemoteHttpSse.mtlsBinding` gates it per provider — `null` (the default) keeps the bearer
  binding completely unchanged. Proven live against Cleverbase's QERDS: the chain from session create to the first
  encrypted, signed message consigned in the recipient's pane.

## [0.24.1] - 2026-11-24

*The Echo-chain patch: the wallet-core re-pin that fixes the EBW-OID issuance with PID authentication —
found, fixed, released, and proven on-device inside one afternoon (the credential issued on the Pixel
through the repaired resume, live at the Cleverbase interop).*

### Fixed
- **The wallet-core pin to 0.3.9 — the authorization answer's state correlation** ([#438](https://github.com/sirosfoundation/siros-sdk-kotlin/pull/438)):
  the EBW-OID issuance with PID authentication died at the credential step — `flow.action failed: Method not found` —
  because the apigw's openid4vp login is its own flow and the oid4vp family refuses every action, while the Go engine
  ran the login and the issuance as one flow so its `resumeWithAuthCode` always landed on the stash's owner
  (wallet-core [#105](https://github.com/sirosfoundation/siros-wallet-core/issues/105)). v0.3.9's
  handoff writes a state→flow index beside the stash and the runtime routes an `authorization_complete` to the owner
  the state names — the CSRF check, the token exchange and the whole issuance tail run where the stash lives. The
  FFI surface is unchanged from v0.3.8 (the vendored bindings stay); the AAR pin alone moves 0.3.6 → 0.3.9.

## [0.24.0] - 2026-11-24

*The Madrid line: full MLS support, the group-centric wallet, and the LLM-over-MCP path — every gate of the
validation plan proven live on-device (the MLS round-trip on the Pixel, the 739ms join, the full named-group loop
closed over MCP: mint → scan → the named card → tools → the both-direction trace).*

### Added — MLS, the group surface
- **Full MLS support**: the wallet-core FFI surface (`WmpMls` + the `Mls*` records) over the vendored UniFFI bindings
  (`--features mls`), `WmpMlsCrypto` in transport (the two-member lifecycle: create, join by the shared MLS GroupId,
  epoch-key encrypt/decrypt, the own-ciphertext refusal, the removal advancing the epoch). Proven on-device:
  `WmpMlsCryptoInstrumentedTest` → OK on the Pixel against the APK's own `.so`; 4/4 `mls_e2e`, 5/5 `mls_ffi` in wallet-core.
- **The client-side message store** (issue #77): `WmpMessageStore` — the inbox AND the outbox, CLIENT-SIDE ONLY
  (the backend routes; the plaintext and its history live in the wallet). App-supplied persistence (the seam the
  privatedata Rust library lands behind), cursors for the poll resume, retention and logout-clear.
- **The rung-3 join**: an invitation consume registers dynamically at the INVITED backend's own AS (RFC 8414 + 7591)
  and mints per-request tokens — a strict foreign engine accepts the wallet (the foreign-issuer refusal, fixed).
- **The group-centric view** (issue #77): the menu's "WMP endpoints" is "WMP groups" — cards keyed by the GROUP
  (its name/id + state), the negotiated **capabilities as chips** (what the group may ask of this wallet), the
  connection plumbing behind the ⓘ popup.
- **The group trace + the message tool**: the card shows the group's traffic both directions — → the wallet's sends,
  ← the arrivals — and the send field is the wallet's message primitive (`wmp_message_send`'s twin: either side of
  the group endpoints drives the same tool).
- **The group's name renders** (the signed label): the invitation consume captures the engine-signed `label`
  (wallet-core #94's `group_name`, released v0.3.6) — `WmpEndpointInfo.groupName` headlines the card; absent labels
  mint a Signal-style two-word name (curated non-offensive lists), never raw ids.

### Fixed
- **The stateless OID4VCI resume carries `authorization_context`** — go-wallet-backend `d5eb7d4d` requires the signed
  transaction JWT on the post-redirect resume; the SDK never sent it ([sirosid-dev#187](https://github.com/sirosfoundation/sirosid-dev/issues/187)).
  Also shipped as the 0.23.11 patch.
- **A re-created WMP session retargets the SSE stream** — a second scan of a re-minted invite left the wallet deaf to
  its group. Also shipped as the 0.23.12 patch.
- **The join-bearer chain never silently falls back**: the invited backend's AS metadata fetch rides the join budget
  (20s, was 5s — the Fly-edge TLS handshake lottery measured 8.2s live), and every fallback step logs its cause —
  a slow TLS window degrades to a slow join, never to a wrong-token `-31002`.
- **The self-echo filter**: the group fan-out includes the sender's own session; the poll skips `from == own session` —
  one → per wallet send in the trace.

### The engine line
- **wallet-core pins to the released v0.3.6** (`org.siros:siros-wallet-core:0.3.6`, the MLS-enabled AAR — 24 `wmpmls`
  symbols verified; the vendored bindings match its surface exactly). Both deployed engines (the GDC wallet-side and
  the wmp-mcp relay) run the same release line.



### Fixed
- **Stateless OID4VCI resume sends the `authorization_context`** — go-wallet-backend `d5eb7d4d` (2026-11-13) made the
  post-redirect resume *require* the signed transaction JWT it hands over with the authorization URL; the SDK's
  `FlowStartMessage` never had the member, so every browser-authorization issuance that resumed on a fresh flow
  (the common case — the socket rarely survives the browser round-trip) failed against such backends with
  *"authorization_context is required for flow resumption"*. The wallet now stashes the context from the
  authorization-redirect progress data alongside the code verifier and re-sends it on `resumeIssuance`
  ([sirosid-dev#187](https://github.com/sirosfoundation/sirosid-dev/issues/187)). Backends that predate the field
  don't send it and ignore it — both directions stay compatible. Shipped as the 0.23.11 patch; listed here for the
  0.24.0 release notes.

## [0.23.0] - 2026-11-12

The SDK's local WMP engine pins to the **released wallet-core v0.2.2** (`org.siros:siros-wallet-core`, the first release-track pin
rather than a dev overlay): the PDP response context and the no-match redirect_uri - the wire inputs the consent surfaces consume -
plus the OID4VP link-parsing fixes and the AuthZEN proxy shape. The consent round and the credential deck ship with it.

### Changed
- **wallet-core 0.2.2.** The default `walletCoreVersion` moves from 0.2.1 to the released 0.2.2; the vendored UniFFI bindings match the
  release byte-for-byte.
- **Sample app: the credential deck.** A long-press lifts a card out of the pile to the display's centre; a swipe left puts it back,
  a swipe right opens its detail; vertical drags scroll the pile; the detail view closes on a pull-down. A card's "remaining" count
  honours the wallet's consumption policy, and the app paints edge-to-edge under the navigation bar.
- **Sample app: the consent round.** "Show me details" bridges the minimal consent sheet into the full in-wallet consent view at the
  claim-selection step; the claim lines are noun phrases completing the header's sentence in all five locales; the verifier's label
  resolves the registry display_name, the client_name, then the domain.

### Fixed
- **The offset-less validity timestamps parse** - a VCDM dateTime with no zone or offset (the GDC credentials carry
  `2025-03-25T07:52:38`) is read as UTC instead of being dropped, which had hidden every expired credential from the
  needs-attention list.
- **A second issuance attempt while one is in flight reports guidance, not an error** (renewal's fallback path, found on-device).
- The WMP ask path stashed no match results (empty consent selections) and a conflated StateFlow hid Ready→Ready completions
  (the spinner that never ended).
## [0.22.0] - 2026-11-10

The sample app takes on the wallet design (landing, navigation, light and dark appearance); the SDK changes since 0.21.4, including the breaking ones marked below, ship with it.

### Changed
- **Sample app: the wallet design ("Mobile Landing & Navigation") is the app's look and screen organisation.** Every signed-in
  screen sits in one frame: the wallet header (mark, product name, the owner's wallet) and a Home / Scan QR / Menu bar; the
  camera, show-QR and NFC-tap screens carry a single Back button in place of the bar.
  - **Home** greets the user on a brand-blue hero, shows a banner when credentials need attention (expired, revoked, suspended,
    or no copy left to present) and leads to Manage Credentials and Share in-person; a dismissible card leads to Add Credentials.
  - **Menu** lists every destination (Manage Credentials, Share in-person, History, Add Credentials, Settings, About, Verify a
    credential) and Logout.
  - **Manage credentials** adds a search field and the All / Needs attention filter over the credential deck, and a "+" button.
  - **Add Credentials** shows Scan QR code, Scan Photo ID and the issuers' catalog on one screen ("Available credentials").
  - **Share In-Person** offers Tap another device, Show QR code and Scan QR code; tap and show are two presentations of the one
    ISO 18013-5 device engagement.
  - **History** groups presentations under day headings and adds a search.
  - **Appearance:** Settings offers System / Light / Dark. The choice is stored and applies from the login screen on; the status
    bar's icons follow the theme in use.
  - Credential cards are drawn from their registry designs exactly as before: the theme values a card reads are unchanged
    (`CredentialCardThemeTest`), and the design's own colours live in `SirosDesign`.

### Fixed
- **WMP: the wallet now answers the engine's sign and match sub-flows the way the engine reads them** (go-wallet-backend
  feat/wmp-integration, `wmphandler.go`). Verified against that code only; no run against a live engine.
  - **Sub-flows.** The engine asks for a signature or a credential match by starting a child flow (`wmp.flow.start`, flow type
    `sign` / `match`, `parent_flow_id` in its params) and matches the answer by the CHILD flow's id. `OpenID4xProfile` registers
    both flow types, acknowledges the start at once, answers on a separate coroutine (a user prompt no longer holds up the
    acknowledgement the engine waits 30 s for) with `wmp.flow.complete` whose `result` is the response, and reports a failure as
    `wmp.flow.error`. Before, it dispatched from `wmp.flow.progress` steps and answered with a `wmp.flow.action`
    `sign_response` / `match_response` on the parent flow with no `message_id` (the engine never gives a WMP client one), which the
    engine parks until its three-minute sign timeout. That route is removed (no shim).
  - **Flow actions.** `trust_result` and `credentials_matched` put their members flat next to `action`; go-wmp's
    `FlowActionParams` reads them under `params`, so the engine saw an empty payload. They are sent under `params` now.
  - **Trust.** A trust progress is answered only when the engine marks it (`trust_evaluation_required`), which also covers the
    verifier's `evaluating_verifier_trust` step; the informational `evaluating_trust` message is no longer mistaken for a request
    (an early answer could satisfy the engine's later wait).
  - **Error codes.** `wmp.flow.error` carries an integer `code` (go-wmp `FlowErrorParams.Code int`). Sent string codes did not
    decode there, and an engine error's integer code did not decode here (the handler never ran), so every engine flow error was
    dropped. `FlowErrorParams.code` now reads either form and writes a numeric one as a number.
    Unsupported `transaction_data` is `-31005` (the engine reads it as such); other failures `-31006` with a generic message (the
    failure's own text stays local). New `SignRefusedException`: a deliberate refusal is a flow error with `data.reason = "rejected"`
    (go-wallet-backend#472), which the engine answers to the verifier as `access_denied`.
  - `OpenID4xProfile` is `AutoCloseable` and `WmpPeer.close()` closes it, which stops the sub-flow answers still running; a
    sub-flow the wallet has answered is no longer tracked.
  - **Review of the sub-flow answers** (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/288):
    - *No crash from an answer task.* Each answer task has its own boundary and the default scope a `CoroutineExceptionHandler`;
      a failed send (the HTTP+SSE transport throws on a failed POST) is logged by class name and dropped, never rethrown, and
      the error reply and the unsupported / invalid-request replies are inside the same boundary. A completion no longer has an
      error reply chained to a failed send, and `credentials_matched` travels with the completion instead of after it.
    - *`WmpPeer.close()` cleans up in a `finally`*: the dispatch loop and the profiles' work stop even when telling the server
      fails.
    - *No late answers.* Cancellation is checked before each frame is sent and the sub-flow must still be registered, so a
      callback that was blocking when the session closed (or its flow ended) and returns afterwards answers nothing.
    - *Repeated starts.* The engine reissues a start under the same child id after a resumption. The profile keeps each
      sub-flow by its id: a repeat is acknowledged, a pending callback is reused (never run again) and a decided answer is
      replayed (also when its first send failed). Entries are forgotten when their flow ends, on close, and past 256.
    - *A stop during job registration.* A sub-flow's entry is registered before its job exists; if its flow ends in that gap the
      stop found no job to cancel and the callback then started. The registration is re-checked once the job is assigned and
      the job cancelled before it runs. Known gap, not fixed here: a failed answer send after an acknowledged start is not
      retried until the engine reissues the start (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/290).
    - *Replays share the sub-flow's lifetime, and eviction spares live work.* The original answer task and every replay run under
      one cancellable lifetime per sub-flow, stopped together by terminal frames, a local `cancelFlow` and close; a send is
      checked again once the peer holds its send lock (`WmpPeerContext.notifyIf`, default: check, then send), so a replay queued
      behind another send never sends a stale answer. Making room past 256 entries evicts only sub-flows whose answer was
      completely sent; with nothing to evict the new start is refused AS A REQUEST (`FlowStartRefusedException`: `WmpPeer` answers the `wmp.flow.start` with an error response "too many pending requests" and tracks nothing), so no answer task exists that could send a flow frame after the flow it concerns has ended. A sub-flow stopped because its parent ended releases the peer's routing entry for it (`WmpPeerContext.forgetFlow`, default no-op), without sending anything, and a replay waiting to send keeps its sub-flow out of eviction until it has been sent. Known gaps, not fixed
      here: a failed answer send after an acknowledged start is not retried
      (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/290), and a callback paused before `BlindIssuance.offer` can
      allocate a response key after a terminal frame's `drop` (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/291).
    - *Terminal frames stop pending sub-flows first.* `flow.complete` / `flow.error` / `flow.cancel` for the parent or the
      child, and a local `WmpPeer.cancelFlow`, cancel the pending callbacks (a consent prompt, a signature) before the
      callbacks that release the flow's state run. `WmpFlowHandler.flowEnded(flowId)` (default no-op) carries a local end to
      the handler.
    - *A declined transaction is a refusal.* `TransactionDataError` with reason `DECLINED` is answered like
      `SignRefusedException` (`-31006`, `data.reason = "rejected"`), not as unsupported transaction data (`-31005`), which stays
      for validation failures.

- **`generateInstanceKey()` (the Wallet Instance Attestation's instance key) now actually reaches real Android Key Attestation on a live, WSCD-backed `keystore` - it previously always fell back to a plain, unattested key.** `#366`/`#367` ported `AndroidKeystoreSigner` and wired an `android-keystore` WSCD plugin (`WscdManager.registerAndroidKeystorePlugin` + `generateAndroidKeystoreKeyWithChallenge`), but nothing called them: `generateInstanceKey()` still only checked `Signer.supportsAttestedKeyGeneration`/`generateAttestedKey`, which `UniFFISigner` never overrides, so a real app's `WscdKeystoreAdapter(UniFFISigner(...))` always reported `false` regardless of device hardware. `generateInstanceKey()` now also recognizes a `keystore` that is a `WscdManager` and, for that case, registers the `android-keystore` plugin once (idempotently) on `keystore` itself and generates the attested key via `generateAndroidKeystoreKeyWithChallenge(SHA-256("siros-instance-key-v1" || C))` - registering on `keystore` directly, never a separate signer instance, keeps the resulting key reachable by every other call this class makes on it (`sign`, `attestationChain`, `listKeys`, `generateDPoPProof`). The direct-`Signer.supportsAttestedKeyGeneration` path is kept as a fallback for a `keystore` that isn't WSCD-backed; a `keystore` with neither capability, or any failure generating the attested key (no hardware support, an emulator without Keystore attestation, ...), still falls back to a plain key exactly as before - no behavior change for any existing deployment without a WSCD-backed `keystore`. Known follow-up, not addressed here: the `android-keystore` plugin's registration is in-memory only for this process (mirroring `fido2`'s `registerFido2PluginWithState`/`exportFido2State`), so an existing Android-Keystore-backed instance key is not yet restored after an app restart - the next `generateInstanceKey()` call after a restart will generate a fresh key rather than reconnect to the old one, for a wallet that already carries an Android Keystore key before this is wired up too.

### Added
- **`AndroidKeystoreSigner` gains per-key policies for high-assurance and demo credential keys, ported from #318 (AltmannPeter) onto #312's merged backend-seam shape.** `createKey(policy: KeyPolicy)` is a new, separate entry point alongside the existing best-effort `generateKey`/`generateAttestedKey` (which keep their exact prior behaviour: StrongBox, else the TEE, never refused on the hardware level - the WIA instance-key flow depends on this). A `KeyPolicy` has:
  - `hardware` (`HardwareRequirement`): `STRONGBOX` (default; high assurance: StrongBox or refuse, `strongbox_unavailable`), `HARDWARE` (StrongBox, else the TEE, never a software key; lower assurance), `ANY`. The level is confirmed by the backend when the key is made (`createKey` returns it in `CreatedKey`); a key below the requirement is deleted and refused.
  - `userAuthentication`: `None` (demo), or `EveryUse(methods)`: a fresh authentication for every use, enforced by the Keystore, with a strong biometric (inherence), the device credential (knowledge, per use from Android 11), or either, chosen per key. The app supplies the prompt (`UserAuthenticator`; `BiometricPromptAuthenticator`, over `BiometricPrompt`, is the ready-made one); without one such a key refuses (`user_authentication_required`).
  - `unlockedDeviceRequired` (default on for `createKey`; off for the pre-existing best-effort paths, unchanged): no signing while the phone is locked.

  SCA: an `EveryUse` key with an authenticator reaches two categories. `scaAuthenticationCapability` says so without prompting; `beginScaSign` authenticates when the session starts and declares possession (`key_in_local_native_wscd`, to be confirmed against TS12 3.6) plus inherence or knowledge (`other`: Android does not say which biometric or credential). A ZK presentation's device signature is this signer like any other credential signature: built at the call site over the ordinary `sign` method, through `KeystoreManager`, never a signer-specific shortcut. The DER signature parser (`EcdsaSignatures`) is strict (minimal integers, short-form lengths) and fuzzed (`EcdsaSignaturesFuzzTest`, ~100,000 cases), and now normalizes to low-`s`; `exportPublicKey` keeps the `kid` member `SirosWallet.extractProofKeyId` depends on. `AndroidKeyStoreBackend` (the JVM-testability seam `#312` introduced) gains `securityLevel`, `userAuthenticationMethods` and `newSignature` (a real `java.security.Signature`, so a fake backend over a software key fully exercises the per-use-authentication/SCA flow without a device); `generate` keeps its original positional parameters and now returns the confirmed `SecurityLevel`. The cancellation-safety fix from #312's review (an orphaned key must be deleted, never leaked, if cancellation lands exactly at the dispatcher handoff) now covers every key-generation entry point, including the new `createKey`. New dependencies of `sdk:keystore`: `androidx.biometric` (api) and `kotlinx-coroutines-android`. Not yet: Android Key Attestation for `createKey`-made keys (`attestationChain` is still only meaningful for keys made by `generateAttestedKey`).

- **Android Keystore instance-key evidence for the wallet instance attestation (go-wallet-backend pull 486).** New `AndroidKeystoreSigner` (a `Signer` over the Android Keystore: EC P-256, SIGN/SHA-256, origin GENERATED, StrongBox first with a TEE fallback on a new alias, ES256 signatures in the JWS R||S form) with an `AndroidKeyStoreBackend` seam (`SystemAndroidKeyStore` is the real one). `Signer`/`KeystoreManager` gain `supportsAttestedKeyGeneration` / `generateAttestedKey(algorithm, attestationChallenge)` (and `KeystoreManager.deleteKey`); `AttestationChain` gains `format` (`fido2-packed` default, `android-key`). When the keystore can attest keys, the wallet fetches the WIA challenge C FIRST, generates the instance key for SHA-256("siros-instance-key-v1" || C) (C as issued, UTF-8, not decoded), and the next WIA uses that very C with `key_attestation: {"type":"android_key","x5c":[...]}` (STANDARD base64 DER, leaf first, within the backend's bounds of 8 certificates, 8 KiB each, 32 KiB in all). One key per challenge: a refused (`KEY_ATTESTATION_INVALID`) or unjudgeable (`KEY_ATTESTATION_UNAVAILABLE`) chain, or a challenge that went stale (2 minutes) before use, is retried ONCE with a NEW key and a new challenge; `KEY_ATTESTATION_TYPE_UNSUPPORTED` is retried at once without evidence on the unconsumed challenge; any other failure, like every WIA failure, only means no WIA (issuance is never blocked). An existing instance key is never attested retroactively, and a keystore without the capability behaves exactly as before. Review round: the whole WIA acquisition is one critical section (cache recheck, evidence use, retries, key replacement, cache publication); a key replacement checks, under the key lock, that the account, session and recorded key are still those the attempt started for, so account A's failure after a switch to B never touches B's key; a key is handed out for DPoP or the attestation PoP only after its initial attestation settled (`settledInstanceKeyId`), and a replaced key is deleted only when nothing can refer to it (not used for DPoP in this process, not named as `dpop_key_id` by a stored refresh token; otherwise retained, bounded by one key per such token). `KEY_ATTESTATION_NOT_QUALIFYING` (400, `details.reason`) is a hard failure for that key: no retry, no new key, only the reason enum is logged, the WIA stays best-effort; a new key and challenge are tried only through `SirosWallet.retryInstanceKeyAttestation()` and only when the device state (OS build and security patch) changed since; an app restart also clears the block (it is in memory). Second review round: all per-key state changes (pending evidence, one shared rotation budget, the recorded refusal) happen under the WIA lock: the key replacement rechecks account, session and expected key AFTER its challenge fetch and discards an unused replacement; a DPoP/PoP caller always takes the WIA lock and so sees the final key; the explicit retry (eligibility, cache invalidation, rotation, acquisition) runs under the lock with no second key; the stale-challenge replacement, the INVALID/UNAVAILABLE retry and the explicit retry draw on ONE rotation budget; a key the backend declared NOT_QUALIFYING is not sent again (with or without evidence) until it is replaced. `AndroidKeystoreSigner` generates and signs on `Dispatchers.IO`, never on the caller's (main) dispatcher. `BackendApiClient.generateWIA` takes an optional `keyAttestation`. `AndroidKeyAttestationCaptureTest` (androidTest, needs a device, not run automatically) writes real chains as PEM plus JSON for the backend's test data.

### Removed
- **BREAKING: every superseded secret-bearing shape is gone; only Credential Auxiliary Data v0.1 (`auxiliary_data`, rulebook v0.5, vc#850) remains. Credentials issued with the legacy seed delivery must be re-issued.** Removed: the `org.siros.secret_seed` response member and its receipt, the `org.siros.psc` proof claim and the `holder_commitments` request field (`SignRequestParams`, WMP `SignSubFlowParams`; the wallet no longer answers a names-only holder-commitment request), the `PSC_CONFLICT` flow error and `PseudonymCommitmentConflictException` / `WalletEventListener.onPseudonymCommitmentConflict` (only `AUXILIARY_DATA_CONFLICT` is a typed conflict now; `PSC_CONFLICT` is an ordinary flow error), `WalletConfig.secretSeedNamespace`, `LegacyOrgSirosShape`, `SecretSeedDelivery`, the legacy `ssc` readers of `SecretSeedCommitment` and the `siros_psc_conflict` strings. A Credential Response whose `credential_metadata` carries any of `org.siros.secret_seed`, `org.siros.holder_commitments`, `org.siros.psc`, `holder_commitments` or `secret_members` is refused with the new `DeliveredMetadataRefusal.LEGACY_SECRET_MEMBER` (nothing stored, `credential_failure` sent as before); an issuer configuration that carries such a member in its metadata is not offered. The presence of any of those five member names is kept through decoding as a value-free marker (issuer metadata: `CredentialDisplayMetadata.carriesLegacyMember`; the engine's plain-completion relay: `ResponseCredentialMetadata.legacyMemberPresent`), so such a configuration is not offered and such a plain completion is refused with nothing stored; every response of a flow is checked when opened, not only the last one's metadata. A credential already stored with a legacy `org.siros.secret_seed` metadata entry is not read any more: it has no seed, a pseudonym proof for it is refused, and the entry is kept uninterpreted (never thrown on, never shown); re-issue the credential.

### Added
- **Circuit-ZK is explicitly profile-driven, with nym_auth as one registration rather than the engine.** New
  `CircuitZkProfile` and `CatalogCircuitZkProver.standardProfiles` use the same registration shape for nym_auth,
  legacy mdoc selective disclosure, and additional profiles. `WalletConfig.circuitZkProfiles` adds a profile's
  catalog adapter and function handlers through configuration; duplicate catalog keys and function ids fail at
  construction. Longfellow and Vega remain available through `ZkProofSystemRegistry` and accept additional mdoc
  credential types through new constructor overloads, with the original defaults and JVM signatures unchanged.
  Predicate readers support explicit `[namespace, element]` paths for mDL and other non-nym layouts. Preference IDs
  are no longer limited to the nym built-ins; unknown IDs still select nothing unless the verifier, catalog, and a
  registered profile all accept them. Protocol/catalog identifiers and nym_auth behavior are unchanged. See
  `docs/CIRCUIT_ZK_PROFILES.md`.
- **`bbs_cd` presentations (nym_auth rulebook v0.4), with the device key signing through the SDK.** `BbsCdPresenter`
  presents one planned `zkp_req` query of `source_format` `bbs_cd`: the rulebook's data-independent rules, the scheme
  offered by the request (`system_id_values` must name `urn:mms:bbs-cd:nym_auth:v1`; fail closed), the binding's proof,
  and the SDK's own response checks (`CircuitZkResponseValidator`) on the `vp_token` before it is returned. The binding is
  pluggable (`BbsCdBinding`, as `NymAuthBinding` is for the circuit systems); the default, `NymAuthNativeBbsCdBinding`,
  is nymauth-native 0.2.0's `BbsProver` (community-demo's nym-bbs on bbs-cd-plugins 0.1). The device key never reaches
  native code: the one ecdsa-pop signature is asked of a `ZkWitnessSigner` (ES256; a StrongBox key from
  `AndroidKeystoreSigner.zkWitnessSigner`), checked against the device key natively, and the signer's own exception (a
  cancelled prompt) comes back unchanged. An unmet age range is refused before the device is asked. `nymauthNativeVersion`
  is now 0.2.0 (vendored bindings regenerated). SirosWallet's credential store and engine flow do not present `bbs_cd`.
- **Longfellow on Google's longfellow-zk runtime, the new default for `longfellow-nymauth`.** `GoogleLongfellowNymAuthBinding`
  (implementation `google-longfellow-zk`) proves the nym_auth mdoc circuits with nymauth-native (`native/nymauth-native`:
  community-demo's `nym-longfellow` on Google's longfellow-zk Rust runtime `61a8a73`, the code community-demo's verifier
  runs). It loads only its approved circuit build, checks the inputs and the holder's data before it proves, and zeroes
  its copies of the seed; its errors map onto the SDK's `NymAuthNativeException` kinds and refusals. Proofs are about
  344 kB (zk-cred-longfellow: about 619 kB) and each implementation verifies the other's. `UniffiNymAuthNativeProver()`
  and `WalletConfig.circuitZkNativeProver = null` now use it; ISRG's zk-cred-longfellow stays available with
  `UniffiNymAuthNativeProver.withBindings(ZkCredLongfellowNymAuthBinding)`. `:sdk:credentials` takes
  `org.siros:nymauth-native:0.2.0` (`-PnymauthNativeVersion`), a git dependency on AltmannPeter/readdit-demo built with
  `native/nymauth-native/scripts/build-android.sh` (to ~/.m2); `checkNativeLibraries` checks it. Its UniFFI bindings are
  vendored under `uniffi/nymauth_native`.
- **The credential catalog is cached in the SDK (stale-while-revalidate).** `getAvailableCredentials()` re-fetched the issuer list and then each
  issuer's metadata one after the other on every call (minutes on a slow link). It now returns the cached offers at once (memory, else a copy in
  app-private no-backup storage, so a cold start shows it too) and refreshes in the background when they are older than 10 minutes, after a login
  or session resume, and on demand (`refreshAvailableCredentials()`). New `SirosWallet.availableCredentials: StateFlow<AvailableCredentials>`
  (`offers`, `refreshing`, `fetchedAtMillis`, `lastRefreshFailed`) tells the UI when fresh data arrives. Only a first-ever call waits for the
  network (and throws only if nothing is cached and the issuer list cannot be fetched). Per-issuer metadata is fetched in parallel with a timeout; an
  issuer that fails or times out keeps its previous entry, so a failure never blanks the list; an issuer no longer listed is dropped; refreshes
  are single-flight. The cache belongs to one tenant, backend and signed-in user and is cleared on logout and `destroy()`. The offers are derived
  from the cached metadata every time the catalog is assembled, so the record of configurations that advertise a delivered seed is populated for
  cached reads too. The backend's issuer endpoints send no ETag, so no conditional requests are made. The sample add-credential screen shows the
  cached list immediately and a thin progress bar while it refreshes.
- **`SirosWallet.addPasskey(nickname, authorizer)`** adds a passkey to the
  signed-in account (go-wallet-backend `register-begin`/`register-finish`).
  An existing passkey authorises it through `authorizer` (a `StepUpAuthenticator`,
  asked first), the new passkey's PRF output wraps the keystore's main key
  (`KeystoreManager.preparePrfKey`/`commitPrfKey`), and passkey, assertion and
  private data go in one request with `X-Private-Data-If-Match`. Every
  outcome is an `AddPasskeyResult`. Also: login and `unlockKeystore()` now use the answering passkey's own
  HKDF/PRF values from the private data container (re-evaluating the PRF when
  the user picks another passkey), which an account with several passkeys needs.
- **Fido2EnrolmentSession: "discover, then ask" enrolment of a FIDO2 security key (siros-wscd-manager 0.12.0).** The PIN dialog used to be built before the key was known (always ENTER, or a typed-ahead guess), so a fresh key was asked for a PIN it did not have. Now the first tap only DESCRIBES the key (`WscdManager.describeFido2Authenticator()` -> `Fido2AuthenticatorInfo`: PIN state, minimum PIN length, remaining attempts, AAGUID, versions, extensions, options, suitability; no PIN is asked for or sent), a key that cannot be enrolled (`Fido2Suitability.Unsuitable`, or a blocked PIN) is refused BEFORE any PIN is collected, and the dialog fits the key: ENTER for a key with a PIN, CHOOSE + CONFIRM (minimum length from the key) for one without, nothing for a key without PIN support. On the second tap (or the same USB connection) the key is described AGAIN and compared (PIN state, minimum PIN length, AAGUID); any difference wipes the typed PIN and restarts the dialog from what the key now says (bounded), so a PIN is never sent on the strength of the first description. The ceremony's PIN prompts are answered from the collected PIN through `Fido2EnrolmentSession.answer` (consulted by the host's `AuthProvider` first); a prompt of another kind than the dialog was built for fails the enrolment as `Fido2EnrolmentFailure.KEY_CHANGED`. Every PIN buffer is wiped. `Fido2Enrolment.info.aaguid` names the authenticator model (result only; no policy or UI). The sample app only shows the dialogs. The suitability is advisory until checked on hardware (the previewSign extension name is unverified on a real key; a blocked PIN is Unsuitable on a raw transport). Authentication and rotation with an enrolled key are unchanged (typed-ahead PIN, one tap). New strings in en, sv, fi, pt, el. `WscdManager` gains `describeFido2Authenticator()`.
- **The credential catalog is the BASELINE key-storage tier at issuance (`WalletConfig.credentialTierCatalog`).** Until now the tier came only from the issuer's own type metadata, and when it declared none (likely for the ARF 1.8 PID) no filter applied, so the default soft keystore made the key and the FIDO2 token was never asked for. With a `CredentialTierCatalog` configured (`Ts11CredentialTierCatalog` reads the TS11 registry, cached with a TTL and a hard stale limit) the required tier is the catalog's for the credential type, RAISED (never lowered) by the issuer's `attestation_los`. It fails closed: a type the catalog does not list, a catalog that cannot be consulted, or a tier that is not a known ISO 18045 tier refuses issuance with `KeyStorageTierUndeterminedException` (no fallback to a weaker keystore); a tier no registered, onboarded plugin meets is the existing `NoEligibleWscdPluginException` / `NoOnboardedWscdException`. A user override can only choose among plugins that meet the resulting tier. A catalog needs `availableKeystores`. The resumed-authorization path (after the browser) no longer skips the decision: it restores the offer context of the flow it resumes, and with a catalog an issuance with no active offer is refused rather than served by the default keystore. The catalog reads EVERY declaration the registry publishes (duplicates are merged fail-closed: the highest tier wins in either order, an unknown tier or a missing one is kept so the wallet refuses it), indexes every identity an entry states (its `vct` and its `doctype`), and treats an INCOMPLETE read (a page, a source or a schema document that failed) as no new answer: the previous snapshot is kept with its original stale deadline, and without one the answer is `Unavailable`. The resumed-authorization context is resolved locally and published only if the attempt is still current (no cancel, new issuance or session change), a malformed auxiliary-data advertisement is recorded and refused before any fallback, and the offer's advertised `vct`/`doctype` is the catalog key when the type-metadata lookup fails. A callback for a cancelled or superseded attempt resumes nothing (each saved authorization is bound to its issuance attempt, and an offer context is reused only if it belongs to that authorization); the resume holds the issuance guards until it completes or fails, so a competing start is refused; its type-metadata lookup passes the offer's `vct`; and with a catalog, metadata that names another type than the offer advertised is refused before the catalog is asked. A registry.json answer with fewer entries than it declares, and a page that carries neither `data` nor `schemas` (`{}`, an error object), are incomplete reads; the resume publishes the raw VCTM document together with the parsed VCTM, and a resumed start whose connection is lost before the engine's first reply releases the issuance guard. Null (the default) keeps the previous behaviour. Not yet: presentation-time checks, trust-list binding (`trustedAuthorities`), sample wiring.

### Changed
- **Pluggable nymauth implementations.** `NymAuthBinding` (one native implementation of a nymauth proof system: the
  catalog `system` it serves, load a circuit, prove) is public, with a new `implementation` id (for logs, diagnostics
  and benchmark records; never sent to verifiers). `UniffiNymAuthNativeProver(bindings)` is public and takes exactly one
  binding per system; `UniffiNymAuthNativeProver.withBindings(...)` swaps one system's implementation and keeps the
  defaults for the others; `systems` and `implementationFor(system)` say which implementation serves what. The SDK's
  bindings are public as `ZkCredVegaNymAuthBinding` (`zk-cred-vega`) and `ZkCredLongfellowNymAuthBinding`
  (`zk-cred-longfellow`), formerly the internal `VegaNymAuthBinding` and `LongfellowNymAuthBinding`. No default
  changes: `UniffiNymAuthNativeProver()` and `WalletConfig.circuitZkNativeProver = null` prove as before.
- **The engine/WMP presentation transport's consent screen names what a `zkp_req` (circuit_zk) proof actually shares, instead of a blanket "no data fields are shared".** A pseudonym is a persistent per-verifier handle, not an attribute, and is the thing most worth telling the user about; an `age_check` result in a proof is always `true` (a failed predicate never produces a proof). The one-step consent for a `disclosesNoClaims` match now shows the SDK's own approved sentences (the same wording the DC API consent dialog already used) - "A pseudonym for X is shared..." with its per-verifier scoping, or "You are at least N years old..." - built from the plan via `PresentationConsentText.renderItems` (new: the same per-item wording as `render`, for a host that has `ConsentItem`s but not yet a full `PresentationConsentRequest`). The confirm step was never actually skippable for `zkp_req` (Share/Decline always show); this only fixes what the single collapsed step said. Reworded the DC API loading-spinner detail text (`siros_dcapi_zk_proof_detail`) for the same reason: it is shown both before and after consent and unconditionally said "no personal data is shared", which is false once a pseudonym has been approved.
- Takes `org.siros:siros-wscd-manager:0.12.0` (bindings from the release `bindings.zip`).
- **BREAKING: the engine learns nothing about the wallet's credentials from the matching step.** `credentials_matched` and `match_response` (legacy engine transport and the WMP profile) carried, per match, the local credential id, the format, the credential type (`vct`) and the claim NAMES the credential holds (WMP: `disclosed_claims`), and `no_match_reason` was free text naming the requested types and how many credentials are stored. The engine reads only the number of matches and the reason. Now each match is only its `credential_query_id` (`MatchRef`; `MatchResponseMessage.matches` is `List<MatchRef>`), and `no_match_reason` is one of the fixed codes `no_matching_credential`, `credentials_exhausted`, `request_not_answerable`, `no_selection` (`NoMatchCodes`); anything not code-shaped (`^[a-z0-9_]{1,64}$`) is sent as `unspecified`. The wallet's own consent step and its local log keep the descriptive text. No compatibility shim: both sides change together.

- **BREAKING: `RemoteIDVClient.Config`'s three endpoint paths are required.** `sessionTokenPath`, `livenessPath` and `idScanPath` defaulted to `/v1/session-token`, `/v1/liveness` and `/v1/id-scan` — facetec-api's legacy split API, which it no longer serves (sirosfoundation/facetec-api#82). The defaults therefore pointed at routes that 404, while the class itself is a generic client for any backend following the session → liveness → document pattern, so there is no one URL set for it to default to. Pass the three paths your backend serves. For facetec-api use `FaceTecIDVProvider`, which speaks its `/v1/process-request` contract. The KDoc on `IDVException.DocumentChipNotVerified` and `SessionExpired` no longer describes facetec-api's removed `/v1/id-scan` behaviour.

### Fixed
- **A structural fix for the `ConsentGuard` defence in depth's recurring gap shape (go-wallet-backend#502 follow-up): a suspending operation that will later write or clear recorded consent captures a `ConsentTicket` (an engine/peer's own installation-time epoch, plus the flow id) before its own first suspension point, and every write or flow-id-keyed cleanup re-validates that exact ticket immediately before acting - not merely once, after the operation's first `await`.** Four real gaps shared one root cause: a point-in-time liveness check (a connection generation, `wmpLifetime`, or a one-off identity check) taken too early relative to a LATER suspension (`recordPresentation`, `credentialStore.getAll()`, the user's own consent dialog) and the write or cleanup that followed it - the same shape the PIN-lifetime bug in `Fido2EnrolmentSession` turned out to be, so this round gets one shared mechanism instead of another point patch. A second review pass on that mechanism then found it was still too coarse in four more ways, all fixed here:
  - **Wrong epoch source.** A `ConsentTicket` must be built from the OWNING engine/peer's own epoch, captured once when that connection's collectors/profile were installed (`connectEngine`'s `engineEpoch`, `wmpProfile`'s `lifetime`) - never from a fresh `consentEpoch` read at message-processing time, which is exactly as stale as the event it is meant to detect. WMP's `onMatchRequest` was doing this (a replacement landing between `requireLive()` passing and the ticket being read would hand an old peer's callback a ticket for the NEW epoch); fixed to build from `lifetime` directly.
  - **Buffered messages on a replaced engine.** `connectEngine`/`disconnect()` never explicitly cancel the prior connection's `matchRequests()`/`flowProgress()`/`signRequests()` collectors, and `disconnect()` closes channels without discarding what their `Flow` had already buffered - the legacy `matchRequests()` collector was building its ticket from a fresh `consentEpoch` read too, letting an old engine's buffered message (processed by its still-running collector after a second `connectEngine` call already replaced it) look current. Fixed the same way, via `engineEpoch`.
  - **A mere reconnect within the same session.** `isFlowLost`'s connection-generation check and `ConsentTicket`'s epoch check answer different questions: a socket reconnect on the SAME engine bumps the generation (ending and clearing flows born on the old one) without bumping `consentEpoch` (not a session replacement). The legacy `matchRequests()` collector's ticket re-check after `recordPresentation`'s suspension did not also re-check `isFlowLost`, so a flow ended by exactly this kind of reconnect while `recordPresentation` was suspended could still have its consent recreated afterward (its `selectionJobsByFlow` entry, scoped only to the listener await, is already gone by then, so `endFlowLost`'s own cancellation never reaches it). Fixed by re-checking `isFlowLost` immediately after the ticket, in both `matchRequests()` and `handleCredentialSelection` (whose own, differently-scoped `selectionJobsByFlow` registration already provided a cancellation backstop here, but the explicit re-check is kept as defence in depth rather than relying on that timing).
  - **Check-then-act was not atomic.** A bare `if (isCurrent()) write(...)` (or `if (isLive()) clear(...)`) is two separate operations - `@Volatile` makes each individual read/write of `consentEpoch` visible across threads, but does not stop a concurrent `clearPerFlowAuthorizationState` (or another ticket's own write) from landing in the gap between them, since WMP callbacks can run on a different dispatcher/thread than the collector that installed them. `consentEpoch` and `consentRecordsByFlow` now share one lock (`consentLock`): `recordIfCurrent`, the new `clearFlowMatchStateIfLive` (used by the WMP terminal callbacks in place of a bare check-then-clear), and `clearPerFlowAuthorizationState` all check and mutate under it, atomically with each other.

  `wmpLifetime` is gone (merged into `consentEpoch` - every `wmpLifetime++` site already co-occurred with a `clearPerFlowAuthorizationState` call or `isDestroyed=true`, so this was a net reduction, not an addition). `isFlowLost` stays narrowed to its original, correctly-scoped question - "is this flow dead within `engine`'s own, still-current session" - answered only once a ticket has confirmed the session itself is current.

  `ConsentTicket` keys on `(epoch, flowId)` together, not the flow id alone: a REPLACEMENT session can legitimately reuse a flow id once the session before it ends, so the epoch is what tells a resumed STALE operation apart from a fresh one over the same id - a flow-id-only check was exactly the shape of a regression an earlier pass in this same round introduced (a stale coroutine calling `endFlowLost` on a flow id a replacement session had already reused, tearing down ITS state instead of just abandoning its own). `isFlowLost` itself is narrowed back to its original, correctly-scoped question - "is this flow dead within `engine`'s own, still-current session" - answered only once a `ConsentTicket` has confirmed the session itself is still current; it no longer tries to also answer "has the session moved on," which conflating the two caused. `wmpLifetime` is gone, merged into the same `consentEpoch` `ConsentTicket` uses (one counter, one mechanism, for both transports, not two).

  No public API change.
- **Defence in depth: `sign_presentation`/`generate_proof`'s `credentials_to_include` is checked against what the user actually consented to, not trusted as the engine round-trips it (go-wallet-backend#502).** The engine's `credentials_to_include` (and WMP's equivalent) round-trips `disclosed_claims` from the `selected_credentials` this wallet itself reported in its own `consent` flow action - a buggy or compromised engine could instead ask to disclose more than that (consent for `age_over_18`, say, with `credentials_to_include` naming every claim of the credential). Nothing checked this before: the legacy and WMP `sign_presentation` handlers, and the SCA/`transaction_data` presentation path (`signScaPresentation`, shared by both transports), signed exactly whatever claims the engine named. A new internal `ConsentGuard.verify` records what was consented to per flow (`ConsentedSelection`/`ConsentRecord`) and, before any of these three paths signs anything, checks every `credentials_to_include` entry against it: an unknown query/credential pair, a malformed entry, or any claim outside the consented set refuses the whole batch (fail closed, same pattern as everywhere else), and the claims actually disclosed always come from the consent record - never the engine's own `disclosed_claims` value, since a null/empty value there is not a safe "nothing more" (some signing paths read it as "disclose everything"). Consent is recorded at EVERY point a flow's credential/claim basis is actually decided, not just `handleCredentialSelection`'s `"consent"` flow action: the legacy `match_request`/`match_response` round trip is a separate, genuinely interactive consent mechanism (its own `listener.onCredentialSelectionRequired` call, answered via `sendMatchResponse` rather than a `"consent"` flow action) that also now records consent before replying. The WMP profile has no separate interactive selection step at all - `handleWmpMatchRequest` offers every matching candidate automatically and IS the only point a WMP flow's basis is ever decided locally - so it now records consent from what it offers before replying, same as the other two. A credential consented to as a whole (no DCQL `claims` array, or a non-DCQL `"_default"` match) is recorded with `claims = null`, distinct from an explicit empty claim set: `MdocDeviceResponseBuilder` reads a non-null EMPTY disclosed-claims list as "disclose nothing" but `null` as "disclose everything" (the opposite of SD-JWT's signer, which treats null and empty the same) - collapsing "whole credential" to an empty set would have silently stripped every element of a legitimately whole-attestation-consented mdoc. Recorded consent is cleared per flow in `clearFlowMatchState` as before, and now also WHOLESALE in a new `clearPerFlowAuthorizationState()` called from `endSessionLocally`, `reloginAfterCutOff` and `connectEngine`'s teardown-and-replace of a prior connection: a flow id of an ended/replaced session is not guaranteed never to be reused by a later one, and the per-flow connection-generation checks elsewhere only catch a stale MESSAGE arriving late on a replaced socket, not a fresh message that happens to reuse an old flow id. The `zkp_req`-over-redirect credential-selection path is NOT guarded by `ConsentGuard` (a circuit_zk query's credential assignment can legitimately differ between consent and sign; its own fresh `presentationConsentHandler` ask, built from the credential actually about to be used, is its defence in depth instead). No public API change (`ConsentGuard` and its types are internal).
- **A `zkp_req` presentation is refused unless the engine verified a signed request object and the response is encrypted (`verified_request.signed` was assumed `true`).** The engine-transport `zkp_req` handler passed a hardcoded `requestSigned = true` to the shared answering core, so the wallet's signed-request requirement was vacuous. It now enforces the same policy as the web wallet (`zkpReqRefusal`) before it asks or proves anything: `verified_request.signed` must be true with `signature_verification == "verified"` (`deferred`, `none` and a missing `verified_request` all read as unsigned, fail closed), and `response_mode` must be `direct_post.jwt` with a `response_encryption` key. A refusal answers the sign request with `SIGN_REFUSED` and the step `unsigned-request` or `response-not-encrypted` (the verifier gets `access_denied`; the user sees the usual "Request not completed"). Requests that are not `zkp_req` are unaffected. A plain-mode `zkp_req` answer is therefore no longer produced on this transport. No public API change.
- **A presentation request link delivered twice starts one flow, not two.** An issuer that wants a presentation before it issues sends the OpenID4VP request to the wallet's redirect URI from its web page; after the credential was stored, the same request (same `response_code`) arrived again and opened a second Credential Request screen (Pixel on gdc, twice; the host logs it as `openid4vp://null`, which is the URI's missing host, not a null link). `SirosWallet.startPresentation` now ignores a link identical to one started within the last minute (`PresentationLinkLedger`: digests only, 16 at most) and returns `false` for the ignored duplicate (`true` when a flow was started; a caller clears its "starting" indicator on `false`). A start that failed, an engine error or lost connection before the answer, or `cancelCurrentFlow` forgets the link so a retry goes through; an answered link stays ignored for a window from its answer. Each entry knows the connection its start was sent on and, once the engine reports a flow for it, that flow, so every release touches only its own entry: a flow ending (an engine error, a lost flow, a local sign failure) releases its link; a replaced or lost connection releases the starts made on it (including one that dies before any flow event); a session ending or a cancelled flow releases in-flight entries only, never an answered one. The sample app also stops re-delivering its launching intent when the activity is recreated.
- **NFC enrollment right after the PIN dialog no longer gives up: reader mode is armed again while Android refuses it.** `NfcAdapter.enableReaderMode` throws `IllegalStateException` while the Activity is not resumed, which is exactly the moment the PIN dialog (typed ahead of the ceremony) has just closed. The NFC branch of `CompositeCtap2Transport` died with it within ~10 ms and the USB branch then waited 30 s for a key that was held to the phone (YubiKey 5 NFC on a Pixel, twice). `NfcCtap2Transport.connect` now retries arming every 100 ms inside the tag-wait timeout (any other failure is not retried). The sample app no longer types the PIN ahead over USB (the key is plugged in when the PIN is needed, so it is asked after the key is connected); NFC and AUTO keep the typed-ahead PIN. The decision follows the transport the operation will actually use: the one the FIDO2 plugin of THAT operation's own keystore was registered with for rotation and issuance (looked up per keystore, never another one's registration; the per-plugin adapter table is declared before the wallet so the initial wallet's keystores are not lost to Kotlin's property initialization order) (changing the selection later does not re-register it), the current selection for enrollment (which re-registers from it). Not verified on hardware.
- **A resumed authorization no longer shows a "Flow failed: the connection to the engine was lost" dialog for the flow it resumes.** After the browser step, `completeAuthorization` takes the saved context out of the pending authorizations and forces a fresh engine WebSocket; the new socket generation then swept the original flow as "lost with its engine connection" and told the app it had failed (a Cancel / Try Again dialog), 1-20 ms before the resumed flow (a new flow id) completed and stored the credential. A flow whose own resumption is under way is now left alone by that sweep; if the resume itself fails, `onFlowError` still reports it. Reproduced on a Pixel against the gdc nym_auth issuer (2 of 2 runs).
- **The consent stepper no longer iterates DCQL alternatives the wallet could not match.** A request with one `dcql_query` of five alternatives (mdl, photoid, pid_1_5, pid_1_8, pid_mdoc, each asking for the same claims, in `credential_sets` options with `required: false`) showed five claim-selection steps although the wallet matched only pid_1_8 (the matcher logged "0 matches" for the other four). `PresentationRequest.consentMatchResults` (only the queries with at least one candidate) now drives `consentStepCount` and `disclosesNoClaims`, and the sample app's stepper walks it: no step and no card for an unmatched query, an unmatched optional set is skipped, not an empty step. `matchResults` still lists every query.
- **A `credential_sets` option sent as a bare string, not the single-element array OID4VP 1.0 §6.2 always requires, no longer silently drops the WHOLE entry.** `CredentialMatcher.parseCredentialSets` only ever accepted a `JsonArray` for one option (`[["mdl"], ["pid_1_8"]]`); a one-element option relayed as a bare string instead (`"options": ["mdl", "photoid", "pid_1_5", "pid_1_8", "pid_mdoc_id"]` rather than `[["mdl"], ["photoid"], ...]`) silently dropped every option, which then dropped the entire `credential_sets` entry - `credentialSets` came back `null`, `satisfiableOptions` was never populated, and `PresentationRequest.exclusiveChoiceGroups` (#353) had nothing to group on. Per-query matching was unaffected (each alternative still matched its own candidate normally), which is what made the live symptom (gdc e2e, nym_auth: three of five single-credential alternatives each individually matched, shown as three independent, freely-checkable claim-selection steps) look like a grouping regression rather than a parsing gap - exactly the pre-#353 "implicit union across mutually-exclusive alternatives" bug for the request #353 was meant to catch. A bare string is now accepted as a one-element option; anything else (a number, an object, `null`) is still dropped, as before. No public API change.
- **The Add Credential catalog showed nym_auth with its old flat green card (`#006400`, no logo) although the issuer had long since published a properly designed one.** Not a stale cache: every refresh re-fetches the same, current document (confirmed live against gdc's nym_auth issuer, 2026-10-29). `CredentialDisplayEntry` (`credential_metadata.display[]`, decoded for the catalog's `CredentialOffer`) never had a field for OID4VCI's `rendering` ("simple" logo or SVG card templates, `sirosfoundation/vc`'s `MetadataRendering`) - unlike `MddlDisplay`/`VctmDisplay`, which already model it for an issued credential's own card. With `ignoreUnknownKeys` on, `rendering` just vanished on decode (no exception, nothing to fall back from), and `buildCredentialOfferFromMetadata` built every offer from the flat `background_color`/`logo` fields alone, so a configuration that moved its design into `rendering` and dropped (or never had) a flat `logo` kept showing the fallback look forever. `CredentialDisplayEntry` now decodes `rendering` (`CredentialDisplayRendering`/`CredentialSimpleRendering`/`CredentialSvgTemplate(Properties)`, field-for-field like `MddlRendering`), and `buildCredentialOfferFromMetadata`'s `logoUri` falls back from the flat `logo` to `rendering.simple.logo` to the first `rendering.svg_templates` entry - the existing `LogoSanitizer`/`SvgRasterizer` pipeline already rasterizes an SVG card template as a logo, so no renderer change was needed. No public API change (`CredentialOffer` itself is unchanged; the new types are additive).

## [0.21.4] - 2026-10-26

Adds the proof-system preference (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/304) so a wallet can be told to prove with Vega or Longfellow when a verifier offers both. Follow-ups from its review are tracked for the next release.

### Added
- **`WalletConfig.zkProofSystemPreference`: the app says which proof system answers a `circuit_zk` request that offers several** (sirosfoundation/siros-sdk-kotlin#304). Until now the wallet took the first offered circuit in catalog order (Longfellow first), so a verifier that offered both Longfellow and Vega could never get Vega. The preference is an ORDERED ALLOW-list of circuit ids / aliases (`urn:circuits:vega:nym_auth:v1`, `urn:circuits:longfellow:nym_auth:v1`) or proof systems (`vega-v1`, `longfellow-libzk-v1`); empty (the default) is today's behaviour. A non-empty list narrows the choice to the systems it names, tried in its order, always INSIDE the set the verifier offered (it never reaches outside it): a system that is not listed is never chosen, and when the verifier offered none of the listed ones the request is refused like any request nothing offered can answer. Blank, repeated or unknown entries are refused when the configuration is built. The chosen proof system and the preference in force are logged (system ids only). `WalletPolicyOptions.proofSystem` (`ZkProofSystemChoice`: Default / Longfellow / Vega) carries it for a host's settings screen; the sample app shows it as "Preferred proof system" in the request policy card (takes effect when the wallet is next created, like the other policy settings).

## [0.21.3] - 2026-10-26

Requires siros-wscd-manager 0.11.0 (CTAP2 setPIN); the Swift SDK takes the same release. Not verified on real hardware. Known follow-ups: https://github.com/sirosfoundation/siros-sdk-kotlin/issues/316; held out: https://github.com/sirosfoundation/siros-sdk-kotlin/pull/312 and https://github.com/sirosfoundation/siros-sdk-kotlin/pull/285.

### Added
- **A fresh security key can be given a PIN: `requestNewPin` ("Choose a PIN") and PIN-failure handling, in the SDK.** Takes siros-wscd-manager 0.11.0 (bindings regenerated from the release's `bindings.zip`, AAR 0.11.0), whose CTAP2 plugin sets the PIN of an authenticator that has none (`clientPin: false`) instead of failing enrollment with `CTAP2_ERR_PIN_NOT_SET`. The SDK answers the new `FfiAuthCallback.requestNewPin(pluginId, minLength)`: it asks the app through `AuthProvider.requestPin(PinRequest)` - `PinRequest.Enter` ("Enter your PIN") or `PinRequest.Choose(minLength, confirm)` - twice, compares the two answers itself (constant time), enforces `minLength` in characters (Unicode code points; the plugin re-checks after normalisation), and wipes every buffer it does not hand on. `AuthProvider` gains the overload `requestPin(PinRequest)`. It has a Kotlin default body, but the SDK is compiled without JVM default methods, so on the JVM it is an ABSTRACT method (the API dump shows it): an `AuthProvider` implementation compiled against an earlier SDK must be RECOMPILED (it fails with `AbstractMethodError` otherwise). Source-compatible: a Kotlin implementation that is recompiled keeps working for keys that have a PIN (the default answers ENTER through `requestPin(pluginId)`) and refuses CHOOSE, which ends the enrollment as a cancelled authentication rather than guessing a PIN. SDK compatibility with older compiled apps is deliberately not kept; both sides change together. A `FfiWscdException.Pin` from the plugin is handled in one place (`PinPrompter`, used by every `UniFFISigner` call that can ask for a PIN): a PIN the user can fix (too short, too long, not accepted, wrong) is asked for again with a short localised notice (`PinRequest.notice`), at most 3 tries of the operation in all (a wrong PIN costs a retry on the key itself) and at most 3 choose-and-confirm rounds per prompt; a blocked key (`WscdPinFailure.KEY_BLOCKED`), a key that needs replugging (`REPLUG_REQUIRED`), an unexpected "no PIN set" (`INTERNAL`) and exhausted tries (`TOO_MANY_ATTEMPTS`) end the operation with `WscdPinException`, whose `failure.messageRes` is the localised text (en, sv, fi, pt, el). The SCA sign (`signWithFactors`) goes through the same handling, with the PIN prompt state of its own session. A PIN typed ahead of a ceremony (`TypedAheadPin`) answers the FIRST request only and is then gone, so a PIN the key refused is never sent twice. The onboarding gate of #297 stays on issuance only: enrolment (`registerLifecycle` / `activateLifecycle`) never consults `isWscdOnboarded()`, so it reaches the PIN request, while issuance with a token that is not onboarded still fails before any PIN prompt (tests for both). Not verified on real hardware. The sample app shows the SDK's requests ("Choose a PIN", "Confirm the PIN", the SDK's notice) and nothing more.

## [0.21.2] - 2026-10-26

Not in this release: the Android Keystore instance-key evidence for the WIA (draft, https://github.com/sirosfoundation/siros-sdk-kotlin/pull/312, five review findings still to fix) and the WMP child-flow answers (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/285).

New runtime dependencies in `:sdk:credentials`: `com.caverock:androidsvg-aar:1.4` (SVG logo rendering, behind `SvgActiveContentGuard`) and `androidx.exifinterface:exifinterface:1.3.7` (EXIF orientation baked into re-encoded raster logos). Test-only: okhttp-tls, mockwebserver, Robolectric 4.14.1.

### Added
- **`WalletConfig.wscdPluginClaims`: the wallet can name each keystore's WSCD plugin type in the key attestation request.** A map from a keystore id registered in `availableKeystores` to a claimed plugin name (for example `"softkey" to "soft"`); when set, `security_properties.plugin` is sent to `POST /wallet-provider/key-attestation/generate` ONLY for the keystore that generated and holds those keys (the issuance's resolved keystore, located by identity in the registry): a keystore with no entry, or one not registered in `availableKeystores`, sends nothing and never another keystore's claim; with no keystore properties the member is sent alone. It is a claim only: the wallet provider backend records it as unverified evidence and owns every assurance decision, so the wallet never overrides a `key_storage` / `user_authentication` tier or the plugin tier its selection policy assumes. Off by default (nothing is sent); every key must be a registered keystore id and every value 1-64 characters of `[a-z0-9_-]` (anything else is refused when the configuration is built). This replaces the earlier test-only tier override proposal (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/306, https://github.com/sirosfoundation/siros-sdk-kotlin/pull/309).

- **`LogoSanitizer` and `LogoFetcher`: display logos given as `data:` URIs
  or https URLs are loaded safely** (sirosfoundation/siros-sdk-kotlin#300).
  `LogoSanitizer.sanitize(uri)` / `sanitizeBytes(bytes, contentType)` return
  `LogoResult.Accepted(DisplayLogo.Remote | DisplayLogo.Image)` or a typed
  `LogoRejection`, and fail closed. `LogoFetcher.load(url)` fetches an https
  logo and yields `LogoLoad.Loaded` (a clean PNG), `Rejected` (permanent) or
  `Transient` (network, timeout, 5xx: never remembered). `DisplayLogo.Remote`
  is only a validated URL, not sanitized content: load it with
  `LogoFetcher.load` and render only the `Loaded` PNG, never via your own
  image loader.
  - `data:` URIs: strict RFC 2397, base64 only, png/jpeg/webp/gif/svg+xml,
    256 KiB decoded. Rasters are decoded by `BitmapFactory` (max 2048 px per
    edge, sniffed type must match), EXIF orientation is applied, and they are
    re-encoded to PNG, dropping metadata
    and trailing payloads.
  - SVG is never handed on as XML. A pull-parser guard refuses (nothing is
    rewritten): script, foreignObject, `image` (embedded rasters too), `use`,
    `a`, animation, nested `svg`, `clipPath`/`mask`/`pattern`/`filter`/
    `marker`/`symbol`/`textPath` and `clip-path`/`mask`/`filter` attributes
    (a clipPath applied to many elements ran AndroidSVG for over a minute),
    event handlers, any `href`/`xlink:href`/`src` (gradient inheritance chains made AndroidSVG recurse until StackOverflowError; a StackOverflowError is now also caught and turned into a rejection), non-local `url()`, `@import`,
    `@font-face`, DOCTYPE and entities, CDATA, comments and backslash escapes
    in CSS (a `<style>` element's whole text is validated once), plus more than 500 elements, depth 24,
    32 gradients, 64 stops or 32 KiB of CSS in total (all `<style>` text and
    style attributes together). What passes is rasterized by
    AndroidSVG (no script engine) to PNG.
  - `LogoFetcher`: https only and no userinfo on the request and on every
    redirect hop, no http/https redirects, body read through a streaming
    256 KiB cap (requests send `Accept-Encoding: identity`; any
    Content-Encoding in a response is refused unread), a validated wall-clock timeout (default 10 s, max 60 s),
    non-https URIs refused before the sanitizer runs, one shared in-flight request per URL that is cancelled when every waiter
    is (the socket is aborted at once), and content routing by Content-Type with an `<svg` sniff as fallback
    (raster magic numbers first, SVG only with an XML-looking prefix; the guard
    applies either way). SVG bytes go to AndroidSVG unchanged, so the guard and
    the renderer read the same document in any encoding.
  - The sample app draws only SDK-produced PNGs (including remote logos, no
    longer fetched by Coil), and shows the issuer initial while loading, on
    rejection and on any failed load.
- **`UnsupportedSchemaVersionException`** (`errorCode` `unsupported_schema_version`; `kind`
  `STATE_VERSION`, `EVENT_VERSION` or `EVENT_TYPE`). `JweKeystore.exportEncryptedContainer()`
  throws it, before building or storing anything, when the unlocked container has an
  `S.schemaVersion` other than 3 or 4 (absent counts as 1; 1 and 2 are not migrated here), an event
  whose `schemaVersion` is not an integer from 1 to 4, or an event type the implemented versions do
  not define (the ten types are the nine of wallet-frontend plus `set_extension`, accepted stamped 3 or 4).
  Reading is unaffected, so credentials stay usable. `SirosWallet` reports it as its own
  `onFlowError("sync", ...)` and neither stores nor uploads the container, so the backend copy is intact.
  Previously such a container was silently rewritten as version 3.


- **`zkp_req` over the redirect transport (QR / same-device, `direct_post.jwt`).** The engine
  session now matches, proves and answers `zkp_req` requests: the verifier's `client_metadata`
  (new optional field of `match_request` and `sign_request` params) reaches the matcher, and the
  proof is bound to the redirect OpenID4VPHandover over `[client id, nonce, JWK thumbprint,
  response_uri]`. A missing thumbprint, response_uri, trust result or consent handler, an
  untrusted verifier, a mismatched audience or `transaction_data` is refused and the flow
  cancelled. The answering core is shared with the DC API path (`answerCircuitZkQueries`).
  A refusal at the sign step is answered with `sign_response` `error_code` SIGN_REFUSED
  (`WalletEngineSession.sendSignRefusal`, wmp spec 3.2.6): the engine ends signing at once and
  tells the verifier `access_denied` with no description.
  zkp_req presentations run one at a time (a consumed copy is never presented twice), and a flow, connection or session that ends while the user is asked proves nothing.
  The PDP's verifier ids are mapped in ONE place (`AuthZENSource`) for every trust path: `semantic` (must carry `semantic_id:`)
  verbatim, `x509_san_dns` (go-trust returns the bare A-label) as `x509_san_dns:<dns>`; any other type is never used.
  A `zkp_req` request the wallet cannot answer is refused with its own stable, content-free code (logged) and a reason the user may
  be shown: `disabled`, `no-circuit`, `no-credential`, `predicate-unsatisfied`, `no-verifier-id` (checked at match time from the
  flow's trust result), and the generic ones for an unreadable, mixed or unsupported request.
  The engine's own trust decision (`verifier_trust_evaluated` progress) is ingested; a request is
  answered only for the signed client-id schemes (x509_san_dns, x509_san_uri, x509_hash); what is
  proved is the store's current credential, and a cancelled or ended flow stops a pending signing.
  The circuit catalog's `proofSystem` field is the identity offered to verifiers
  (`ZkCircuitDescriptor.proofSystem`); entries without it are not offered for `zkp_req`.
- **Holder-generated pseudonym commitment (`org.siros.psc`) in the OpenID4VCI
  proof JWT** (tracking issue https://github.com/SUNET/vc/issues/823). When the
  engine's `generate_proof` sign request (legacy engine and WMP sign sub-flow)
  carries `holder_commitments: ["psc"]` with `credential_type` and
  `credential_issuer`, the wallet adds the claim `org.siros.psc` =
  base64url-without-padding of the 32-byte `psc` to the `jwt` proof payload
  before signing. The issuer string is used verbatim (a trailing slash is a
  different commitment). Fail-closed: an unknown commitment name, a missing
  type/issuer, a keystore that is not a `HolderWitnessSource`, an
  attestation-type proof, or a value that is not 32 bytes fails the flow instead
  of sending a proof without the claim, and still runs `onWscdOperationEnd`. The
  commitment is `HolderWitnessSource.privateSeedCommitment(type, issuer)` (seed v2). The value is never logged. New:
  `KeystoreManager.generateProof(..., extraClaims)`
  (non-empty claims refused by a conformer that cannot place them),
  `SignRequestParams`/`SignSubFlowParams` members.
- Holder commitment consistency: the issuer string a commitment was derived for
  is stored with the issued credentials (also when issuer display metadata could
  not be fetched), and a fresh registration unlocks the other keystores from the
  exported container instead of independent empty ones, so every keystore derives
  the same `psc` before and after login.
- **`PSC_CONFLICT` as a typed error.** The issuer's refusal of a different
  pseudonym commitment (before anything is issued, so nothing to roll back) is
  delivered as `WalletEventListener.onPseudonymCommitmentConflict`
  (`PseudonymCommitmentConflictException`, `errorCode = "psc_conflict"`,
  `userMessageRes` = `siros_psc_conflict`, added in default/sv/fi/el/pt; the
  translations are unreviewed). The default implementation forwards the issuer's
  text to `onFlowError`.
- **User consent for `circuit_zk` presentations.** One `PresentationConsentHandler`
  (a sibling of `TransactionConsentHandler`, not coupled to `transactionDataEnabled`;
  wallet-level `SirosWallet.presentationConsentHandler`, per request through a new
  `presentationConsentHandler` parameter of `handleDCAPIRequest` and `handleDCAPIRequestWithPresentationConsent`)
  is asked once for ALL queries of a request, before anything is signed or proved and before
  the issuer-delivered secret seed is fetched. `handleCircuitZkDcApi` now runs in two phases:
  phase 1 (validation, trust, the user's pick, local age check, verifier id, consent items)
  touches no secret; phase 2 (seed, sign, prove) runs only after consent. A decline, a handler
  that throws, the SDK-side two-minute time limit and a cancelled activity are all a decline
  (`DCAPIRefusalReason.USER_DECLINED`) with zero seed, signer and prover calls; with no handler
  the request is refused (`DCAPIRefusalReason.CONSENT_UNAVAILABLE`, answered `access_denied`).
  The model (`PresentationConsentRequest`, `ConsentVerifier`, `CredentialRef`, `ConsentEntry`,
  `ConsentItem.{Claim,Predicate,Pseudonym,LegacyPseudonym}`, `AgeForm`, built by
  `ConsentRequests.build`) says what the verifier will receive and never carries a claim value,
  seed, proof or pseudonym value; the age range is precomputed (born between / at least / at most).
  `PresentationConsentText` is the SDK-owned wording (default, sv, fi, el, pt), parameterised per
  item; the trust framework and `verifier_id_type` are in the model but never in the text. The DC
  API activity shows it in a plain dialog after the OS picker. Cross-SDK vectors:
  `spec/circuit-zk-consent-vectors.json` (generator `tools/gen_circuit_zk_consent_vectors.py`).
  The sample app renders the same model in Compose (`PresentationConsentDialog`).
  Predicates are not about `birth_date` alone: the `circuit_zk` function set is open-ended, so the consent item
  is a generic `ConsentItem.Predicate` (function, claim with the credential's OWN display label, comparisons
  `eq ne lt le gt ge in`, operands; what the verifier learns, never the value) and functions are declared as data
  (`PredicateFunctions`, `WalletConfig.circuitZkPredicateFunctions`, default `age_check`, which keeps the approved
  "born between / at least / at most" wording). Generic wording per comparison (default, sv, fi, el, pt) says
  "{claim} is at least {value}" and that the actual value is not shared. A function that is not declared is refused
  before consent (the wallet cannot describe it). The local pre-check is driven by the same declarations (dates,
  numbers, strings, bools; a claim path or format the reader cannot judge is skipped, not guessed), and the
  cross-query rule is generalised: per credential and claim path, predicates are intersected across queries and a
  function's declared minimum selectivity is enforced (`age_check`: 365 days); functions that declare none have
  no merge rule. `intermediary_risk` is read from the PDP's `context.intermediary_risk` (boolean, optional) and is
  PROVISIONAL until go-trust defines it.
  A DATE-typed claim has its own operator sentences ("is on or after {date}", "is after", "is on or before",
  "is before", "is on", "is not on", "is one of the dates: ..."; `siros_consent_predicate_date_*`), numbers and strings
  keep the generic wording, and the age wording of `age_check` still wins. Vectors: `date_compare` cases.
  The consent wording (all five locales) was approved by leifj on 2026-10-20.
  Predicate functions are ONE declaration (`PredicateFunction`): it drives consent, the local pre-check, the
  cross-query merge rule AND the validator's per-function rules (`PredicateFunction.validatorRules()`, rule ids
  `<function-id-with-dashes>-count|no-bounds|bad-date|bad-operand|bad-claim|le-before-ge|span-short`; `age_check`
  keeps its rulebook ids). `RulebookCircuitZkValidator`/`CircuitZkRuleSet.rulebookV03(predicates=...)` and the
  wallet's default validator take the declared functions. The presenter's handler for a predicate is the generic
  `PredicateFunctionHandler(declaration)` (`holds` is `PredicateFunctions.holdsFor` over an mdoc claim reader);
  `AgeCheckFunctionHandler` and `DeclaredPredicateHandler` are gone, and the handler registry keeps only hook-style
  functions (`HOOK_CIRCUIT_ZK_HANDLERS`: the pseudonym, the legacy disclosure). `FakeCircuitZkProver.optIn(predicates)`.
  Known follow-up (not filed): the approved year strings use `%d` with words, so fi/el (and sv/pt as needed)
  need proper plural resources.
- **`CatalogCircuitZkProver`: the real `circuit_zk` prover, and the wallet's
  default.** `WalletConfig.circuitZkProver = null` now means the catalog prover
  (it was "refuse every request"); `FakeCircuitZkProver` stays an explicit
  opt-in (`WalletPolicyOptions.fakeProver`) for tests and development. The
  prover fetches the chosen circuit's catalog descriptor (it must be published,
  `active` and not deprecated) and dispatches to the `CircuitZkSystemAdapter`
  registered for its (`system`, `systemVersion`) in a `CircuitZkSystemRegistry`;
  a system or version nobody claims is refused, never routed to a default or to
  the fake. Two adapters ship. `NymAuthCircuitZkAdapter`: the `nymauth-*` mdoc
  circuits (`pseudonym-v1-sha256` with `known-offender-matching-ssc`, `age_check`);
  everything that can be done in Kotlin is real (descriptor checks, hash-verified
  and decompressed-hash-verified artifact, residency, device-key signing of the
  challenge through `ZkWitnessSigner`, issuer key, T/E/C, verifier input,
  pseudonym cross-check against `NymPseudonym`), and the witness construction
  and proof run behind one seam, `NymAuthNativeProver`
  (`WalletConfig.circuitZkNativeProver`): until a native binding implements it
  this adapter refuses. `LegacyZkCircuitZkAdapter`: Longfellow (`longfellow`
  6-8) and Vega-mc (`vega-mc` 12) through the existing `ZkMdocPresentation`, so
  the real proof systems, their shared `ZkProverResidency` and `VegaProofCache`.
- **Catalog refresh: a retired circuit is expunged as soon as the SDK sees it.**
  `ZkCircuitCatalogRefresher` (started by the wallet while `circuit_zk` is on: at
  start, every six hours and when a network becomes available; background,
  fail-soft, no UI) fetches the manifest and makes the cache match it. A circuit
  the manifest does not list as published, `active` and not deprecated, or no
  longer lists at all (a complete manifest, `next` absent), loses its cached
  descriptor and its cached artifact (unless an active circuit uses the same
  artifact hash) and its resident prover memory (`ZkProverResidency.releaseCircuit`,
  Vega's proof cache). A partial page (`next` set) retires only what it lists as
  not active. A cached descriptor of an active circuit is replaced by the
  manifest's. A proving-path fetch that sees a retired descriptor expunges it
  too. Offline (no manifest) nothing changes: cached circuits stay usable until a
  refresh reaches the catalog, with no age limit. Also: artifacts are fetched
  against the catalog's declared size (absent or over the ceiling is refused),
  catalog bodies and artifacts are read with a hard limit, the zstd frame's size
  must equal the catalog's `uncompressed.size`, and an `OutOfMemoryError` or a
  missing native library in a prover is a refusal, not a crash. The proof time is
  the device clock and is not bounded by the wallet (the verifier enforces its
  tolerance on `proof_time`); a sanity window or trusted time is deferred. An empty
  `verifier_id` is refused, and the derived `private_seed` is zeroed after a
  presentation.
- **The nymauth native seam's errors are typed.** `NymAuthNativeException`
  (`NymAuthNativeErrorKind`, a coarse `NymAuthRefusal`, no message of the binding) is a
  superset of the Vega (`InvalidInput`, `InvalidShapes`, `UnknownCircuit`, `Refused{code}`,
  `ProverFailed`, `ProofInvalid`, `Mismatch`, `Internal`) and Longfellow (`InvalidInput`,
  `Circuit`, `UnsupportedCircuit`, `Credential`, `Unsatisfied`, `Prover`, `Verification`)
  error types (`NymAuthNativeException.vega(..)` / `.longfellow(..)`). The adapter refuses on
  each, with an internal reason and a log line that names only the kind and the circuit id; the
  verifier still gets the bare `access_denied`. `UnknownCircuit` / `UnsupportedCircuit` mean "this
  app version does not support this circuit build": a distinct reason
  (`CIRCUIT_UNSUPPORTED_BY_APP`), the resident circuit is dropped, and
  `NymAuthCircuitZkAdapter.onUnsupportedCircuit` / `unsupportedCircuits` let a wallet say "update the app".
- **The nymauth native prover is real: `UniffiNymAuthNativeProver`.** It drives the UniFFI bindings of `zk-cred-vega`
  (`nymauthVegaLoadKeys` then `nymauthVegaProve`; system `vega-nymauth`) and `zk-cred-longfellow`
  (`nymauthInitializeProver` then `nymauthProve`; system `longfellow-nymauth`, params `block_enc_hash`, `block_enc_sig`,
  `hash_circuit_id`, `sig_circuit_id` from the catalog descriptor), keeps ONE built circuit resident (keyed by system,
  circuit id and artifact hash; dropped on memory pressure, on a retired circuit, or when another circuit is loaded), and
  cross-checks the binding's own challenge-digest derivation against the digest the device key signed. It is the default
  for `WalletConfig.circuitZkNativeProver = null`; a build whose libraries lack the nymauth entry points refuses instead of
  crashing. A `CatalogCircuitZkCircuitSource` keeps the `circuit_zk` circuit table in step with the catalog, and the sample
  app uses it (and the real prover) unless the request policy's fake-prover switch is on. The libraries are PR builds until
  released: pins, versions (`zk-cred-vega` 0.0.6, `zk-cred-longfellow` 0.1.2), the vendored bindings and the local
  override (`-PsirosNativeRepo=<dir>`, `tools/build-native-aars.sh`) are in docs/NATIVE_DEV.md.
- **`sign_client_auth`: a DPoP proof that was asked for and could not be made is no longer answered with a bare key id.**
  `buildClientAuth` named the key first and then logged and swallowed any exception from `generateDPoPProof`, so the engine
  saw a key id with no proof and failed the token exchange with the misleading "client returned no DPoP proof". Now, when
  `htm`/`htu` are set and no proof results, the reply carries no key id (the engine then falls back to its own key or
  reports a real reason) and a warn line names the reason (`keystore_locked`, or the exception class and a short message):
  `sign_client_auth for flow <id>: a DPoP proof was asked for ... (reason=...); answering WITHOUT a key id`. The DPoP key
  is, and stays, the instance key of the default keystore (the WIA's `cnf` key), not the keystore resolved for
  credential key proofs.
- **New permission: `android.permission.ACCESS_NETWORK_STATE`** (normal, install-time), declared in `sdk/wallet`'s manifest and merged
  into the host: the circuit catalog refresh also runs when a network becomes available.
- **The nymauth adapter runs the validator's rule set (CIRCUIT-6).** The adapter refuses every plan the wallet's
  `RulebookCircuitZkValidator` refuses (restricted to `known-offender-matching-ssc`: an age span under 365 days, `le`
  before `ge`, a `verifier_context`, the reserved meta members, ...) on top of its own shape checks; a vector-driven
  test over `spec/circuit-zk-validator-vectors.json` asserts both directions for every plan the circuit could prove.
  The validator and its vectors are unchanged.
- **`private_seed` is per issuer (privatedata-spec 2.7, label `org.siros.private_seed/v2`).**
  `private_seed = HKDF-SHA256(mainKey, salt = "", info = label || lp(credentialType) || lp(issuer))[:16]`,
  `psc = SHA-256(private_seed)`, `lp(x)` = 2-byte big-endian length then the UTF-8 bytes; an empty field or one over
  65535 bytes is refused (no seed). The issuer is the Credential Issuer Identifier exactly as the credential stores
  it (`credentialIssuerIdentifier`, no normalisation: a trailing slash is another psc), so different issuers see
  different psc values for one person. `HolderWitnessSource.privateSeedCommitment(credentialType, issuer)`,
  `CircuitZkWitnessProvider.witness/privateSeedMatches` and `CircuitZkFunctionHandler.commitmentCheck` take the
  issuer, `CircuitZkPresenter.Request.issuer` carries it (null refuses a function that needs the device seed) and
  `handleCircuitZkDcApi` passes the stored identifier. The spec's `derived-secrets.json` is vendored verbatim
  (privatedata-spec `1b796d2`): all 11 vectors, the 4 refused inputs and the 5 must-differ pairs reproduce. The
  v1 label was never released; `spec/private-seed-vectors.*` and its generator are removed.
- **PROPOSAL: `zk-claim-disclosure-v1`, a `circuit_zk` function for the legacy
  proof systems** (`CircuitZkLegacyDisclosure`; the id is one constant, the
  rulebook owners decide the name). Params `claims`, `systems` (the verifier's
  `zk_system_type` specs), optional `pseudonym` (+ `verifier_context`). Result:
  `true`, or the proof system's legacy 32-byte pseudonym (not the rulebook's;
  a system that returns none is refused). `proof` is the ZK `DeviceResponse`
  the `mso_mdoc_zk` path builds. `age_check` and `pseudonym-v1-sha256` stay
  nymauth-only. The default validator accepts it
  (`CircuitZkRuleSet.withFunction`); `SirosWallet.circuitZkCircuitsOf(manifest)`
  builds a circuit table in which legacy catalog entries are offered for it.
- **Issuance start is visible at once.** `startIssuance` and
  `startIssuanceByOffer` now publish `WalletState.FlowActive` synchronously,
  before any network work, with `flowType = "issuance"`, a placeholder
  `flowId` (`FlowActive.PENDING_FLOW_ID`, `FlowActive.isPending`) and a
  client-side `status` that steps through `initializing`, `connecting_engine`,
  `establishing_session`, `checking_entitlement`, `preparing_issuance` and
  `starting_flow` (`FlowActive.STEP_*`) until the engine's own progress events
  take over. Previously the wallet stayed `Ready` for about five seconds on a
  mobile network (engine reconnect, entitlement check, metadata fetches), so
  hosts showed no feedback after the user chose a credential type. A start that
  fails (engine unreachable, entitlement refusal) returns the wallet to
  `Ready` and throws, as before; `cancelCurrentFlow()` during the start resets
  at once, sends nothing to the engine and stops the suspended start from
  reaching it later. The flow type now stays `"issuance"` across the first
  engine progress event for flows begun this way.
- Sample app: label for the new `initializing` step (en, sv, fi, el, pt); a
  user-cancelled start is no longer reported as an error.

### Changed
- **`WscdKeystoreAdapter` answers a Credential Auxiliary Data v0.1 `to_issuer` request.** It overrides `generateProofWithJsonClaims`, so a WSCD-backed wallet signs the `auxiliary_data` claim (an array) into every key proof instead of refusing. The JSON-to-claim conversion is shared with `JweKeystore` (`ProofClaims`), so a claim is converted identically whichever keystore signs it, and both serialise the JWT through Nimbus (including its escaping of U+2028 / U+2029), so the signed `auxiliary_data` member is byte-identical (tested with escape-sensitive strings; the WSCD adapter's whole JWS segment encoding now goes through Nimbus too). Fail closed, before any key is generated or used: a JSON null, a non-integer number, nesting deeper than 8 levels, or a claim named like one the keystore sets itself (`aud`, `iat`, `nonce`, `iss`, `exp`, `jti`, `nbf`, `sub`) is refused. This also applies to the software keystore's JSON claims. The software keystore converts (and refuses) the claims before registering any key, so a rejected request leaves no key behind.
- **Auxiliary data now goes through an adapter seam (`AuxiliaryDataShape`), with two adapters.** The wire shape of "secrets to the wallet, commitments to
  the issuer" is isolated behind one interface working on a normalised model (`SecretDelivery(path, alg, bytes)`, `HolderCommitment(path, alg, required,
  commitment)`); the adapter is chosen by what the issuer ADVERTISES for the configuration (`AuxiliaryDataShapes.select`), never sniffed from a response:
  a configuration that advertises two shapes, or a malformed advertisement, is not offered, and a secret in a shape that was not advertised is refused
  instead of being stored uninterpreted. `LegacyOrgSirosShape` is today's behaviour unchanged (privatedata-spec 5A: `org.siros.secret_seed`, claim
  `org.siros.psc`), with the existing tests passing as they were. `AuxiliaryDataV01` is Credential Auxiliary Data v0.1 (nym_auth rulebook PR 12): advertisement
  `auxiliary_data_supported.{to_wallet,to_issuer}` (new raw field `CredentialConfiguration.auxiliaryDataSupported`), response `credential_metadata.auxiliary_data[]`
  with a 16-byte base64url opening checked as `SHA-256(opening) ==` the claim at `path` of every credential (SD-JWT top-level claim, mdoc `[namespace, element]`
  bstr), the delivery must equal the advertised `to_wallet` slots exactly, the member is stripped before display, and the holder commitment is the signed
  `auxiliary_data` proof claim, identical in every proof (`placeInProof`). Tested with the spec vector (opening `8f3b2c9e41d07a65b1e2f4c3d9a08176` ->
  `JhQM6yeuK84BoGVVSxbLL9HjjeiBERnWHEZSIIMqwd0`). New `KeystoreManager.generateProofWithJsonClaims` signs a claim of any JSON type (an array) into the proof JWT;
  a keystore that cannot place it throws. Engine wire (go-wallet-backend pull 480, go-wmp pull 39): the `generate_proof` sign request param
  `auxiliary_data_to_issuer` (the issuer's advertised `to_issuer` entries verbatim, new field on `SignRequestParams` and the WMP params) is answered with ONE
  `auxiliary_data` claim (`{type, alg, path, commitment}`, derived once for the request's `credential_issuer`/`credential_type`, falling back to the offer's)
  signed into every key proof; a `required` entry the wallet cannot answer refuses the proof, and the request is refused if it also names the legacy
  `holder_commitments`. The flow error `AUXILIARY_DATA_CONFLICT` (`details.error == "auxiliary_data_conflict"`) is delivered once through the new
  `WalletEventListener.onAuxiliaryDataConflict(flowId, AuxiliaryDataConflictException)` (never retryable, localised sentence, default forwards to `onFlowError`) After issuance the wallet checks that the claim at each `to_issuer` path of every credential holds the commitment it sent (a required claim that is absent or different refuses the whole response; `HOLDER_COMMITMENT_MISSING`), a v0.1 secret in a shape other than the advertised one is refused, an explicitly empty `to_wallet`/`to_issuer` array is a malformed advertisement, and the WMP completion path uses the offer's configuration id to find the adapter. An optional commitment claim that is present but malformed, ambiguous or different is refused (only an absent one is skipped); `required` must be a JSON boolean; `credential_metadata.auxiliary_data` in public issuer metadata makes the configuration malformed; the seed source selects the `ssc` slot's opening among several delivered; JSON numbers outside Long keep their exact decimal in a signed claim; recorded holder commitments are zeroed on cancel and at session end. Unrecognised `to_wallet` / optional `to_issuer` entries (and unrecognised delivered entries) are ignored per the spec while an unrecognised REQUIRED `to_issuer` entry makes the configuration unusable; an unsupported `_sd_alg` is an invalid claim, not an absent one; and `startIssuanceByOffer` resolves the configuration's auxiliary selection at issuance start so an independently built offer is read with the advertised adapter. An empty `auxiliary_data_supported` object is a malformed advertisement, and an advertisement whose entries are all unrecognised keeps the v0.1 shape (a response carrying only such ignored entries is accepted; a recognised secret nobody advertised, or one in another shape, is refused). Mandatory members are validated before an entry is ignored: a missing or non-string `type`, or a `hash_commitment` without a string `alg` or a valid `path`, is malformed (advertisement: not offered; delivery: the response is refused and nothing stored); only a well-formed entry of an unrecognised type is an extension. `SecretSeedDelivery.stripped()` / `mergeDisplay()` now strip every supported shape's secret member (so v0.1 `auxiliary_data` openings never reach display metadata), and `startIssuanceByOffer` aborts when the current advertisement is malformed instead of starting and reading the response with the legacy adapter. Review round 5: a cancelled issuance start's late metadata lookup no longer overwrites or removes the retry's adapter selection (the epoch is rechecked first); an `opening`/`commitment` on ANY advertised `hash_commitment` is malformed even when the algorithm is unsupported; a deferred response whose `auxiliary_data` has only unrecognised entries is accepted like a non-deferred one; and the commitment claim is read per format at receipt (SD-JWT: unpadded base64url text of 32 bytes; mdoc: a byte string of 32 bytes): any other representation (padded or standard-alphabet base64, hex, an mdoc text string, a short byte string) refuses the credential with a typed refusal naming the claim path and the shape found (type and length only, never the value). Encoding (vc pull 850 now publishes `encoding` per entry in `auxiliary_data_supported`; delivered entries do not carry it): the advertised value (`base64url` unpadded, `base64` padded, `hex` lower-case) is kept with the recorded selection and used to read the claim at receipt, for SD-JWT (text) and mdoc (a text string; an ABSENT encoding means the claim is a byte string). An unknown or non-string value, an absent value on an SD-JWT configuration (it cannot be issued without one), or an encoding on a format that is neither, makes the configuration not offered; a claim that does not match what was advertised is refused with the typed `COMMITMENT_UNREADABLE` naming the path and shape. The raw-offer/QR start keeps the adapter selection local until its own epoch check passes; an `auxiliary_data` member of only ignored extensions falls through to the legacy seed lookup. The proof entry carries exactly `type`, `alg`, `path`, `commitment` (never `encoding`, `required` or `opening`). An `invalid_proof` whose description starts `auxiliary_data: ` is a typed, non-retryable `AuxiliaryDataRefusedException` (fixed reason set, `WalletEventListener.onAuxiliaryDataRefused`, localised), never the issuer's free text. Final review pass: a raw/QR offer whose CURRENT advertisement is malformed is refused after the epoch check (never started, any stale selection cleared); an OPTIONAL `to_issuer` entry the wallet cannot honour (unknown encoding string, absent encoding outside mdoc, an unreadable path) is omitted (spec 4.1) while the same in `to_wallet` or a required `to_issuer` makes the configuration unusable; a recognised slot's path must be one the receipt reader handles (SD-JWT: one segment, mdoc: exactly two); a recognised response entry carrying `encoding` or `commitment` is malformed; the sample app shows `AuxiliaryDataConflictException` / `AuxiliaryDataRefusedException` as a localised non-retryable message with no Retry.

### Fixed
- **No PIN dialog for a WSCD token nobody has onboarded** (https://github.com/sirosfoundation/siros-sdk-kotlin/issues/296, https://github.com/sirosfoundation/siros-sdk-kotlin/pull/297). A PID (`iso_18045_high`) issuance with no FIDO2 token onboarded showed a PIN dialog, because `WscdSelectionPolicy` decided from the static tier table only. Issuance now checks WSCD onboarding status before any PIN request: new `Signer.isWscdOnboarded()` / `KeystoreManager.isWscdOnboarded()` (no prompt, default `true`; `UniFFISigner` answers from the wscd-manager's key list for the token-backed plugin), statically eligible plugins that are not onboarded are withheld from the selection policy (it falls over to another onboarded eligible plugin), and when eligible plugins exist but none is onboarded the new `NoOnboardedWscdException` is thrown before any key is generated. Enrolment (`registerLifecycle`) is not gated: it is what onboards the first key. The earlier physical-presence check was dropped.
- **YubiKey NFC enrollment: reader mode stays armed, failures are visible, and the error is short.** `NfcCtap2Transport.connect()` disabled reader mode and gave up after the FIRST tag that failed (tag moved away during the SELECT, an ISO-DEP error), logging nothing; the next presentation of the key then went to Android's own tag dispatcher (the YubiKey OTP "Web link" prompt), and the composite transport, which reduced each branch to a boolean, kept waiting on USB for its full 30 s before failing. Now reader mode is armed once and stays armed for the whole wait: a failed tap is logged (exception type and short reason, never APDU bytes), the tag is closed and the NEXT presentation is handled here too; reader mode is disarmed only on timeout or cancellation (a connected session keeps it until `disconnect()`). Disarming never throws on a destroyed or paused activity (`IllegalStateException` is caught). `CompositeCtap2Transport` keeps each branch's failure and, when both give up, throws `Ctap2TransportException.TransportsUnavailable` naming each branch's short reason; one absent branch never ends the other. At the uniffi callback boundary `Ctap2TransportBridge` maps any transport failure to `FfiWscdException.Callback` with a short message (`transport not available`, `key moved away (tag lost)`, `timed out waiting for the key`, ...) instead of letting uniffi embed the whole Kotlin stack trace in an `UnexpectedUniFFICallbackError`; the cause is logged separately. New seams `NfcReader` / `NfcTagHandle` (the real one wraps `NfcAdapter` / `IsoDep`); `CompositeCtap2Transport` now takes `Ctap2TransportProvider` branches. The cause of the first tag failure on the Pixel is not known yet: the new log line records it on the next attempt.

### Fixed
- **A flow whose engine connection is lost or replaced is ended instead of leaving a spinner.** The engine keeps a flow only for the life of
  its session: when it closed the socket (read timeout) and the wallet reconnected, the consent screen stayed up, a later Decline went to the
  new session ("action for unknown flow"), nothing came back, and the app sat on "selecting credentials" until the user cancelled.
  The wallet now ends such a flow locally when the engine session goes `RECONNECTING`, `FAILED` or `REAUTH_REQUIRED`, or its socket is
  replaced: `WalletEventListener.onFlowError` is called once with a "connection lost, start it again" message, a credential selection still
  waiting on the app is cancelled (so `onCredentialSelectionRequired` unwinds and the consent UI can dismiss), the per-flow state (match
  results, pending zkp_req signing, issuance preparation, blind-issuance keys via their existing drop) is dropped and the wallet returns to
  Ready. An answer that reaches the wallet afterwards (an app that ignores the cancellation, a Decline tapped later) is not sent: it would
  reach a session that does not know the flow. Flows started on the new connection are not affected. The engine's own answer to an action for a flow it does not
  know, `flow_error` with code `UNKNOWN_FLOW`, ends a flow the wallet believes live the same way (and a frame for an already ended or never
  known flow is ignored: it neither tells the app twice nor resets a newer flow); any other `flow_error` now also cancels a selection still
  waiting on the app. Unrecognised error codes decode as before. The sample app clears its pending consent when the SDK cancels the wait.

## [0.21.1] - 2026-10-23

Patch release on 0.21.0: review follow-ups to the engine-blind encryption contract (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/293) and a consent-step change for ZK pseudonym/age proofs (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/292). Not included: https://github.com/sirosfoundation/siros-sdk-kotlin/pull/294, https://github.com/sirosfoundation/siros-sdk-kotlin/pull/298 and https://github.com/sirosfoundation/siros-sdk-kotlin/pull/285 (still open).

### Changed
- **Engine-blind encryption review follow-ups (wallet-frontend review of the contract, points 3, 5, 6, 8, 9).** BEHAVIOUR CHANGES:
  - For `direct_post.jwt` the mdoc session-transcript thumbprint is computed from `response_encryption.jwk`, the key the response is
    encrypted to (one source). An engine-supplied `verifier_jwk_thumbprint` that differs is REFUSED (an error `sign_response` on
    the legacy path, `handover-thumbprint` on the `zkp_req` redirect path), never preferred. Plain modes keep the engine's value.
  - A PLAINTEXT `flow_complete` (no `credential_response_encrypted`) that carries credentials is an ERROR when a response-encryption
    key was held for the flow, on both transports (`DeliveredMetadataRefusal.PLAIN_RESPONSE`): nothing is stored, the issuer is sent
    `credential_failure`, the listener is told. A flow that offered no key is unaffected.
  - A seed (`org.siros.secret_seed`) on a response to a Deferred Credential Request is refused at decryption (it used to be accepted
    there and refused later by the receipt check), as a pending response already was, with the notification id kept so
    `credential_failure` is sent. Metadata is not carried between responses (verified: only a credential-bearing response is kept).
  - Every `credentials[]` entry of the decrypted response must be an object with a STRING `credential` (OID4VCI 1.0 section 8.3): the
    inner value is stored; a bare string, a non-object entry or a non-string/empty inner value (an `ldp_vc` object) is refused. The
    pre-1.0 draft shape, a top-level string `credential`, is still accepted.
  - The plaintext-completion refusal keys on a separate per-flow "a response key was offered" marker (`BlindIssuance.wasOffered`) that
    outlives the key: a socket replacement drops the key, so a plaintext completion buffered before the replacement is still
    refused. The marker ends only with the flow (completion, error, cancel, sign failure, drop) or a session-wide clear, and is
    bounded FAIL-CLOSED: at 1024 flows with a key offered a NEW offer is refused and no existing marker is ever evicted.
    The marker and the flow's state are removed in ONE critical section (`drop`, `take`), the same lock under which a late key
    installation validates its state and sets the marker, so a cancellation racing a key generation can no longer leave an orphaned
    marker that consumes capacity.
  - A completion for a flow that already ended is ignored (the transport does not de-duplicate): a repeated plaintext completion of a
    refused flow can no longer be taken for an ordinary one once its marker is gone, and an accepted completion is not stored twice.
  - The JARM JWE protected header no longer sets `cty: "JWT"` (the plaintext is plain JSON claims, RFC 7519 section 5.2): `alg`,
    `enc` and `kid` only.
- A `zkp_req` presentation that proves a pseudonym or an age check no longer asks the user to confirm what is shared, because it shares no
  data. New `PresentationRequest.disclosesNoClaims` is true ONLY when every matched query is a `zkp_req` query whose plan consists solely of
  the `pseudonym` and `age_check` functions. Anything else keeps every step: the legacy `zk-claim-disclosure-v1` claim disclosure (including
  `mso_mdoc_zk`-style age-over-18), unknown functions, custom predicate functions, an empty or missing plan, a request that mixes such a
  query with another, and every query in another format (also one that lists no claims, which may ask for the whole credential). New
  `PresentationRequest.consentStepCount` is 1 for a request that discloses no claims, otherwise preview + one step per query + summary as
  before. The sample consent screen follows it: choose the credential, then Share or Decline, with no empty claim-selection or summary step,
  and the overview says that no data fields are shared instead of "0 data fields requested".

## [0.21.0] - 2026-10-22

BREAKING: engine-blind encryption. The wallet, not the engine, now holds the OID4VCI credential-response key and builds the OID4VP direct_post.jwt response, so the engine relays ciphertext and never sees credentials, the delivered secret seed or a vp_token. This SDK REQUIRES a backend with go-wallet-backend #469 + #471; an older backend cannot issue to it or complete direct_post.jwt presentations, and an upgraded backend cannot serve an older SDK (no compatibility shims).

Issuance: generate_proof requests carrying credential_response_encryption are answered with a fresh per-request public JWK (credential_response_encryption_jwk, or key-only when the config has no proof types); the new sign action decrypt_credential_response {jwe, deferred} is answered with exactly one of credential_count, transaction_id (+ optional interval) or error; credentials, the response-level credential_metadata (so the secret_seed receipt check) and the notification_id now come from the wallet's own decryption.

Presentation: for direct_post.jwt the wallet returns response_jwe (JARM JWE built from the engine's response_encryption + verified_request.client_id) instead of vp_token; other response modes are unchanged.

Removed/changed API: FlowCompleteMessage.credentialMetadataEncryptedResponse and the credential_metadata* entries of redacted_members are gone (FlowCompleteMessage/FlowCompleteResult.credentialMetadata remain but carry only display and claims, and only from plain issuer responses); CredentialResult.credential defaults to empty (encrypted placeholders; non-encrypted completions without credential values are refused at decode); SignResponseMessage/SignSubFlowResult gain credential_response_encryption_jwk, credential_count, transaction_id, interval, response_jwe, error_code, error; new VerifiedRequest, OpenID4xConfig.onCancel, WalletEngineSession.connectionGenerations. Renewals no longer delete the old credential batch before a replacement is stored.

Scope/known limits: legacy engine WebSocket path only; WMP path is unchanged and not conformant with go-wallet-backend #163's child-flow protocol (a conformance fix, https://github.com/sirosfoundation/siros-sdk-kotlin/pull/285, is NOT included in this release and is tracked in https://github.com/sirosfoundation/siros-sdk-kotlin/issues/288); a narrow legacy socket-replacement race is tracked in https://github.com/sirosfoundation/siros-sdk-kotlin/issues/287; nothing has been tested end to end against a real engine.

In this release, besides the engine-blind encryption work (#283) and the engine socket single-flight fix (#282):

- **`zkp_req` over the redirect transport (QR / same-device, `direct_post.jwt`)**
  (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/280): the engine session matches, proves and answers `zkp_req`
  requests with the shared circuit_zk core, with one-at-a-time presentation, per-query consumption eligibility, and a pending
  signing that ends with its connection.
- **`response_jwe` for the redirect `zkp_req` answer**
  (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/284): when the engine asks for client-side encryption the wallet
  builds and encrypts the JARM response itself and answers `response_jwe` with no `vp_token`; failures are refused with the
  message id, never answered in the clear.
- **Private data schema version 4** (privatedata-spec 3.0,
  https://github.com/sirosfoundation/siros-sdk-kotlin/pull/281): `S.schemaVersion` 4, a typed `UnsupportedSchemaVersionException`
  instead of overwriting a container this SDK does not implement, `set_extension` events for extension changes, and verbatim
  preservation of unknown keypair, presentation, credential, extension and `S` members.
- **Not included:** the WMP child-flow conformance (https://github.com/sirosfoundation/siros-sdk-kotlin/pull/285, issue
  https://github.com/sirosfoundation/siros-sdk-kotlin/issues/288). The WMP path is unchanged in this release.

The entries below are the detailed changes that make up this release.

### Changed
- **Redirect `zkp_req` presentations answer `response_jwe` when the engine asks for client-side encryption**
  (go-wallet-backend#471; builds on #280 and the engine-blind helpers of #283). When the `sign_presentation` request carries
  `response_encryption`, `handleCircuitZkEngineSignPresentation` builds the JARM response itself
  (`BlindPresentation.responseJwe`: `vp_token` `{queryId: [base64url CBOR ZkpPresentation]}`, `state` echoed,
  `aud` = `verified_request.client_id`, protected header `alg`/`enc` as requested and the verifier JWK's `kid`)
  and answers `{response_jwe}` with NO `vp_token`; a refusal or error never carries one. A request that asks for
  encryption without a `verified_request.client_id`, a selected credential that is gone, a key/algorithm that cannot be applied
  or an oversized response is refused (`SIGN_REFUSED` with the message id), never answered in the clear. Without
  `response_encryption` (plain response modes) the answer is the `vp_token` as before. A refusal is sent before the local
  cleanup and best effort: a socket that rejects the frame no longer throws out of the signing launch.

### Fixed
- The sample consent screen judged a `zkp_req` query's candidates by their stored (mdoc) format, so under `CONSUME_NON_ZKP`
  a second presentation of the same credential disabled Share or dropped the credential although the SDK permits reuse for
  a proof. New `CredentialUtils.eligibleInstancesByQuery(...)` takes the ZK status from the query that answers each credential (`zkp_req` and legacy `mso_mdoc_zk`; the first matching query, as the engine's sign handlers classify it); the screen uses it
  for both the exhausted-query check and the accepted ids (so overlapping raw/ZK queries never submit a consumed credential). A pending `zkp_req` signing is also cancelled when `forceReconnect()`
  moves the engine to `CONNECTING`, so a stale consent dialog no longer holds the presentation lock for DC API requests. `signMdocPresentationForProximity` now takes the same lock, so a proximity presentation cannot use the single copy a pending redirect presentation is about to consume.

### Changed
- **Private data: `S.schemaVersion` 4** (privatedata-spec 3.0,
  https://github.com/sirosfoundation/privatedata-spec/pull/9 at main merge commit 64315a5, with the vector fixes of https://github.com/sirosfoundation/privatedata-spec/pull/10). `JweKeystore`
  now writes `S.schemaVersion` 4 (it wrote 3). A version 3 container it rewrites is
  migrated by that number alone; everything else is carried through unchanged, including
  unknown members of `S`, of credential entries and of `metadata` entries. `S.credentials[].metadata`
  and `S.extensions` are version 4 members, so they are only ever written into a version 4
  container (the SDK always rewrites at 4); containers written earlier that already carry them
  under version 3 are read as version 4. The SDK does not fold or merge events (its only events are
  the `set_extension` ones below), so the ETag/`If-Match` handling is unchanged.
- `S.keypairs[]` entries the SDK cannot read (non-objects, legacy shapes, no parseable private key) and
  unknown members of readable entries are now written back verbatim and in place (spec 3.0 section 6);
  they used to be dropped on rewrite. Keys generated in a session are appended after them.
  Likewise `S.presentations[]` entries are written back verbatim (`transactionId`, `data`, unknown
  members) unless their record changed, and entries this SDK cannot read are kept in place.
  `S.extensions` namespaces that are not objects and entry values that are not strings are written
  back unchanged and in place (they used to be dropped); `setExtensionEntry` into such a namespace
  fails at export instead of overwriting the peer's value.
- **`set_extension` events (spec 3.0 section 6.1.3).** The SDK keeps no event log, but every change to
  `S.extensions` (set, change, removal as a tombstone with `value` null) is now also appended to `events`
  by `exportEncryptedContainer`: type `set_extension`, `schemaVersion` 4, a random non-zero 32-bit `eventId`,
  `timestampSeconds`, and `parentHash` chained as wallet-frontend chains events (hash of the previous event,
  or `lastEventHash` when `events` is empty; SHA-256 hex of the key-sorted compact JSON, checked against the
  chain in the spec's vectors, including JavaScript key order, number and string serialization). A new event for a key always sorts after earlier ones for it (`timestampSeconds`, then `eventId`, as the merge rule orders them). `lastEventHash` is left as authored. Events are derived from the difference
  to the entries loaded or last exported (plus an explicit set that the event history contradicts), so repeated exports append nothing twice. `set_extension` events
  stamped 3 by earlier clients are read and kept; the SDK never writes one.
- **Older SDK releases have no such guard.** The Kotlin exporter before this change unconditionally
  wrote version 3, so an older SDK that rewrites a version 4 container silently downgrades it
  instead of refusing. Integrators must not rely on the refusal until every SDK that shares an
  account is on a release with this change.
- **Breaking for clients still on version 3 only:** wallet-frontend (and older SDKs) that do not
  implement version 4 will refuse to rewrite a container this SDK has rewritten, until updated.
- The vendored privatedata-spec vectors are re-copied verbatim from privatedata-spec main at 64315a5 (with the fixtures
  they reference); `vectors.PROVENANCE.txt` records the commit and digests.

- **BREAKING (unreleased): engine-blind encryption: the wallet, not the engine, holds the response-encryption keys.**
  The engine now relays ciphertext and never sees an issued credential, a delivered `secret_seed` or a `vp_token`
  (go-wallet-backend#463 had to state that the engine decrypted the seed in clear). No compatibility shim: engine and
  wallet change together. Both transports (legacy engine WebSocket and WMP sign sub-flow) carry the same members.
  - **Issuance.** A `generate_proof` request carrying `credential_response_encryption {alg, enc, required}` is answered with
    the public JWK (`credential_response_encryption_jwk`) of a FRESH ephemeral P-256 key per request; the private key is held
    in memory per flow (`BlindIssuance`) and forgotten at flow completion, error, cancel, logout and when the connection is
    replaced. `required` with a pair the wallet cannot decrypt fails the issuance before any proof is made. The new sign action
    `decrypt_credential_response {jwe, deferred}` opens the issuer's JWE (ECDH-ES and ECDH-ES+A128KW/A192KW/A256KW with
    A128/A192/A256GCM and A128CBC-HS256/A192CBC-HS384/A256CBC-HS512; any other pair than the negotiated one is refused) and
    answers with `transaction_id`/`interval` only, or `error`. An encrypted `flow_complete` (`credential_response_encrypted`)
    lists its credentials without values: each is filled from the wallet's own decrypted response, entry by entry (a count
    mismatch or a missing response refuses the issuance, `DeliveredMetadataRefusal.RESPONSE_UNAVAILABLE`, nothing stored).
    The delivered `credential_metadata` (and so the `secret_seed` receipt check) and the `notification_id` come from that
    response, never from the engine. `FlowCompleteMessage.credentialMetadata`, `credentialMetadataEncryptedResponse` and the
    `credential_metadata*` members of `redacted_members` (and `FlowCompleteResult`'s) are removed; `redacted_members` lists the
    renewal material only. A PLAIN (unencrypted) issuer response may still relay the display-only members of its
    response-level `credential_metadata` on `flow_complete`: `FlowCompleteMessage.credentialMetadata` and
    `FlowCompleteResult.credentialMetadata` are decoded through an allowlist (`display`, `claims`), every other member is
    dropped on decoding (an extension such as `org.siros.secret_seed` is never taken from the engine's frame and is never
    stored or merged), and the member is ignored when `credential_response_encrypted` is true, where only the wallet's own
    decrypted object is read.
  - **Presentation.** A `direct_post.jwt` `sign_presentation` carrying `response_encryption {jwk, alg, enc}` is answered with
    `response_jwe`, not `vp_token`: the wallet builds the `vp_token` (the DCQL `{queryId: [token]}` object, moved from the
    engine), the JARM claims (`iss`, `aud`, `iat`, `exp` = `iat` + 300, `vp_token`, `state`) and the compact JWE (`kid` and
    `cty: JWT` in the protected header; EC or RSA verifier keys). `aud` is the `client_id` of the engine's `verified_request`,
    never the request's `audience`; without it nothing is built (fail closed). The engine alone POSTs. Other response modes are
    unchanged and engine-visible by the verifier's choice.
  - **Final engine shapes (go-wallet-backend #469 / #471).** `decrypt_credential_response` answers EXACTLY ONE of
    `credential_count` (1..256, credentials issued; new `SignResponseMessage`/`SignSubFlowResult` member), `transaction_id`
    with an OPTIONAL `interval` (deferred; no client-side default, a deferred answer may report a `transaction_id` again) or
    `error`; a response with both or neither, or more than 256 credentials, is refused and, when it decrypted and carried a
    `notification_id`, reported to the issuer (`credential_failure`) BEFORE the error answer. A `generate_proof` with
    `credential_response_encryption` and no `proof_types_supported` is key-only: the key and no proofs, on both transports.
    The advertised JWK has exactly `kty, crv, x, y, use, alg`. The encrypted presentation response is checked against the
    engine's rules before it is sent (five base64url segments, none empty except the encrypted-key segment of direct
    `ECDH-ES`; at most 4 MiB; protected header `alg`/`enc` equal to the request's and `kid` equal to the JWK's, none when the
    JWK has none) and is never sent with a `vp_token`; it is built only when `response_encryption` is present and only for
    `direct_post.jwt` (plain `direct_post`/`query`/`fragment` keep returning `vp_token`). `CredentialResponseKey` and
    `AuthorizationResponseEncryption` are `internal` to sdk:wallet (no new public API for them).
  - **Review follow-ups.** The response keys and opened responses are cleared synchronously by `logout()`/`endSessionLocally()` and
    `destroy()` (not only when a later connection replaces the old one). On WMP, a `generate_proof`/`decrypt_credential_response`
    that fails, an engine flow error and every completion release the flow's key and opened response (after a completion has
    been processed against the response it needs). A required encryption the wallet cannot provide now answers the engine's
    request with an error `sign_response` carrying the ORIGINAL `message_id` instead of leaving it to wait out its signing
    timeout. The decrypted response-level `credential_metadata` is checked wallet-side with the limits the engine used to enforce
    (1 MiB encoded, depth 16, 256 members per object, member names of at most 256 bytes, no duplicate names at the top level or
    inside `org.siros.secret_seed`) before anything is retained or passed to the receipt check; a response that fails them is
    refused and, when it decrypted and carried a `notification_id`, reported as `credential_failure`.
  - **Review follow-ups, round 2.** An ENCRYPTED completion's `notification_id` is the one in the response the wallet decrypted
    (none when it had none), never the engine frame's, on both transports; a plain completion keeps the engine's. The response
    key and opened response are released per FLOW (a presentation or an unrelated failure no longer clears another flow's), on
    sign failure, refusal, engine flow error, local cancel, completion and, new, an incoming `wmp.flow.cancel`
    (`OpenID4xConfig.onCancel`); session-wide teardown and connection replacement still clear everything. An empty query id is
    treated as no query id when shaping the `vp_token`. A `direct_post.jwt` presentation is built only from one token per
    selected credential (a credential that left the store is an error, never a partial response), and any failure building the
    encrypted response (no verified `client_id`, unsupported pair, oversized, missing token) is answered with a sanitized
    error-only `sign_response` for the original `message_id` before local cleanup, on the ordinary and the `transaction_data`
    handlers, with no plaintext fallback.
  - **Review follow-ups, round 3.** `BlindIssuance.offer` claims the flow's state before it generates the key and stores the key
    only while that state is still the flow's, so a `clear()`/`drop()` that finishes during generation (a WMP handler can
    outlive the teardown that cancelled its scope) is not undone; the offer then fails. `reloginAfterCutOff()` clears the holder
    at the start of its teardown, whatever the replacement login does. A new socket on the SAME engine session (a forced or
    automatic reconnect) drops the private key of every flow that lived on an older one; what such a flow had already opened is
    kept for 30 s (so a completion buffered before the replacement can still be processed) and then forgotten. A pending
    (`transaction_id`) response is validated and answered but retains nothing; only a response that carries credentials is kept.
  - **Review follow-ups, round 4.** `logout()` and `destroy()` now really close the WMP peer: it is captured before the field is
    nulled (the old asynchronous `wmpPeer?.close()` read the field after it was null, so it never closed) and closed on a scope
    of its own, so a `destroy()` that cancels the wallet's scope does not cancel it. A request that reaches an ENDED session is
    refused before it allocates anything: the WMP callbacks check the session generation and `isDestroyed`, and the legacy
    sign-request collector ignores requests of a session that was ended or replaced. A `generate_proof`/
    `decrypt_credential_response` stamped with an older socket of the session is dropped (no key, no answer), and an accepted
    offer is tied to the generation stamped on its frame, not the one current when it happens to be processed.
  - **Review follow-ups, round 5.** FIXES A REGRESSION OF ROUND 4: the WMP callbacks were bound to the session generation captured when
    the profile was built, but a registration or login ends that generation right after connecting, so every WMP sign request of a
    freshly logged-in wallet was refused as belonging to an ended session. They are now bound to the lifetime of their own WMP peer
    (ended by logout, destroy, the re-login teardown and the replacement of the peer); registration and login share
    `connectEngineForNewSession()`. `WalletEngineSession.connectionGenerations` (new, a `StateFlow<Int>` beside
    `connectionGeneration`) publishes every new socket, and the wallet observes it instead of inferring a replacement from
    `state`: an automatic reconnect publishes RECONNECTING before its backoff and increments the generation later with no
    state change of its own. Under the single-flight reconnect, the generation is incremented and published in the one atomic step
    that installs the socket (`doConnect`, under `connLock`); a superseded attempt returns before it and publishes nothing.
  - **Review follow-up: malformed plain completions.** `CredentialResult.credential` now defaults to empty (an encrypted completion's
    placeholders), which would have let a plain completion without a credential value decode. `FlowCompleteMessage` and the WMP
    `FlowCompleteResult` now refuse, at decoding, a completion that is not `credential_response_encrypted` unless every credential
    has a non-empty value (as a missing value always did before this PR); encrypted placeholders stay valid. A renewal no longer
    deletes the old batch and its refresh token BEFORE the replacement is known: they are removed only once at least one
    replacement credential has been stored, so a rejected, unreadable or (encrypted) unavailable replacement leaves the old
    batch in place.
  - **Review follow-ups, round 7.** The liveness check of a WMP callback (and the guards of the legacy sign-request collector) and the
    claim of the flow's response-key state were separate operations, so a logout or destroy between them was undone by the late
    claim. `BlindIssuance.epoch` (counts session-wide teardowns) is read BEFORE the liveness check, handed to `offer`, and
    re-checked under the holder's lock when the state is claimed; a teardown after the claim removes the claimed state, which the
    key insertion notices. A legacy request of a session that ended in the meantime is not answered. A PENDING (`transaction_id`)
    response that carries `org.siros.secret_seed` is refused like any deferred seed (its metadata used to be dropped unread), with
    its `notification_id` kept so `credential_failure` reaches the issuer on both transports.
  - **Refusal.** `SignResponseMessage` gains `error_code` (`SIGN_REFUSED`) and `error`, and cannot carry `response_jwe`
    together with either, so the encrypted-response member can never shadow a refusal (same for `SignSubFlowResult`).
  - New public API: `VerifiedRequest`, `CredentialResponseEncryptionRequest`, `ResponseEncryptionRequest` (sdk:transport; the
    key and JWE machinery, `CredentialResponseKey` and `AuthorizationResponseEncryption`, is `internal` to sdk:wallet), `SignRequestParams`/`SignSubFlowParams`
    members `credential_response_encryption`, `jwe`, `deferred`, `response_encryption`, `state`, `verified_request`,
    `SignResponseMessage`/`SignSubFlowResult` members `credential_response_encryption_jwk`, `transaction_id`, `interval`,
    `response_jwe`, `error`, and `CredentialResult.credential` defaulting to empty.

### Fixed
- **Consent builder parity with the Swift review.** (1) The age wording ("your exact birth date is not shared") is used
  only when every condition of an age-specialised function is a single `ge` or `le` bound; one that also declares `eq`
  (or another comparison) renders with the generic wording stating every comparison (`age_with_eq` in the shared
  vectors; an age-specialised function may now declare more than `ge`/`le`). (2) `ConsentRequests.build` takes a required
  `requestSigned` (no default; the wallet passes whether the request carried key material); an empty query list is
  refused (new vector); a numeric span whose bounds cannot be aligned exactly (`1e999999999`) is refused instead of
  building a billion-digit number (the 2^64 span vector already pins exact arithmetic).
- **SD-JWT `ssc` reader (`SecretSeedCommitment.sscOfSdJwt`) fails closed on a non-`sha-256` `_sd_alg`
  and ignores a nested same-named claim.** Only an `ssc` disclosure whose digest is in the payload's
  top-level `_sd` counts; a disclosure of a same-named claim of a nested object no longer makes the
  top-level one ambiguous.
- **mdoc issuer trust evaluation no longer 502s and silently downgrades to
  local VICAL validation.** The `mdoc-issuer-auth` AuthZEN request named the
  issuer URL as `subject.id` but the certificate hash as `resource.id`; go-trust
  requires `resource.id == subject.id` on every full evaluation and answered
  400, which go-wallet-backend's authzen proxy turns into a 502 on
  `POST /v1/evaluate`, so every mdoc issuance fell back to local root validation
  and was stored `trusted=false`. `resource.id` now always equals `subject.id`
  (the key material stays in `resource.key`). The fallback to local validation
  is also stricter: only a network failure, or a 502/503/504 carrying no
  upstream JSON error body, counts as "backend unreachable"; a 4xx, a 500, or a
  502/503/504 whose body is a PDP error now fails closed instead of silently
  downgrading.

### Changed
- **`circuit_zk` never presents a credential the user did not pick.** An empty
  `selectedCredentialIds` no longer means "the first eligible credential": it is refused
  (`SELECTED_CREDENTIAL_UNAVAILABLE`). Plain OpenID4VP is unchanged. An `age_check` is checked
  locally against the credential's `birth_date` before the user is asked; an unsatisfiable one is
  refused without consent. Only per-verifier pseudonym configs (`known-offender-matching-ssc`,
  `-psc`) have consent wording; any other config is refused (`UNSUPPORTED_REQUEST`) for now.
- **Consent review follow-ups.** The numeric merge rule compares the span as a `BigDecimal` (it
  was narrowed to `Long`; vector added); generic predicate text no longer says "the value is not
  shared" (a proof of `== SE` reveals it); the presenter is given a `DeclaredPredicateHandler` for every
  function the wallet declared in `circuitZkPredicateFunctions`, so a function the user was asked about
  can also be presented. `context.intermediary_risk` is optional and provisional until go-trust defines it.
- **`VerifierIdRegistry.resolve` returns `ResolvedVerifierId(type, id)`** instead of the bare id
  string. Removed the unused precursor `CircuitZkConsentSummary` / `circuitZkConsentSummary()`.
- **BREAKING (unreleased `circuit_zk`): the response is the JSON shape of siros-dc-matcher `docs/circuit_zk_response.md`.**
  `vp_token[queryId]` is an ARRAY of presentation objects `{circuit_id, proof_system, proof, x5chain, results}`
  (`CircuitZkResponsePresentation`; `CircuitZkPresenter.Result.presentation` / `.json`; `base64Url` is gone). `proof` is
  base64url without padding. `x5chain` is REQUIRED: the credential's own `issuerAuth` `x5chain`, leaf (Document Signer)
  first, at most 8 certificates of at most 4096 bytes each, standard base64 with padding (the verifier validates it
  through go-trust and takes the issuer key from the leaf; the wallet never sends a bare key). `results` is
  `{handle: {pseudonym}}` or `{handle: {satisfied: true}}`, one per `return` handle, none skipped. `circuit_id` and
  `proof_system` are values the request OFFERED (`circuit_id_values`, `circuit_proof_system_values`): a request that
  offered none cannot be answered and is refused before anything is proved (an offered alias is stated as the id). The old
  CBOR presentation and its `proof_time` are no longer produced. `CircuitZkResponseValidator` (a mirror of the matcher's
  `validate_response`, strict: `null` is a type error, repeated members refused, an item type with no result shape refuses
  the response) checks every response before it is sent; the 79 shared vectors are vendored in
  `spec/circuit-zk-response-vectors` (siros-dc-matcher 932b07af, set digest 5c7fd1d3...). Only `multiple: true` queries may
  carry more than one presentation. A legacy `zk-claim-disclosure-v1` plan has no result shape yet and so cannot be
  answered over this shape. The verification time T is NOT decided and not implemented.
- **Redirect (OpenID4VP QR) handover for `circuit_zk`:** `MdocDeviceResponseBuilder.buildCircuitZkRedirectSessionTranscript`
- **BREAKING (unreleased): rulebook v0.4, `circuit_zk` is `zkp_req`.** Names (the matcher's, siros-dc-matcher pull request 50,
  head `69e6be1`, `spec/zkp-req-vectors`): format `zkp_req`, `req` is `_req`, item `id` is `fn_id`, `pseudonym-v1-sha256` is
  `pseudonym` with `config`, `ver` (1) and `prf` (`sha-256`; `hashdh-bls12381g1` for the held `bbs_cd`), `circuit_id` is
  `system_id`, `circuit_id_values` / `circuit_proof_system_values` are `system_id_values` / `proof_system_values`
  (`proof_system_values` is optional, `system_id_values` is not: a request that offered no `system_id` cannot be answered and
  is refused before anything is proved), the plan's `circuit_filter` is `system_filter`, `meta.source_format` is required
  (`mso_mdoc`; a request for another source format is not answered with an mdoc), `verifier_id_type` is gone. The planner is
  `zkp_req_plan`, the registration `addZkpReqSystem` with the circuit's `system_id`; a blob built by an older matcher declines
  `zkp_req`, so the bundled matcher and the registered blob move together (`org.siros:siros-dc-matcher:0.11.0`). The wallet's satisfiability
  rules (`CircuitZkRuleSet.rulebookV04`) use the matcher's codes as rule ids and pass all 43 `zkp_req_unsat` vectors.
- **BREAKING (unreleased): the response is the rulebook's base64url CBOR `ZkpPresentation`.** `vp_token[queryId]` is an array of
  strings, each the unpadded base64url of `{system_id, proof, issuer_key_set, ? proof_time, results}`
  (`CircuitZkResponsePresentation`; `CircuitZkPresenter.Result.presentation` / `.json`; `base64Url` is gone, and the earlier
  CBOR/JSON presentation classes with `circuit_id`/`x5chain` are removed). `issuer_key_set` holds exactly ONE element, the
  Document Signer leaf certificate (first of the credential's `issuerAuth` `x5chain`, DER, at most 4096 bytes; never an
  intermediate or the root, which made the vc verifier refuse the nym_auth system); a credential with no usable leaf is refused
  before any proof is made (`CircuitZkStep.ISSUER_KEY` / `ISSUER_KEY_UNUSABLE`). The response validator still accepts up to 8
  elements of 4096 bytes. The verifier validates the certificate through go-trust and takes the issuer key from it. `proof_time` (tag 0) is the
  EXACT 20-byte form `YYYY-MM-DDThh:mm:ssZ` and required for `mso_mdoc`: the prover's own time input when it has one, else the
  device clock, rendered by the one function `ProofTime.render`. A pseudonym is 32 bytes for `sha-256`, a predicate result is
  `true`; no item type is skipped. `CircuitZkResponseValidator` (strict CBOR: definite lengths, no duplicate keys, no trailing
  bytes, depth 16) mirrors the matcher's `validate_response` and checks every response before it is sent; the 143 response
  vectors, the `proof_time` vectors and the 54 planner vectors (device test) are vendored verbatim with their set digest checked.
  A legacy `zk-claim-disclosure-v1` plan has no result shape and cannot be answered over this shape.
- **Prefixed `verifier_id`:** `verifier_input = SHA-256(verifier_id)` with the PREFIXED string (`x509_san_dns:<dns name>`,
  `semantic_id:...`). The bare DNS name is not a `verifier_id`. The pseudonym vectors now carry the prefixed forms and the
  circuit developers' reference pseudonyms (`155f4337...aad1` for `x509_san_dns:verifier.example`).
- **`birth_date` of a nym_auth attestation is never disclosed:** the default non-disclosure policy protects `ssc`, `psc`,
  `secret_seed` and `birth_date` of `eu.europa.ec.eudi.nym_auth.1` and `.bbs.1`; a query with no `claims` (the whole
  attestation) does not match them. `birth_date` of any other credential is an ordinary claim. `age_check` still reads it locally.
- **Redirect (OpenID4VP QR) handover for `zkp_req`:** `MdocDeviceResponseBuilder.buildCircuitZkRedirectSessionTranscript`
  (OpenID4VPHandover over `[prefixed client_id, nonce, JWK thumbprint (32 bytes, required), response_uri]`; the response
  is always encrypted, so a null thumbprint is not representable). Pinned by the spec's own example from the shared
  nymauth challenge vectors. The DC API path keeps `OpenID4VPDCAPIHandover`.
- **A `circuit_zk` circuit that declares no `functions` and no `capabilities`
  now fits no plan** (`CircuitZkCircuit.supports`; it used to fit every plan).
  `CircuitZkCircuitSource.fromManifest` takes an optional `declare` for entries a
  registered prover adapter claims, and `CircuitZkCircuit` gains `systemVersion`.
  `CircuitZkProver` gains `admits(circuit, plan)`, which the presenter applies
  when picking the circuit. The validator's `function-not-declared` rule (shared
  test vectors) is unchanged.
- **BEHAVIOUR-BREAKING for hosts relying on storing untrusted credentials:
  issuance is fail-closed on issuer trust.** A credential is stored only if its
  issuer's trust is established: an mdoc needs a verifiable `issuerAuth` and a
  positive `evaluateIssuerTrust` (remote `decision=true`, or - only when the
  backend was genuinely unreachable - a positive local validation against
  configured roots); a negative decision, a 4xx/validation rejection,
  unreachable with no (or negative) local roots, or a missing/unverifiable
  `issuerAuth` refuses the issuance. Other formats are refused when the engine's
  server-side issuer trust (`trust_evaluated`) was negative. A refusal stores
  nothing, captures no refresh token, syncs nothing, leaves a renewal's
  superseded batch in place, sends the OID4VCI `credential_failure`
  notification (best effort, no detail) and ends the flow with the new
  `WalletEventListener.onIssuerNotTrusted` plus `onFlowError` carrying the
  default wording (string resource `siros_issuer_not_trusted`, localised
  en/sv/fi/el/pt). There is no host switch to turn this off. The engine's
  issuer-trust report now travels on `FlowCompleteMessage.issuerTrust`
  (attached by `WalletEngineSession` in message order, so it cannot race the
  completion), and a completion whose flow was cancelled while its trust check
  was pending is dropped without touching state.
- **One trust-decision cache replaces `TrustCache`** (removed). Every
  `/v1/evaluate` call (mdoc issuer/reader, DC API, engine-relayed and WMP trust
  evaluation) goes through `TrustDecisionCache`: successful decisions (allow
  and deny) only, keyed by a hash of the whole request (action, subject, full
  certificate chain / key material, context), `WalletConfig.trustDecisionCacheTtl`
  (default 5 minutes, `Duration.ZERO` disables), in memory, 256 entries LRU,
  single-flight for identical concurrent requests, cleared when the backend
  connection is dropped or replaced (logout, account deletion, reconnect).
  Errors and timeouts are never cached and an expired entry is never served,
  not even while the backend is unreachable; the old "cached positive while the
  backend is unreachable" fallback is gone. Trade-off: a trust revocation can
  take up to the TTL to take effect.
- **BREAKING (unreleased TS12 API): payment SCA takes its authentication
  factors from the signing operation, not from a provider.**
  `siros-wscd-manager` 0.9.1 -> 0.10.0 (UniFFI bindings regenerated:
  `signWithFactors`, `authenticationCapability`, fresh user authentication).
  `AuthenticationFactorsProvider`, `ConservativeAuthenticationFactorsProvider`
  and `SirosWallet.authenticationFactorsProvider` are removed. Before the user
  is shown a transaction the wallet asks the key's signer whether two
  authentication categories are reachable (`KeystoreManager.scaAuthenticationCapability`,
  never prompts) and refuses (`insufficientAuthenticationFactors`) if not or if
  that cannot be determined. After consent the SCA sign is a fresh user
  authentication (`requireFreshUserAuthentication`; a cached OPAQUE session or
  token is never reused) and the KB-JWT `amr` is exactly the factors that sign
  applied, with the PIN class measured from the PIN typed for it. Because the
  `amr` is inside the signed bytes it is stated before the signature; the sign's
  own report must then equal it (as a set) or the presentation is discarded and
  refused. `TransactionBinding` no longer takes factors. `Signer` gains
  `scaAuthenticationCapability` and `beginScaSign` (defaults refuse), implemented
  by `UniFFISigner` for R2PS (`key_in_remote_wscd`) and FIDO2
  (`key_in_local_external_wscd`). `JweKeystore` (software keys, no user
  authentication of its own) now refuses an SCA sign. Non-SCA signing is
  unchanged.
- A signer that reaches possession alone and would need the host to vouch for
  a second factor (R2PS WebAuthn, a UV-performing FIDO2 transport) is reported
  as not possible and refused BEFORE consent: the manager refuses a
  fresh-authentication sign for exactly those, so offering them would let the
  user consent and verify before a certain refusal. There is no host-verified
  factor hook. Cancelling the PIN prompt (or a prompt that fails) declines the
  transaction (`declined`, `access_denied`) rather than reporting insufficient
  factors.
- **The wallet, not the request, picks the pseudonym's `verifier_id_type`
  (ordered list; AuthZEN is the default source).** The type is agreed in the
  trust framework, so `WalletConfig.circuitZkVerifierIdTypes` /
  `WalletPolicyOptions.verifierIdTypes` is an ORDERED list of supported types
  (default `["semantic", "x509_san_dns"]`, helpers in `VerifierIdTypeOrder`:
  entries non-blank, trimmed, comma-free, unique; invalid lists throw at
  construction). `VerifierIdRegistry.resolve` walks it in order and uses the
  first type for which the policy decision point's `context.verifier_ids` holds
  an identifier (AuthZEN first for every supported type, then any optional
  `circuitZkVerifierIdSources` for hosts that want their own; the default
  is empty and the PDP is the single default source). Conflicting DISTINCT values for a type decline that type and the
  next is tried; empty ids are ignored; `basis` is ignored. An EMPTY list means no
  type is supported and a pseudonym request is refused (fail closed); so is a
  request where no type resolves (bare `access_denied`, reason
  `VERIFIER_ID_UNAVAILABLE`). The `verifier_id_type` a request names is still
  accepted structurally by the planner but is IGNORED for selection and is
  not refused on mismatch (the default validator accepts any named type).
  The trust request no longer carries `context.verifier_id_type`, so the PDP
  returns everything and the wallet picks. Sample app: an ordered, editable
  list (add, remove, up/down, reset), stored as the comma-separated
  `verifier_id_types` (unparseable falls back to the default; the empty string
  is the deliberate empty list); applies at next wallet creation.
  VALUE FORMS are defined by the rulebook / trust framework (nym_auth rulebook
  "Verifier identity") and produced by the PDP (go-trust `pkg/authzen`):
  `x509_san_dns` = the dNSName SAN, ASCII lower case, no trailing dot, NO
  `x509_san_dns:` prefix; `x509_san_uri` = the URI SAN as bound;
  `decentralized_identifier` = the DID without fragment; `openid_federation` =
  the entity id as in the chain; `semantic` = `semantic_id:` + the ETSI id. The
  wallet hashes the value byte-for-byte: it never lower-cases, trims or strips
  anything (pinned by a test with a mixed-case value). The request no longer
  carries `verifier_id_type`, so the rulebook validator's
  `verifier-id-type-required` rule is removed (absent is satisfiable;
  `-forbidden` and `-unregistered` were later removed too, see the validator
  cleanup entry below).
  The shared vectors `spec/nym-pseudonym-vectors.json` (generated by the
  independent `tools/gen_nym_pseudonym_vectors.py`; for reuse by the Swift
  port) and `spec/circuit-zk-validator-vectors.json` were regenerated to
  match; the matcher's `circuit_zk` planner vectors were re-copied from
  siros-dc-matcher tag `v0.10.0` (`ba1323c`; byte-identical to the earlier
  `9237638` and `v0.9.1` copies; no
  `verifier_id_type` in the requests, a new vector shows a legacy one is still
  accepted and passed through opaquely). The planner behaviour is unchanged. The sample app's nym demo drops the request parameter and uses the
  bare DNS form.
  Type strings are opaque: the names in the wallet's list must match what the
  PDP returns; go-trust is aligning to the trust framework (the `x509_san_dns`
  value is the bare DNS name, derived by the PDP), and nothing is mapped or
  aliased here. The local `X509SanDnsSource` (which parsed the request's
  client id and `x5c` leaf) is DROPPED: the PDP is the single source of
  verifier ids and the SDK no longer parses the request for this. It was new
  in this PR, so removing it is not a binary-compatibility break against any
  release; the pluggable `VerifierIdSource` interface and
  `circuitZkVerifierIdSources` remain. Replaces `VerifierIdSourceKind` / `WalletPolicyOptions.verifierIdSources`
  (stored key `verifier_id_sources` is no longer read) and the type-keyed
  `VerifierIdRegistry`/`VerifierIdTypes` role (all new in this PR). The Swift
  port needs the same change; not done here.
- **Ordinary queries beside a `circuit_zk` query are validated by the engine
  too.** `matchDcql` used to skip engine validation for the whole request when
  any `circuit_zk` query was present (the engine did not know the format when
  that was written), so a credential missing a claim an ordinary query asked for
  became a candidate again. The ordinary queries are now given to the shared
  engine as a request of their own (circuit queries and `credential_sets`
  removed) and only its per-query candidates are used; the planner still decides
  the `circuit_zk` queries. If the engine cannot answer, the ordinary queries
  offer nothing (the built-in fallback never checked claims). (#266)
- **The raw credential view redacts protected claims.** The sample app's Raw tab
  decoded the SD-JWT payload and disclosures unchanged, so a protected claim
  stayed readable and copyable. `CredentialDisclosureGuard.rawViewOf` (SDK) now
  decides what a debug view may show: protected, descendant and ancestor claims
  are dropped from the cleartext payload and the disclosures (nested ones placed
  by digest); a protected mdoc shows no raw text. (#266)
- **The public ZK response builder refuses a protected element.**
  `MdocDeviceResponseBuilder.buildZkDeviceResponse` (and so
  `ZkMdocPresentation.buildDeviceResponse`) serialised `disclosedClaims`
  verbatim, so a host using the custom-prover/replay API could emit `ssc`/`psc`
  under the default policy. It now throws `DisclosureRefusedException`. (#266)
- **An absent or unreadable DC API picker selection is refused.** The activity
  returned an empty selection, which the wallet reads as "present the first
  eligible credential". The decision is now `DCAPISelection.resolve` (JVM
  testable), which yields an id no credential has; the no-selection fallback
  remains only for callers that pass no `selectedCredentialIds`. A selection with ANY
  unreadable id resolves to that id alone (a readable subset never authorises a
  response), and `handleCircuitZkDcApi` refuses a selection in which any id is
  unknown or a candidate of none of the queries, or that lists an id twice. (#266)
- **The SD-JWT non-disclosure guard also covers the issuer payload.**
  `CredentialDisclosureGuard.requireNoneProtectedSdJwt` checked only the
  selected disclosures, but every presentation carries the issuer JWT
  unchanged, so a protected claim stored there in cleartext (or any presentation
  with no disclosure) was transmitted by `JweKeystore` and `WscdKeystoreAdapter`.
  It now refuses a protected cleartext claim, by original path segments and
  ancestor-aware. Display and matching already hid such claims. (#266)
- **A `circuit_zk` query the matcher cannot read still makes the request a
  `circuit_zk` request, and the whole request is refused.** `DcqlMatchOutput`
  gains `hasCircuitZkQuery` (from the original queries, whether or not
  `WalletConfig.circuitZk` is on) and `unparsedQueryCount`. A `circuit_zk` query
  with a missing or non-string `id` was dropped from the results, so with the
  flag off, or with the native matcher unavailable, an ordinary sibling query
  could be answered alone. `handleDCAPIRequest`, the circuit branch and the
  engine-relayed match path now refuse on the flag, not on returned results.
  (#266)
- **The `circuit_zk` circuit list is kept as the verifier's two lists, never
  expanded into their product.** `CircuitZkPlan.circuitFilter` is now a
  `CircuitZkCircuitFilter(proofSystems, circuitIds)` (it replaces
  `List<CircuitZkCircuitRef>`; `CircuitZkCircuitRef` is removed). Planning runs
  before the trust decision, and 10,000 proof systems x 10,000 circuit ids
  expanded to 100 million pairs, a heap exhaustion from an untrusted signed
  request. Admission is the same (system in the first list and id or alias in
  the second); the planner, matcher and rulebook validator all use `admits`.
  (#266)
- **`circuit_zk` / `nym_auth` fails closed unless the credential's only
  namespace is its doctype namespace.** `CircuitZkPresenter` now refuses
  (step `NAMESPACE`, the verifier still gets a bare `access_denied`) a credential
  whose `nameSpaces` is not exactly `{docType}`: a decoy namespace listed first,
  an extra namespace, or a missing doctype namespace. The nym_auth circuits read
  `birth_date` and `ssc` from the doctype-named namespace and do not check that
  no other namespace holds an attribute of the same name, so the wallet checks
  it. This changes behaviour: credentials with extra namespaces were previously
  proved. The legacy `mso_mdoc_zk` path (`ZkMdocPresentation`,
  `LongfellowZkProofSystem`) is unchanged and still takes any namespace. (#266)
- **The wallet's DC API trust path no longer logs the verifier id or a
  throwable.** `handleDCAPIRequest` and the trust call it shares with the
  `circuit_zk` branch (`evaluateTrustDirect`) logged the verifier's subject id
  and passed the exception to Timber, whose message can carry the verifier id
  or the backend's refusal text. They now log the exception class only. This
  changes existing log output; a test scans the wallet's DC API path so it
  cannot return. (#266)

### Added
- **siros-dc-matcher 0.10.0: capabilities use `credential.issuance_profile`.**
  The pinned matcher AAR moves from 0.9.0 to 0.10.0 (no FFI or plan-JSON
  change: the vendored `uniffi.siros_dc_matcher_ffi` bindings are
  byte-identical to the matcher tag's, nothing regenerated). The matcher's
  capabilities parser follows the circuit catalog's rename of
  `credential.profile` to `credential.issuance_profile` (an optional, non-empty
  opaque string constraining the input credential; validated, never a filter).
  The old `profile` key is now an unknown member, so such capabilities are
  rejected and the circuit is not offered (fail closed); nothing here set it,
  the SDK passes `capabilities` through verbatim. `spec/circuit-capabilities-vectors`
  is re-copied from the `v0.10.0` tag (`match.json` changed: `profile-*` cases
  use `issuance_profile`, three cases added, two carry `expectRejected`);
  `spec/circuit-zk-planner-vectors` is unchanged (byte-identical). The host and
  device capability-vector harnesses treat `expectRejected` cases as "nothing
  served" and check registering them does not throw.
- **`SharedCircuitZkPlanner`: the default `circuit_zk` planner, backed by
  siros-dc-matcher 0.8.0.** Used when `WalletConfig.circuitZk` is on and no
  `circuitZkPlanner` is given. The wallet's circuits are registered with the
  matcher (`SirosCredentialRegistry.refresh(circuitZkCircuits = wallet.circuitZkCircuits)`,
  one `add_circuit_zk_system` per circuit id and alias, `functions` only when
  the catalog declares them), so the OS picker offers `circuit_zk` rows. The
  matcher's planner conformance vectors are in `spec/circuit-zk-planner-vectors`.
  Behaviour changes: `CircuitZkPlan.circuitFilter` is a `CircuitZkCircuitFilter` of the
  verifier's two lists, and an empty list in it admits no circuit (null still means "any");
  a request repeating a DCQL credential-query or claim `id` offers nothing.
  The matcher AAR is 0.9.0 (0.7.0: `zk_required` absent means optional,
  duplicate ids rejected, holder binding and `multiple` honoured). (#271)
- **siros-dc-matcher 0.9.0: the planner is read directly, and circuits can
  declare a credential type or `capabilities`.** `SharedCircuitZkPlanner` calls
  the matcher's new `circuit_zk_plan` export instead of matching a throwaway
  probe blob, so the limits that existed only because of the probe are gone:
  a request whose circuit lists are present but empty, with `vct_values: []`,
  or without an `id` is planned as the matcher plans it (the plan JSON is
  unchanged, and a rejected request is still `InvalidRequest`). The planner's
  conformance vectors are now checked to the error code.
  `CircuitZkCircuit` gains two optional opaque strings, `credentialType` and
  `capabilities`, which `SirosCredentialRegistry` registers as the matcher's
  `credential_type` and `capabilities` params, verbatim (the SDK never reads
  them). `credentialType` restricts the circuit to a request naming that
  doctype or vct; `capabilities` (the catalog's capabilities object as JSON)
  makes the matcher apply its capability rule and replaces `functions` and
  `credentialType`; a value it cannot parse leaves the circuit not offered.
  `ZkCircuitDescriptor.capabilities` carries the catalog's object and
  `CircuitZkCircuitSource.fromManifest` passes it through. The matcher's
  capability vectors are in `spec/circuit-capabilities-vectors`. API note:
  `CircuitZkCircuit` and `ZkCircuitDescriptor` gain a trailing constructor
  parameter (source compatible, not binary compatible). The sample app's demo
  circuit declares its credential type. (#271)
- **`NymPseudonym.derive`: the nym_auth rulebook pseudonym function
  (`pseudonym-v1-sha256`), pure and driven by one config table.** Computes
  `SHA256(DST || seed || prover_input || verifier_input)` for the four
  rulebook v0.3 configs; `verifier_id` is an opaque caller-supplied string.
  Misuse (unknown config, missing or unused input, wrong seed length) throws
  `NymPseudonymError`. Shared vectors in `spec/nym-pseudonym-vectors.json`
  (self-generated, not yet cross-checked with the circuit developers). Unrelated
  to the legacy `DefaultZkPseudonymDeriver`. (#261)
- **`CircuitZkPresentationCodec`: encoder and strict decoder for the generic
  `circuit_zk` presentation (`CircuitZkPresentation`).** Follows the rulebook
  CDDL; `circuit_id` is opaque (the caller validates it against the catalog).
  Fails closed with `CircuitZkPresentationError`, preserves unknown top-level
  keys (optional strict mode), has a pluggable `issuer_key_set` decoder hook
  and an opt-in `requireResultHandles` check. Shared vectors in
  `spec/circuit-zk-presentation-vectors.json`. (#262)
- **`PrivateSeed`: a stable per-credential-type holder `private_seed`, derived
  from the container `mainKey`.** `HKDF-SHA256(mainKey, info =
  "org.siros.private_seed/v1" || credentialType)[:16]`, with `psc` and a
  fail-closed `matchesCommitment`. `PrivateSeed` and the generic `RootSecret`
  derivation are internal: `JweKeystore` and `WscdKeystoreAdapter` implement
  only the purpose-bound `HolderWitnessSource` (the issuer commitment, and a
  `CircuitZkPresenter` that feeds the seed to its prover), so no public member
  of a keystore derives a secret. The key is never exported and a locked
  keystore throws `KeystoreException`. `mainKey` must never be rotated. The seed
  still reaches the prover the host configures, by design: the host app is
  inside the wallet's trust boundary. `FixedRootHolderWitnessSource` serves
  demos and tests over a caller-supplied key. Vectors in
  `spec/private-seed-vectors.json`. (#263)
- **DC API: `expected_origins` and wallet-chosen request entry.** The parser
  reads `expected_origins` from a signed payload and, given a policy, answers
  the first `requests[]` entry the policy accepts (the default still takes the
  first). A `circuit_zk` request must use `openid4vp-v1-signed` and name the
  calling origin in `expected_origins` (exact match); otherwise it is refused
  with `access_denied` and no description, before trust evaluation.
  `WalletConfig.dcApiExpectedOrigins` (`OFF` default, `IF_PRESENT`,
  `REQUIRED`) gates the other formats. (#264)
- **`circuit_zk` matching and format plumbing, behind `WalletConfig.circuitZk`
  (default off).** `CircuitZkPlanner`, `CircuitZkRequestValidator` (permissive
  by default) and `CircuitZkCircuitSource` (from the catalog manifest) decide a
  `circuit_zk` query, failing closed (no candidates, no fallback). One
  `CredentialUtils.isCircuitZkFormat`; a `circuit_zk` query never enters the
  legacy `mso_mdoc_zk` path, and a matched request is answered with
  access-denied until the presentation branch exists. Credential types served
  through `circuit_zk` register no claims in the OS picker blob
  (`SirosCredentialRegistry.refresh(claimlessDoctypes = wallet.circuitZkDocTypes)`).
  With the flag off nothing changes. (#265)
- **`RulebookCircuitZkValidator`: the wallet-side rulebook satisfiability rules
  for a planned `circuit_zk` request**, as a named data-driven `CircuitZkRuleSet`
  (function rules registered per function id) behind `CircuitZkRequestValidator`.
  Returns `Ok` or `AccessDenied(ruleId)`; the rule id is for local logs only.
  (The `VerifierIdTypes` registry that was part of it is gone again, see below.)
  Shared vectors in `spec/circuit-zk-validator-vectors.json`. A `circuit_zk`
  request that matches nothing is now answered with `access_denied` and no
  description, never the "no credential matches" text. (#267)
- **`CircuitZkPresenter`: assembles and encodes a `circuit_zk` presentation
  from a validated request.** Fail-closed steps (validator re-run,
  doctype, witness, `psc` check, data-dependent predicates, circuit selection,
  prover, assembly; the `ssc` check for the issuer-delivered `secret_seed` was
  added later, see the secret-seed entry below) with function handlers registered per function id
  (`pseudonym-v1-sha256`, `age_check`), a `CircuitZkProver` interface and the
  same `ZkWitnessSigner` / residency handling as `ZkMdocPresentation`. Refusals
  are `CircuitZkError` with no description. `FakeCircuitZkProver.optIn()` is a
  fake that reports itself as such and is never registered by default. (#268)
- **`handleDCAPIRequest` answers a `circuit_zk` request (behind
  `WalletConfig.circuitZk`, default off).** Request hardening, then trust from
  the policy decision point alone (no local certificate check, no trust cache:
  an outage is a refusal), plan and validate, resolve the verifier id through
  the new `VerifierIdSource` registry (`WalletConfig.circuitZkVerifierIdSources`;
  shipped: `AuthZENSource`), present, and return the token
  in `vp_token`. `TrustResult` gains an optional read-only `context`. Every
  failure is `access_denied` with no description; the history record has
  `zkProof = true` and no claim names. `WalletConfig.circuitZkValidator` now
  defaults to the rulebook validator. (#269)
- **A non-disclosure guard: `ssc` and `psc` are never matched, registered,
  presented or displayed.** `NonDisclosurePolicy` is a data table of protected
  claim paths by credential type (default: the nym_auth doctype's `ssc` and
  `psc`; override with `WalletConfig.nonDisclosurePolicy`); one
  `CredentialDisclosureGuard` serves the matcher, the OS picker claims, the
  display claims and every presentation builder, which refuses (never strips)
  a presentation that would disclose a protected claim
  (`DisclosureRefusedException`). A type with no entry is unaffected.
  `circuitZkConsentSummary` gives hosts a summary with no credential values. (#270)
- **The wallet now holds the issuer-delivered `secret_seed`; the ssc pseudonym
  configs are provable when a seed is available (presenter side only).**
  Earlier entries (#263, #268, #270) and the `holderPrivateSeed` /
  `NOT_HELD_BY_WALLET` KDocs said the wallet never holds the `secret_seed` and
  refuses `known-offender-matching-ssc`, `account-recovery-ssc` and
  `user-managed-pseudonym-xsite-ssc` by design; that is superseded. The issuer
  delivers the seed (16 bytes, lowercase hex of 32 chars on the wire) in the
  OID4VCI credential response `credential_metadata`, to be stored per credential
  in privatedata. `CircuitZkPresenter.Request.secretSeed` carries it; the
  presenter never trusts it: the seed must be exactly 16 bytes (else refused at
  the witness step), and `SHA256(seed)` must equal the credential's `ssc` (one
  32-byte bstr in the doctype namespace; absent, non-bstr, wrong length or
  duplicated refuses), compared in constant time in a new step before the
  predicates and the prover. Any failure is `access_denied` with no description
  and the prover is never called. The presenter works on its own copy of the
  seed and zeroes it on every exit path; the seed is in no log, exception
  message, history record or response. `CircuitZkWitnessKind.SECRET_SEED` and
  `CircuitZkFunctionWitness.secretSeed` (redacted `toString`, identity
  `equals`) are new; witness providers are never asked for the seed (it is not
  derivable from `mainKey`, so the keystore providers return null for it).
  `NymConfigInfo.seedKind` (`NymSeedKind.PRIVATE` / `SECRET`, now public)
  replaces `holderPrivateSeed`. `FakeCircuitZkProver` derives the ssc configs
  from the witness's `secretSeed`. `NOT_HELD_BY_WALLET` remains only for configs
  this SDK does not know. Receipt, storage and the wallet-side lookup are
  implemented, see the next entry.
  Shared vectors `spec/secret-seed-commitment-vectors.json` (generator
  `tools/gen_secret_seed_commitment_vectors.py`, hashlib only) cover
  `ssc = SHA256(secret_seed)` and the rejections. The nym demo issuer now issues
  `ssc = SHA256(random 16-byte seed)` and the sample has an ssc scenario plus a
  "wrong seed must refuse" button.

- **The issuer-delivered `secret_seed` arrives in the response-level
  `credential_metadata` (OpenID4VCI 1.1, openid/OpenID4VCI#721; privatedata-spec
  2.6 section 5A, vectors vendored verbatim from privatedata-spec `8c4c865`); the ssc
  pseudonym configs are provable from the stored seed.**
  Wire: ONE object per Credential (and Deferred) Response, applying to every
  credential in it: `"credential_metadata": {"org.siros.secret_seed":
  {"<namespace>": "<32 lowercase hex>"}}` (`SecretSeedDelivery.MEMBER`, one constant).
  Transport: `FlowCompleteMessage` (engine) and the WMP `FlowCompleteResult` carry
  `credentialMetadata` (`ResponseCredentialMetadata`: every member verbatim and in
  order, unknown members preserved; a value that is not an object decodes as a
  `malformed` placeholder so the frame and each `notification_id` stay readable) and
  `credentialMetadataEncryptedResponse` (default false; set by the engine only for a
  JWE-decrypted response; a non-boolean reads as false). The credential DTOs print
  no credential and the response object prints no member.
  Receipt (`flow_complete`), once for the whole response and before anything is
  stored or a renewed batch replaced: the `org.siros.secret_seed` member must come
  from an encrypted response, the response must carry a `notification_id`, the
  member must be well formed (1-8 namespaces of at most 64 UTF-8 bytes, none the
  reserved `namespaces`, each seed exactly 32 lowercase hex characters), and the seed
  of `WalletConfig.secretSeedNamespace` (default `org.siros.nym_auth`) must open the
  `ssc` of EVERY credential (`SHA256(seed) == ssc`, constant time; mdoc: the one 32-byte
  bstr of the doctype namespace, SD-JWT VC: the one top-level `ssc` disclosure bound
  to the signed `_sd`). Any refusal fails the whole issuance: nothing is stored, the old
  batch of a renewal stays, `credential_failure` is sent once per `notification_id`, and
  the error names no value. Storage is unchanged: every credential of the response
  gets one `S.credentials[].metadata` entry per response member,
  `{type: <member>, value: <member verbatim>}`, in order (a keystore side map, never
  part of the stored credential JSON). `WalletConfig.secretSeedMetadataType` is replaced
  by `secretSeedNamespace`.
  Safeguards: the seed is STRIPPED from the response object before any merge into
  display metadata (`SecretSeedDelivery.stripped` / `mergeDisplay`: the issuer's
  public advertisement stays, the seed cannot enter), and a static test keeps every
  other reader of the object out. Issuer metadata advertises a seed by namespace names
  only (`credential_metadata["org.siros.secret_seed"] = {"namespaces": [...]}`,
  `CredentialDisplayMetadata.secretSeed`, `SecretSeedDelivery.classifyAdvertisement`):
  a configuration whose public metadata carries anything else there (a seed value, say)
  is malformed and not offered, and a completion for an advertising configuration that
  was not encrypted is refused. The wallet cannot itself ask for response encryption:
  the engine decides `credential_response_encryption` from the issuer's
  `credential_response_encryption` metadata; for an advertising configuration the engine
  must treat encryption as required (see the engine note in the PR).
  Replays and the WMP client: a REPLAYED `wmp.flow.complete` lists what it withheld in
  `redacted_members` (from `credential_metadata`, `credential_metadata_encrypted_response`,
  `refresh_token`, `dpop_jwk`, `dpop_key_id`; the credentials are kept, a live completion has no
  marker; both flow-complete DTOs decode it, an unreadable marker reads as everything withheld).
  A listed member is not recoverable: nothing is invented, reused from an earlier flow or
  substituted. A credential that needs a seed (it carries an `ssc`, or its configuration advertised
  one) in a completion whose metadata was withheld, or an advertised seed that did not arrive, fails the
  issuance with nothing stored; credentials of a replay that needs no seed are stored normally;
  renewal material is captured only when none of it is withheld, so a replayed batch is not
  renewable (re-issue). A seed over a deferred response is refused
  (`DeliveredResponseMetadata.deferredResponse`, false until the engine relays one). The SSE
  transport (`WmpHttpSseTransport`) now returns from `connect()` only once the stream is open (so it is
  connected before `wmp.flow.start` is sent), drops a replayed event id, sends `Last-Event-ID` on a
  reconnect, and no event data or decode error is ever logged (`WmpSession`, `WmpPeer` log the
  exception class only).
  Use: the internal `CredentialSecretSeedSource` seam is suspend and keystore-backed
  (`KeystoreSecretSeedSource`, reads the `org.siros.secret_seed` entry's
  designated-namespace seed); `handleCircuitZkDcApi` fetches the picked credential's
  seed for the ssc configs, the presenter re-verifies the commitment, and the wallet
  zeroes its copy. Guard tests keep the metadata out of logs, history, presentations
  and stored credentials. The keystores preserve every member of a credential entry
  they do not own, every unknown `S` and `settings` member and unknown container
  members.
- **Validator cleanup: a legacy `verifier_id_type` is accepted and ignored.**
  Rulebook v0.3 removed it from the request and implementations must not reject
  it. `verifier-id-type-forbidden` and `verifier-id-type-unregistered`, the
  `VerifierIdTypes` registry, the `RulebookCircuitZkValidator` constructor
  parameter and the vectors' `default_registered_verifier_id_types` /
  `options.registered_verifier_id_types` are removed (all new in this PR); the
  vectors now expect `ok`, with one proving a legacy parameter passes. The
  Swift port shares `spec/circuit-zk-validator-vectors.json` and needs the same
  change.

### Binary compatibility (this PR, against 0.x main)
The SDK is 0.x and `apiCheck` tracks every signature (`api/*.api` are dumped in
this PR); as with earlier 0.x releases (see the `ZkCircuitDescriptor` note
above), appended defaulted constructor and function parameters are source
compatible but change the JVM descriptors, so an already compiled consumer
must be rebuilt. Not binary compatible, by type (all source compatible unless
noted):
- `WalletConfig`: new trailing properties (circuit_zk, DC API, policy
  options, ordered `circuitZkVerifierIdTypes`, `secretSeedMetadataType`); `VerifierIdRegistry`,
  `VerifierIdSourceKind` and `WalletPolicyOptions.verifierIdSources` are new in
  this PR and were reworked (no released descriptor changes); the constructor, `copy` and `copy$default` descriptors change.
- `engine.CredentialResult` and `wmp.openid4x.CredentialResult` (released):
  trailing `credentialMetadata` and `credentialMetadataEncryptedResponse`, and
  they now implement `CredentialResultMetadata`; the constructor, `copy` and
  `copy$default` descriptors change (source compatible).
- Binary compatible, additive: `JweKeystore` / `WscdKeystoreAdapter`
  `getCredentialMetadata` and `setCredentialMetadata`;
  `CredentialResponseMetadataEntry`, `CredentialResultMetadata`,
  `FlowCompleteResult`, `SecretSeedCommitment` and
  `WalletConfig.DEFAULT_SECRET_SEED_METADATA_TYPE`.
- `RulebookCircuitZkValidator` / `CircuitZkRuleEnv` lose their `VerifierIdTypes`
  parameter: new in this PR, so no released descriptor changes.
- `TrustResult`: trailing `context`; constructor and `copy` change.
- `DCAPIRequest`: trailing `extensions` and related fields; constructor and
  `copy` change.
- `CredentialMatcher.MatchResult`: trailing `circuitZkPlan`; constructor and
  `copy` change. `CredentialMatcher.matchDcql` gains a trailing `circuitZk`
  (and client metadata) parameter; the old descriptor and `$default` go.
- `SirosWallet.handleDCAPIRequest` (both overloads): trailing
  `selectedCredentialIds`; the two-argument and consent-handler descriptors go.
- `SirosCredentialRegistry.refresh`: trailing `claimlessDoctypes` and
  `circuitZkCircuits`.
- `ZkCircuitDescriptor`: trailing `capabilities`.
- `CircuitZkCircuit`, `CircuitZkSupport`, `CircuitZkPresenter` (including
  `Request.secretSeed`, `CircuitZkFunctionWitness.secretSeed`,
  `CircuitZkWitnessKind.SECRET_SEED` and `NymConfigInfo.seedKind` /
  `NymSeedKind`, which replace `holderPrivateSeed`) and
  `HolderWitnessSource.circuitZkPresenter`: new in this PR, so no released
  descriptor changes.
- The generated matcher bindings (`uniffi.siros_dc_matcher_ffi.FfiCombination`,
  `FfiMatchOutcome`, `FfiMatchedCredential`) follow the 0.9.0 matcher AAR;
  they are not SDK API to build against.
- Binary compatible: `WalletException` is now `open`; `JweKeystore` and
  `WscdKeystoreAdapter` additionally implement `HolderWitnessSource`;
  `CredentialDisclosureGuard.register/unregister/requestsProtected(type, ...)`
  are additions.
No type was reworked to preserve the old descriptors; consumers rebuild against
this version.

### Changed (review follow-up)
- **`CredentialDisclosureGuard` is no longer last-writer-wins.** `SirosWallet`
  registers its `nonDisclosurePolicy` with the new `register(owner, policy)`
  (dropped by `unregister`, called from `destroy()`); the policy in force is the
  union of every live registration, so a second wallet with
  `NonDisclosurePolicy.NONE` cannot weaken a running one. `policy` still reads
  the policy in force; assigning it replaces all registrations (apps/tests).
  Binary compatibility: additive (`register`, `unregister`,
  `NonDisclosurePolicy.union`).
- **`WalletException` is now `open`** (binary compatible) so the DC API can
  raise `DCAPIPresentationDeclined(message, reason)`, a `WalletException`
  carrying a coarse `DCAPIRefusalReason`. The existing-format decline paths
  (untrusted verifier, no matching credential, no eligible copy, missing
  encryption key, no ZK proof system) now show the user the refusal dialog. The
  verifier response is unchanged (`access_denied` with the same description).
- `DCAPIRequestRules`: the `requiresSignedRequest` hook can only ADD
  requirements; a `circuit_zk` query is always signed and origin-bound.
- `circuit_zk` with a picker selection: a query the user's pick is not a
  candidate of is refused; the first-eligible fallback applies only when no
  selection was supplied.
- `AuthZENSource` reads go-trust #203's `context.verifier_ids` list of
  `{verifier_id_type, verifier_id, basis?}`. One distinct value of the type
  is used; several distinct values decline (the trust request carries no
  `verifier_id_type` hint; the wallet's ordered type list picks).
  (Trust is now evaluated after matching; the verifier still only sees
  `access_denied`.)

### Fixed (review follow-up 5)
- **`circuit_zk` over the DC API refuses a request carrying `transaction_data`.**
  The circuit branch has no transaction pipeline (validation, consent, hash
  binding), so it used to answer such a request with a proof the user never
  saw the transaction for. It is now refused before trust evaluation or any
  credential access (reason `UNSUPPORTED_REQUEST`; the verifier gets the bare
  `access_denied`). Known limitation until the circuit path implements the
  transaction pipeline.
- A copy used for a `circuit_zk` proof is no longer treated as consumed under
  `CredentialConsumptionPolicy.CONSUME_NON_ZKP` (the circuit path now passes
  the per-presentation ZK resolver to `eligibleInstances`).
- `WalletPolicyOptions.fromStored`: a stored verifier-ID source list with an
  unrecognised name (a source renamed or removed by an upgrade) falls back to
  the default instead of disabling every source; an empty string still means
  none.
- Finnish settings label: `KAMALA` (terrible) corrected to `VÄÄRÄ` (fake).

### Fixed (review follow-up)
- **The non-disclosure policy is ancestor-aware.** A policy protecting a nested
  path such as `address.secret` now also hides the `address` object from display
  and matching (`extractClaims`, `flattenClaimPaths`, `extractMdocClaims`), and
  a presentation refuses a disclosure whose claim path is protected, below a
  protected path, or an ancestor of one (the SD-JWT path is resolved from where
  the disclosure's digest sits in the credential; an unplaceable disclosure is
  refused if any protected path mentions its name). The mdoc element check is
  ancestor-aware too.
- **`circuit_zk` circuit selection no longer treats a circuit with
  `capabilities` or a `credential_type` as unrestricted.** Such a circuit is
  selected only when the shared matcher serves it (`CircuitZkServing`,
  `SharedCircuitZkServing`: the circuit and a claimless credential of the
  doctype are registered in a throwaway blob and the request matched; no
  capability rule is reimplemented), in `CredentialMatcher`, in
  `handleDCAPIRequest` and in `CircuitZkPresenter`. Without a matcher answer
  the circuit is not selected. Circuits without either keep the legacy
  `functions` filter.
- The DC API activity no longer logs request, response or error payloads
  (only sizes and status).
- Coroutine cancellation is no longer converted to a refusal or swallowed in
  `CircuitZkPresenter.present`, the circuit_zk trust call and
  `VerifierIdRegistry.resolve`.

## [0.20.5] - 2026-10-12

### Fixed
- **A wallet installation's OAuth Client Attestation instance key could be
  lost forever, silently failing every `sign_client_auth` after.**
  `ensureInstanceKeyId` persisted only the key's id, never the key itself
  for the software WSCD plugin - after a process restart the id it recalled
  named a key that plugin's in-memory state had already lost, and every
  later DPoP/PoP request for it failed `Key not found` for the rest of the
  account's life. It now verifies the recorded id is actually live in the
  keystore before trusting it, self-healing by regenerating (and this time
  persisting) the key whenever it finds a stale or missing one.
- **A login on a device whose local passkey cache doesn't carry the
  signing-in credential (reinstall, cleared app data, device migration) now
  recovers instead of failing outright with "PRF not supported by
  authenticator."** The credential itself can be perfectly healthy in the
  platform authenticator; the account's server-synced `privateData`
  container already carries the exact PRF salt/HKDF parameters it was
  registered with. A successful recovery heals the local account cache so
  the next login is a normal one-tap match again. `AuthProvider.getPrfOutput`
  gained a required `rpId` parameter (an empty one crashes Google Play
  Services' FIDO2 UI) and `KeystoreManager.unlock` a `prfSalt` parameter,
  threaded through to the newly-created container on first-time setup
  instead of a disconnected random salt.

### Added
- **VEGA (ZK) proof generation is noticeably faster on repeat
  presentations of the same credential+disclosure set.** `prep_prove`'s
  witness-setup output is now cached and reused (`VegaProofCache`), and
  speculatively prewarmed as soon as a verifier's request names its claims
  - well before the user approves anything - so that cost lands during the
  consent screen's dead time instead of the live proving path.

### Security
- **A request carrying OpenID4VP `transaction_data` is now refused instead of
  silently ignored.** The DC API path parsed the request and dropped
  `transaction_data`, and both engine transports ignored it on
  `sign_presentation`, so a payment-SCA request was answered with a
  presentation that bound no transaction and that the user never saw. All
  three paths now refuse with `TransactionDataError` before anything is
  signed (the DC API answers the verifier `invalid_transaction_data`). This
  is step 1 of the EC TS12 rollout; the handling itself follows.

### Removed
- **BREAKING:** `SirosWallet.deactivateWallet()`, `SirosWallet.setWalletInstanceStatus()`
  (both overloads), `BackendApiClient.revokeAllWalletInstances()`,
  `BackendApiClient.setWalletInstanceStatus()` (both overloads),
  `DeactivationOutcome` and `ERROR_ERASURE_INCOMPLETE`. They called
  `POST /user/session/instances/revoke-all` and
  `PUT /user/session/instances/{id}/status`, which the backend no longer
  serves. `listWalletInstances()` stays. The sample app's Devices screen is
  now a read-only list.
- **BREAKING:** the zero-argument, local-only `SirosWallet.deleteAccount()`. The
  name now belongs to the server-side deletion below; to forget a cached
  account without deleting it use `forgetAccount(accountId)` (unchanged, and
  the same name as in the Swift SDK and the web wallet's `forgetCachedUser`).
  A `DeprecationLevel.ERROR` stub of `deleteAccount()` stays for one release so
  existing callers get a compile error that says what to call instead.
- **BREAKING:** `WscdKeystoreAdapter.signVpToken(..., transactionData:
  List<TransactionDataItem>, ...)` and `TransactionDataItem`. The overload was
  never called and hashed a re-serialisation of the entry instead of the
  verifier's original string; use `KeystoreManager.signVpToken(..., kid,
  transaction: TransactionBinding)`.

### Added
- **Account deletion (SID-AUTH-06, go-wallet-backend#352).**
  `SirosWallet.deleteAccount(confirmation, stepUp)` authorises the deletion
  with a fresh passkey assertion (`BackendApiClient.deleteAccountBegin()` then
  `deleteAccount(challengeId, credential, confirm)`) and the typed
  confirmation `DELETE`. It returns a `DeleteAccountResult` instead of
  throwing for backend outcomes: `Deleted`, `CleanupPending`,
  `OperatorRequired`, `RetryNeeded`, and typed refusals (`StepUpFailed`,
  `StepUpExpired`, `ConfirmationRequired`, `NoPasskey`, ...). Only the first
  three wipe the device (keystore and credentials, presentation records,
  session, account registry, transaction log, caches, WSCD choices, local
  passkeys, DC API registry, every `WalletConfig.availableKeystores` manager
  and the AS session cookie, not only the default keystore and token cache);
  a failing store does not stop the rest and is reported in
  `LocalWipeReport`. `StepUpAuthenticator` lets an app supply the assertion;
  by default the wallet's own passkey provider is used. Needs a backend with
  go-wallet-backend#453.
- `KeystoreManager.resetLocalKeys()` / `Signer.resetLocalKeys()`: erase a
  signer's own in-process private key material (e.g. `UniFFISigner`'s
  softkey plugin), used by account deletion's device wipe above. Never a
  remote or hardware operation - a FIDO2 security key or an R2PS remote-HSM
  key is untouched. Default: no-op.
- `AuthServerClient.clearCookies()`: drop every stored session cookie
  (including the persisted `siros_auth_cookies` copy) locally, with no
  network call - `clearTokenCache()` alone never touched the cookie itself.
- Sample app: a settings action for account deletion (typed `DELETE`, passkey
  step-up, a message per outcome).
- **`IDVException.ChipDataUnverified` (`chip_data_unverified`, `errorCode` `idv_chip_data_unverified`):** facetec-api now refuses to issue a credential whose identity claims would have come from OCR of the printed page rather than from the document's cryptographically verified, trusted chip (sirosfoundation/facetec-api#85). Distinct from `ChipUntrusted`, which means the chip was verified but its signer is not on the trust list, so another document may work; this means there was no verified chip identity at all — a chip format the backend does not parse, such as an ISO 18013 driving licence, or a chip whose signed MRZ could not be read — so the user needs a passport or a national identity card. Until now the code reached the app as a `ProviderError` (`FaceTecIDVProvider`) or a generic `VerificationFailed` carrying the raw body (`RemoteIDVClient`). Adding a subclass breaks exhaustive `when`s over `IDVException`. The sample app has a message for it in every language it ships.
- **`IDVException.ChipPhotoMismatch` (`chip_photo_mismatch`, `errorCode`
  `idv_chip_photo_mismatch`):** facetec-api now refuses a scan whose face does
  not match the photo stored on the document's chip
  (sirosfoundation/facetec-api#77). Until now the code would have reached the
  app as a `ProviderError` (`FaceTecIDVProvider`) or a generic
  `VerificationFailed` carrying a raw body (`RemoteIDVClient`). Adding a
  subclass breaks exhaustive `when`s over `IDVException`. The sample app has a
  message for it in every language it ships.
- Sample app: a settings toggle for payment confirmation (EC TS12) requests
  applied at runtime, a consent dialog rendering the SDK's model (level 1
  prominent, 2 and 3 below, 4 omitted, unsigned-request warning), a
  transaction log screen, and its own wording for refusal reasons.
- **`transaction_data` (EC TS12 payment SCA) is wired into the engine
  WebSocket, WMP and DC API presentation paths.** With
  `transactionDataEnabled` on and a `transactionConsentHandler` registered
  the wallet validates the request, shows it through the handler (labels,
  `visualisation` levels, UI elements from the type metadata; refusing when a
  required label is missing), establishes the authentication factors through
  `authenticationFactorsProvider`, signs the key binding JWT with the
  transaction bound, and records every attempt in `transactionLogStore`
  (`getTransactionLog()`). The default factors provider establishes none, so
  SCA presentations are refused (`insufficientAuthenticationFactors`) until a
  provider that can justify two categories for the operation is registered
  (the WSCD manager does not report them yet, siros-wscd-manager#101/#102).
  The user is not asked to confirm a request the provider says it cannot
  satisfy (`AuthenticationFactorsProvider.canEstablish`). The DC API shows the
  confirmation in its own activity. Values and labels with control, bidi or
  zero-width characters are refused; for the built-in types the amount,
  currency and payee name are always level 1 whatever the metadata says.
- **`transaction_data` core (EC TS12), not yet reachable from any transport.**
  Strict decoding of each entry from its own `raw` (duplicate member names,
  invalid UTF-8 and orchestrator-hint disagreement are refused), SD-JWT VC
  only, SCA `category` check, type support, JSON Schema validation against
  the spec's four built-in schemas (embedded verbatim) or the type metadata's,
  hash algorithm choice, and `transaction_data_hashes` over the verifier's
  `raw` string (golden vectors reproduced). `KeystoreManager.signVpToken`
  gains a `TransactionBinding` overload (`jti`, `response_mode`, string
  `transaction_data_hashes_alg`, two-category `amr`); the unused
  `WscdKeystoreAdapter.signVpToken(..., TransactionDataItem)` overload, which
  hashed a re-serialisation, is removed.
- `WalletConfig.transactionDataEnabled` / `SirosWallet.transactionDataEnabled`
  (runtime flag, default `false`), `SirosWallet.transactionConsentHandler`
  and `isTransactionDataEffectivelyEnabled`; `TransactionDataError` with the
  cross-SDK reason codes; the wire members `raw`, `payload`,
  `transaction_data_hashes_alg` (array or string), `response_mode`,
  `credentials_to_include` and `features: ["transaction_data.v1"]` /
  `capabilities_offered.transaction_data`. Nothing is declared to the
  orchestrator yet: this build contains no `transaction_data` pipeline.
- **Typed IDV errors for facetec-api v0.15/v0.16 refusals:
  `IDVException.ChipUntrusted` (`chip_untrusted`),
  `IDVException.DocumentExpired` (`document_expired`) and
  `IDVException.SessionExpired` (`session_expired`),** with `errorCode`s
  `idv_chip_untrusted`, `idv_document_expired` and `idv_session_expired`.
  Until now these reached the app as a generic `VerificationFailed` carrying
  a raw body (`RemoteIDVClient`) or as `ProviderError` (`FaceTecIDVProvider`).
  Adding subclasses breaks exhaustive `when`s over `IDVException`. The sample
  app has a message for each, in every language it ships.
- **`FaceTecIDVProvider` documents facetec-api v0.16.0's session rules:** one
  `externalDatabaseRefID` on every request of a session, a single-use liveness
  proof that expires after 15 minutes (an expired or used proof is
  `liveness_failed`; restart from the face scan with a new
  `startVerification`), and session affinity across facetec-api replicas.
- **`FaceTecIDVProvider`: identity verification with the FaceTec 10 SDK**
  (#246). FaceTec 10 replaced the FaceScan/IDScan processors the SDK's
  FaceTec support was written against with one opaque blob relay, so the
  existing `FaceTecCaptureDelegate` could not run a scan with any current
  FaceTec SDK: its availability check called a method FaceTec 10 removed,
  and so always reported FaceTec unavailable. The new provider runs FaceTec's
  liveness → document scan (with NFC chip read) → photo match session in an
  invisible host Activity. It relays each blob to facetec-api's
  `/v1/process-request` with a per-session `externalDatabaseRefID`, and
  returns the credential offer facetec-api issues. facetec-api's refusal
  codes and FaceTec's session statuses map to `IDVException`s. Configure it
  with `FaceTecIDVConfig(processRequestUrl, authToken, deviceKeyIdentifier)`.
  As before, the app supplies the FaceTec AAR; the SDK reaches it by
  reflection. The FaceTec code now has unit tests, including a check of every
  reflected class and method against a real FaceTec 10 AAR. That check runs
  where one is available (`FACETEC_SDK_AAR` or the Gradle cache) and is
  skipped elsewhere. The sample app uses the new provider
  (`-PfacetecDeviceKeyIdentifier=...`), and now shows its localized messages
  for IDV error codes.
- **`IDVException.DocumentChipNotVerified`: a refused issuance because the
  document's NFC chip was not read and authenticated.** facetec-api now
  issues nothing without an authenticated chip read
  (sirosfoundation/facetec-api#65) and refuses with an `nfc_*` code.
  `RemoteIDVClient` turns such a 422 into this exception, with `reason` set
  to the code and `errorCode` to `idv_<code>`, instead of a generic
  `VerificationFailed` carrying the raw body. Its `/v1/id-scan` endpoint
  only tells verified from not, so the reason there is always
  `nfc_skipped`; any other `nfc_*` code a backend sends maps the same way,
  and the sample app has a message for each.

### Changed
- **Legacy `/user/*` webauthn auth is now gated behind an explicit config
  flag instead of being auto-detected per backend.** `SirosWallet` used to
  probe the AS's login-begin endpoint on first connect and fall back to
  the legacy flow on a 404 - an extra network round-trip on every first
  login/register, and an implicit runtime guess for something this
  security-sensitive. go-wallet-backend is retiring the legacy HMAC
  session tokens (`as.legacy.enabled=false` now answers legacy endpoints
  with HTTP 410 `legacy_tokens_disabled`), and every backend this SDK
  talks to already runs the new AS, so the probe is gone. Added
  `WalletConfig.useLegacyAuth` (default `false`): every wallet talks only
  to the new AS unless a host app deliberately opts a pinned/old backend
  in (#235).
- **ZK (Vega) presentations were always declined, regardless of which
  credentials the wallet held.** `SharedDcqlMatcher` never told the
  shared DCQL matching engine what ZK proof systems this wallet can
  satisfy - the capability registration call (`addZkSystem`) was only
  ever made for DC API/OS-picker registration, not for the direct
  `openid4vp://` deep-link presentation path, so a `mso_mdoc_zk` request
  was declined outright even when a genuinely matching credential was
  present. Fixed by threading the wallet's registered ZK systems
  (`SirosWallet.zkSystemIds`) into `SharedDcqlMatcher.evaluate` too.

### Deprecated
- **`FaceTecCaptureDelegate`**: it targets the FaceTec 9 API and cannot run
  with FaceTec 10 (#246). Use `FaceTecIDVProvider`.

## [0.20.3] - 2026-09-29

### Fixed
- **CI: a GitHub Packages publish failure no longer blocks the Maven Central
  publish.** 0.20.2's Maven Central Portal publish never ran because a
  single module's GitHub Packages upload hit a transient 409 Conflict
  (most likely a network retry racing its own earlier success), which
  stopped the release job before it ever reached the Maven Central step.
  The two publish targets no longer gate each other; a genuine GitHub
  Packages failure still fails the job rather than being silently masked.
- **`did:`-scheme trust evaluation now fails closed on a denied `/v1/resolve`
  decision, and correctly resolves DID issuers.** `/v1/resolve` is itself
  an AuthZEN evaluation - a denied response (`decision: false`) could
  still carry a usable DID document, so a signature that happened to
  verify against it was being accepted regardless of the decision.
  Separately, `requires_resolution` for a `credential_issuer` never
  carries a `request_jwt` (OID4VCI issuance has no signed request object
  to verify one against, unlike OpenID4VP presentation), but both trust-
  evaluation paths required one unconditionally, failing every DID issuer
  resolution before `/v1/resolve` was ever called. Also closes a
  fragment-only verification-method matching gap: comparing only the
  fragment after `#` let a verification method belonging to a completely
  different DID match if it happened to share the same fragment as the
  request's `kid` - full, normalized identifiers are now compared instead.

## [0.20.2] - 2026-09-29

### Fixed
- **Presentation consent screen now shows a verified identity when there's
  no declared display name.** The backend no longer trusts/caches an
  unvalidated client-supplied `client_metadata.client_name` for the
  verifier consent screen, so a `null` verifier name is now common. The
  WMP credential-matching path never read back the `TrustResult` already
  cached for the flow, so the consent screen got neither a display name
  nor a fallback. Fixed by wiring the cached `TrustResult` through to
  `PresentationRequest`, with the consent screen falling back to the
  verified `client_id`/DID/certificate subject, labeled "Verified
  identity", when there's no declared name (#218).
- **`did:`-scheme verifiers can now be resolved when the engine defers to
  the frontend.** go-wallet-backend sets `requires_resolution: true` /
  `request_jwt` / `resolution_subject_id` on a trust evaluation when it
  cannot resolve a `did:`-scheme verifier's key material itself (no
  verifier PDP configured). This SDK previously ignored those fields
  entirely. Added `BackendApiClient.resolveKey` (`POST /v1/resolve`,
  `subject_type: "key"`) and `SirosWallet.resolveDidKeyMaterial`, which
  resolves the DID document and verifies `request_jwt` against each
  `verificationMethod`'s `publicKeyJwk` (EC/P-256, RSA, and Ed25519/EdDSA
  keys), failing closed if resolution fails, no usable verification
  method is found, or the signature doesn't verify (#219).

## [0.20.1] - 2026-09-28

### Fixed
- **DCQL matching now sees every nested claim path.** A verifier's query for
  a nested claim (e.g. `registered_address.full_address`) could fail to
  match a credential that genuinely has it, reported as "you do not have
  any credentials that match this request" against a real `eucc`
  credential. `SharedDcqlMatcher` (the shared Rust engine's input) built
  its claim list from `CredentialUtils.extractClaims`, a *display* function
  that only exposes a nested claim if the credential's issuer type
  metadata (VCTM) explicitly declares that exact sub-path, and even then
  collapsed it into one dotted display string that a naive re-split could
  not tell apart from a literal dot in a claim name. `flattenClaimPaths`
  now walks a credential's merged SD-JWT/JWT payload directly, independent
  of VCTM coverage, with real path arrays throughout. (#215)

- **The engine WebSocket no longer reconnects every few seconds in
  production.** Its ping interval was hardcoded to 30s on both client and
  server, on the assumption that any intermediate proxy/load balancer's
  idle timeout would be at least 60-120s; production Fly.io deployments
  actually close an idle connection after ~5-6s, so the connection was
  silently reconnecting continuously and could occasionally kill a flow
  mid-flight. The interval is now 3s by default and server-configurable -
  go-wallet-backend reports its own value to the client right after
  authentication, so the two sides never have to independently guess a
  number that happens to agree. (#213)

## [0.20.0] - 2026-09-21

### Fixed
- **A credential is matched on the vct it carries, not on its metadata.**
  DCQL matching read `credential.metadata?.vct`, which is a rendering
  artefact rather than the credential's identity: it is absent until an
  issuance flow has an offer to build it from, and the hydration pass that
  repopulates it skips any credential whose metadata is already real. A
  freshly issued credential could therefore be present, valid, correctly
  typed and presentable, and still match nothing. Seen live: an EBW-OID
  credential carrying `vct: uri:eu.ebw.oid.1` matched 0 candidates against a
  query naming exactly that, while the PID beside it matched.

  `CredentialUtils.vctOf` reads the credential first and the metadata copy
  second, and all four places that declare what a credential *is* now use it:
  `CredentialMatcher`, `SharedDcqlMatcher` (the shared Rust engine's input),
  and the two DC API registration paths `SirosCredentialRegistry` and
  `StockEntryBuilder` — the last two decide what the OS picker matches a
  request against, and previously passed a null vct and an empty string
  respectively. (#208)

## [0.19.0] - 2026-09-21

### Added
- **Local or remote mdoc trust evaluation is now a choice, per registry.**
  `MdocTrustEvaluationMode` — `REMOTE_WITH_LOCAL_FALLBACK` (the default, and
  what every previous release did), `REMOTE_ONLY`, `LOCAL_ONLY` — selectable
  independently for RICAL readers and VICAL issuers via
  `WalletConfig.readerTrustEvaluationMode` and `issuerTrustEvaluationMode`.
  The local path is deliberately the weaker of the two (plain X.509 path
  validation, no RICAL/VICAL CBOR parsing, no `trustConstraints`, no
  per-certificate `docType`), so which one runs is a security decision;
  `REMOTE_ONLY` is for a deployment that would rather deny a presentation than
  accept one on the weaker check.
  - `WalletConfig.preferLocalReaderTrustEvaluation` and
    `preferLocalIssuerTrustEvaluation` keep working and keep their meaning
    (`true` is `LOCAL_ONLY`), and are deprecated. An explicitly chosen mode
    always wins over them — read `effectiveReaderTrustEvaluationMode` /
    `effectiveIssuerTrustEvaluationMode` for the resolved value.

### Fixed
- **A trust evaluation that fails closed is no longer answered from the
  cache.** `evaluateTrustDirect` — the DC API and engine-relayed path — fell
  back to the local roots on *any* exception, so a backend that was reachable
  and refused the caller silently downgraded to the weaker check, and both of
  its callers would then answer from a positive `TrustCache` entry with no
  current remote evaluation at all. The refused-versus-unreachable rule now
  applies on that path too, and the two fail-closed cases raise
  `TrustEvaluationFailedClosedException`, which both callers honour ahead of
  the cache lookup. The cache keeps its degraded mode for the one failure it
  was meant for: an unreachable backend under `REMOTE_WITH_LOCAL_FALLBACK`.
- **An SD-JWT is no longer parsed as an mdoc.** `buildWith` called
  `parseMdocDocument` for every credential regardless of format; an SD-JWT's
  `.` separators hit the base64url decoder and threw, once per SD-JWT per
  registry refresh — and the registry refreshes on every credential change and
  every flow. The fallback was right, but the stack traces drowned out genuine
  issuance failures on a real device. The docType choice moves into
  `docTypeFor`, which parses only for `mso_mdoc`; a *genuine* mdoc that fails
  to parse still warns. (#204)
- **A credential offer URI with no authority is read correctly.** RFC 3986
  allows `openid-credential-offer:?credential_offer=…` with no `//`, and
  issuers emit it. `java.net.URI` calls that opaque and reports no query, so
  every parameter was invisible and the whole URI was handed to the engine as
  if it were the offer JSON. The query is now read from the scheme-specific
  part for an opaque URI.
- **A credential offer arriving on the wallet's own callback is recognised.**
  A same-device offer chooser delivers an offer through the registered
  redirect URI, where the classifier knew an authorization code and a
  presentation request but not an offer, so it returned `Unknown` and apps
  sent it down the presentation flow. It is now classified as an offer, after
  the authorization-code case, which still wins.

### Changed
- **A wallet lifecycle refusal now says whether it ends one device or the
  whole wallet.** SIROS adopts the EUDI wallet-unit lifecycle semantics
  exactly: revoking one instance ends that device and nothing else, and only
  deactivating the wallet is terminal. `WALLET_REVOKED` answered both and only
  the human-readable message differed, so the SDK took the one safe reading
  and kept the cached account on every refusal. go-wallet-backend#340 adds a
  machine-readable `scope` (`instance` / `wallet`), and this release consumes
  it as a third refusal, `DEACTIVATED`, alongside `SUSPENDED` and the now
  strictly per-instance `REVOKED`. Only `DEACTIVATED` forgets the cached
  account.

## [0.18.0] - 2026-09-17

### Fixed
- **The self-driven re-login no longer reuses a cut-off token.**
  `AuthServerClient` caches access tokens independently of `AuthTokens`, so
  clearing the latter left the pre-cut-off token to be served from that cache
  and refused with `401` on first use. The re-login now calls the new
  `AuthServerClient.clearTokenCache()`, which drops cached tokens without
  ending the session the way `logout()` would.

### Added
- **Wallet instance lifecycle: the SDK now speaks the whole protocol**
  (SID-AUTH-06, go-wallet-backend#319). The backend grew a token cut-off, an
  erasure retry and a passkey-ownership check on top of the instance API the
  SDK already called; the client side of each of those is here.
  - `WalletState.LifecycleBlocked(reason, message, cachedAccounts)` - a
    blocked wallet is a state, not an error. Entered from `login()`,
    `unlockKeystore()`, `resumeSession()` and from the SDK's own re-login
    whenever the authorization server answers `403` with `WALLET_SUSPENDED`
    or `WALLET_REVOKED`. Neither reason discards anything local - see the
    correction under **Changed** for why `WALLET_REVOKED` is not proof the
    wallet was erased - and the state carries the backend's own message so
    the app can tell the user which case it is.
  - **One self-driven re-login after a token cut-off.** Any lifecycle change
    refuses every token issued before it, so the reauthentication signal now
    drops the tokens, API client and engine session and attempts `login()`
    exactly once - never in a loop. A lifecycle `403` there goes straight to
    `LifecycleBlocked`, a success continues as a normal login, anything else
    is the existing error path. `WalletEventListener.onReauthenticationRequired`
    still fires first for hosts that drive their own prompt.
  - A successful `setWalletInstanceStatus` write re-logs in the same way, so
    suspending *this* device's own instance lands in
    `LifecycleBlocked(SUSPENDED)` rather than surfacing later as a stray 401.
  - `409 ERASURE_INCOMPLETE` is retried per the protocol: five attempts, 1 s →
    8 s, identical body. A `401` after such a `409` is the acting token being
    dropped with the erased key material and counts as complete.
  - `403 CREDENTIAL_NOT_OWNED` at WIA generation retries the request once
    without `credential_id` and clears the stale id, with a warning. The first
    link recorded for an instance wins, so the SDK never guesses another one.
  - `WalletInstance.isThisDevice` and `SirosWallet.thisInstanceId` - the
    instance-key JWK thumbprint the SDK already sends as `wallet_instance_id`
    - so a Devices screen can mark this installation and warn before
    suspending it.
  - Optional `WalletEventListener.onWalletLifecycleBlocked(reason, message)`,
    with a no-op default.
  - **Security: the instance key now survives a logout.**
    `SessionStore.clearAccount()` deleted `instanceKeyId`, so the next login
    minted a new key and registered a **new, active** backend wallet instance.
    A *suspended* installation could therefore walk away from its own
    suspension simply by logging out and back in. Only `clearAll()` (a factory
    reset) drops it now.
  - A session generation makes the self-driven re-login happen once per
    *session* rather than once per call (late 401s from requests issued before
    the cut-off can no longer each start another), refuses it when there is no
    session left to replace, and aborts it when the caller logged out or
    destroyed the wallet while the old session was being torn down.
  - A lifecycle block tears the session down locally instead of calling
    `logout()`: the unawaited `DELETE /auth/session` could otherwise land
    after the retry the app makes once a suspended instance is reactivated,
    invalidating the session that retry had just established.

- **Sample app: a Devices screen and a blocked-wallet login screen.**
  Settings → Devices lists this account's wallet instances (this-device badge,
  status, key storage, last attested, reason) with per-row Suspend /
  Reactivate / Remove and a footer that deactivates the wallet behind a typed
  confirmation, reporting whether the backend confirmed the erasure. The login
  screen renders `WalletState.LifecycleBlocked` as its own screen - suspended
  explains and offers a retry, revoked explains and offers a fresh enrollment -
  instead of a generic error. Strings in `res/values*/strings.xml` and the
  Transifex source `assets/i18n/en.json`.

### Changed
- **Correction: `WALLET_REVOKED` no longer forgets the cached account.** The
  design assumed that code meant the wallet had been deactivated and erased.
  It does not: the backend returns it for the login gate of a *single* revoked
  instance too, and only deactivates the wallet when the **last** non-revoked
  instance is revoked - the user's other devices keep logging in either way,
  and only the human-readable `message` distinguishes the two. Forgetting the
  account on a per-instance revocation destroyed the other passkeys that still
  worked. Both refusal reasons now end the session, keep the cached account,
  and show the backend's own message; re-enrollment is the user's call.
  `deactivateWallet` is the one place that still forgets the account, where
  the caller asked for it and the outcome is unambiguous.
- **Source-breaking: `WalletState` has a new subclass.**
  `WalletState.LifecycleBlocked` means an exhaustive `when` over `WalletState`
  no longer compiles without a branch for it (the sample app needed one). Add
  a branch, or an `else`, when upgrading.
- **`SirosWallet.deactivateWallet` and `BackendApiClient.revokeAllWalletInstances`
  return `DeactivationOutcome(revoked, complete)`** instead of a bare count.
  The revocations stand even when the backend's erasure cascade did not
  finish, so the local account is forgotten either way and `complete` is what
  the app tells the user (an incomplete erasure leaves residual server-side
  data for an administrator to clean up).
- **`setWalletInstanceStatus` takes a typed `WalletInstanceStatus`** on both
  `SirosWallet` and `BackendApiClient`. The `status: String` overload is
  deprecated and kept for one release; it rejects a value the backend would
  refuse instead of sending it.
- `AuthException` carries the server's user-facing `serverMessage` separately
  from its developer-facing `message` - it is what tells a suspended wallet
  from a revoked one for the user. (Binary-incompatible for direct
  constructor callers; source-compatible.)

## [0.17.0] - 2026-09-17

### Fixed
- **A presentation the wallet cannot satisfy now fails immediately instead of
  stalling** (go-wallet-backend#335). The WMP transport's match handler
  ignored the verifier's DCQL query and answered with every stored
  credential, so a wallet holding an mDL and no PID claimed a full match set
  for a PID request; it now runs the same `CredentialMatcher` as the other
  transports. When nothing matches, the wallet sends the engine's
  `credentials_matched` action with an empty match set and a reason, which
  ends the flow at once with `NO_MATCHING_CREDENTIAL` naming the credential
  types the verifier asked for - instead of sitting at credential selection
  until the five-minute user-interaction timeout, or reporting a decline the
  user never made. Needs go-wallet-backend#336 on the engine side; against
  an older engine the extra action is ignored and behaviour is unchanged.
- `no_match_reason` is carried on the wire by both transports
  (`WalletEngineSession.sendMatchResponse` gained the parameter; the WMP
  profile dropped the field entirely).
- An issuance parked on `authorization_required` because it required a
  presentation that then failed this way is reported to the app as failed
  too, rather than silently waiting out its own timeout.

### Added
- `CredentialMatcher.requestedCredentialTypes` - the credential types a DCQL
  query asks for (`vct_values`/`doctype_value`), for explaining what is
  missing.
- `WalletEngineSession.sendCredentialsMatched`.

## [0.16.0] - 2026-09-17

### Changed
- `siros-wscd-manager` 0.8.1 -> 0.9.1: key ids minted by the softkey and
  FIDO2 plugins are now RFC 7638 JWK thumbprints (existing ids keep
  resolving); FIDO2 plugin state restored via `registerFido2PluginWithState`
  now rebinds its keys to the plugin, so they no longer fall through to the
  default plugin after a restart.

## [0.15.0] - 2026-09-16

First release whose native crate dependencies are all on Maven Central, so
`mavenCentral()` alone resolves the SDK; and the first to ship the bridge
capability vocabulary (`bridge-capabilities-0.15.0.{json,ts}` attached).

### Added
- **Bridge capability vocabulary** (`spec/bridge-capabilities.json`): the
  capability descriptor a web-view wrapper app advertises to the page it
  hosts, shaped like WMP's capability map. Generated into
  `org.siros.sdk.transport.bridge` (`BridgeCapabilityId`, one parameters
  class per capability, `BridgeDescriptor`, `BridgeDescriptorBuilder`), into
  Swift for siros-sdk-swift, and into TypeScript attached to each release
  for the frontend's bridge contract package. CI fails if the generated
  files drift from the spec. See `spec/README.md`.
- README: consuming the SDK now needs only `mavenCentral()` - the five native
  crate AARs are on Central as of 2026-09-10 (backfilled; their release
  workflows publish there on every tag).
- `docs/TWO-APIS.md`: the SDK's two entry points - the orchestrated API
  (`SirosWallet`) and the low-level, flow-free composition of keystore, auth
  and credentials for hosts that run the OID4VCI/OID4VP flows themselves -
  with the composition a web-view wrapper uses for native ZK proving and
  proximity, and what the low-level API deliberately leaves out.
- `.github/actions/central-publish`: signs and uploads one AAR + POM to the
  Central Portal, completing the POM with Central's required metadata and
  attaching sources/javadoc jars. For the SDK's native crate dependencies
  (siros-wscd-manager, siros-dc-matcher, zk-cred-*), which publish a
  hand-rolled POM rather than through Gradle; `central-backfill-native.yml`
  republishes already-released versions from GitHub Packages, so a consumer
  of the SDK needs only `mavenCentral()`.

### Changed
- Maven Central deployments publish automatically once validated
  (`publishingType = AUTOMATIC`); 0.14.0 was published by hand from the portal.

## [0.14.0] - 2026-09-10

First release published to **Maven Central** as `org.siros:siros-sdk-*` with
`org.siros:siros-sdk-bom` - the first public SDK release. Otherwise identical
to 0.13.0.

### Added
- Publication to **Maven Central** on each release tag, via the Central Portal
  publisher API (Nmcp): all eight modules plus the BOM as one signed
  deployment. Artifacts are signed with the SIROS Foundation SDK signing key
  (`1877CD169960F999CB7B138AB3BA2844F54BCB99`, on keyserver.ubuntu.com and
  keys.openpgp.org). Each artifact gains a `-javadoc` jar (a pointer to the
  Dokka reference; Central requires the file). GitHub Packages publication
  continues unchanged.

## [0.13.0] - 2026-09-10

First release published to Maven (GitHub Packages) as `org.siros:siros-sdk-*`
with `org.siros:siros-sdk-bom`. The 0.12.0 tag (2026-09-07) never rolled this
section, so some entries below shipped in 0.12.0 already; everything since
0.11.0 is here.

### Fixed
- `startIssuance(offerUri)` unpacks `credential_offer` / `credential_offer_uri`
  from any scheme (`haip-vci://`, an upper-cased scheme from a QR code, an
  issuer's `https://` redirect page), not only from `https://` - the engine
  itself only unpacks lowercase `openid-credential-offer://`, so a `haip-vci`
  link previously reached it as the raw offer. The decision is the new
  `resolveIssuanceStart`, shared with the offer-display lookup.

### Added
- Circuit lifecycle for ZK proving. `ZkCircuitClient` takes a `cacheDir`
  and keeps fetched artifacts on disk under their catalog-published SHA-256
  (verified on every read as well as every download), and descriptors
  network-first with the cached copy serving when every source fails - so a
  circuit is fetched and verified once per device and a proof works with no
  network. `ZkProverResidency` bounds the process to one loaded prover
  (Longfellow circuit or Vega prover key, 100+ MB of native memory each):
  `LongfellowZkProofSystem` and `VegaProofSystem` take one, `ZkMdocPresentation.standard`
  shares one between them, and `ZkMdocPresentation.releaseProvers()` drops
  it. `SirosWallet` wires the cache under the app's `cacheDir` and releases
  the prover on `TRIM_MEMORY_UI_HIDDEN` / `onLowMemory`; a proof in flight
  finishes first. Replaces the two unbounded per-system prover maps.
- `org.siros.sdk.keystore.ZkMdocPresentation`: zero-knowledge presentation
  of a stored mdoc credential with no wallet and no Activity - resolve the
  verifier's `zk_system_type` list against the registered proof systems,
  run the prover, and assemble the `zkDocuments` DeviceResponse CBOR. Takes
  credential bytes, a session transcript, requested claims, an optional
  verifier identity and a `ZkWitnessSigner`; the device key never enters
  it. `SirosWallet.zkPresentation` exposes the wallet's instance, and both of
  the wallet's ZK paths (DC API and `sign_presentation`) now go through it.
  The assembly used to be a private method of `SirosWallet`.
- Public-API dumps (`sdk/<module>/api/<module>.api`, Kotlin
  binary-compatibility-validator) for every published module, checked by
  `apiCheck` in CI. An intended signature change is recorded with `apiDump`
  and reviewed as a diff.
- Maven publication. Every `:sdk:` module publishes `org.siros:siros-sdk-<module>`
  (AAR, sources, POM with BSD-2-Clause/scm metadata, Gradle module metadata)
  plus `org.siros:siros-sdk-bom`, to GitHub Packages on each release tag;
  `publishToMavenLocal` works for local consumers. The version is
  `sdkVersion` in `gradle.properties`, overridden from the tag in CI. The
  release workflow's publish step used to be a no-op (`|| echo skipping`)
  and now fails loudly instead.
- The platform components a host app needs for DC API and NFC engagement now
  ship in the SDK and are merged into the app manifest automatically:
  `org.siros.sdk.wallet.dcapi.DCAPIGetCredentialActivity` (the Digital
  Credentials API `GET_CREDENTIAL` entry point, translucent theme
  `Theme.SirosSdk.DcApiHost`, GPM privileged-app allowlist) and
  `org.siros.sdk.keystore.mdoc.MdocHostApduService` (ISO 18013-5 §9.2.1 NFC
  static handover, with its `host-apdu-service` descriptor). A host app
  keeps `WalletSessionHolder` pointed at its unlocked wallet and sets
  `ActiveEngagement.handoverSelectBytes` while an engagement is shown, and
  declares nothing else. Both were previously sample-app code every
  integrator would have had to copy.
- `org.siros.sdk.keystore.OkHttpR2psTransport`, the default
  `R2psTransportProvider`, moved into the SDK from the sample app (Swift
  counterpart: `URLSessionR2psTransport`).
- Wallet instance lifecycle (SID-AUTH-06, go-wallet-backend#319):
  `SirosWallet.listWalletInstances()`, `setWalletInstanceStatus()` and
  `deactivateWallet()` (revokes every instance server-side, then forgets the
  local account), backed by the new `WalletInstance` type and
  `BackendApiClient` methods. WIA generation now sends the logged-in passkey's
  `credential_id` so the backend can link the instance to the passkey.
  `AuthException.errorCode` now carries the AS's error code, so a 403
  `WALLET_SUSPENDED` / `WALLET_REVOKED` login refusal is distinguishable
  from a plain authentication failure.

- Answer the engine's `sign_client_auth` sign request (go-wallet-backend#317,
  wallet-frontend#282) on both the legacy engine transport and WMP: sign the
  RFC 9449 DPoP proof and a fresh OAuth client attestation PoP for each
  request with the instance key - the same key the Wallet Instance
  Attestation binds as `cnf` - and report it as `dpop_key_id`, so the
  DPoP-bound token is bound to the attested key and no PoP is ever replayed.
  `KeystoreManager.generateDPoPProof` is the new keystore primitive
  (`JweKeystore` and `WscdKeystoreAdapter` implement it). `dpop_key_id` from
  `flow_complete` is persisted with the refresh token
  (`CredentialRefreshTokenEntry.dpopKeyId`) and presented back on renewal.
  The WMP sign sub-flow also answers `request_attestation` now. Requires a
  backend with go-wallet-backend#318; older backends never send the action.

### Changed
- `WalletSessionHolder` moved from the sample app to
  `org.siros.sdk.wallet.dcapi`; `ActiveEngagement` to
  `org.siros.sdk.keystore.mdoc`. The SDK's own strings are prefixed `siros_`
  and can be overridden by a host app by name.

## [0.11.0]

Highlights since v0.10.0 (1 commit). Sample app: versionName 0.11.0, versionCode 11.

### Fixed
- NFC static handover: send the mandatory "Complete List of 128-bit Service
  UUIDs" AD (type `0x07`) in little-endian byte order, sending only the
  single UUID matching the LE-Role-preferred mode - a real reader rejected
  a 2-UUID AD outright and otherwise saw no UUIDs at all in our handover
  message (#147)
- BLE central-client mode: restart the scan window at the moment a real NFC
  tap actually completes handover, instead of trusting a window that
  started when the presentation screen mounted - the first scan attempt
  reliably timed out before a real tap completed (#147)
- BLE central-client/peripheral-server: distinguish a peer's own
  session-termination status from an unexpected data-carrying message once
  the session is already established, replying only in the latter case
  (#147)
- BLE central-client mode: add a grace delay before signaling end-of-transfer
  after the final response chunk - sending it immediately raced a real
  reader's background verification thread (#147)

## [0.10.0]

Highlights since v0.9.0 (1 commit). Sample app: versionName 0.10.0, versionCode 10.

### Fixed
- Register `mdoc-openid4vp://` (ISO 18013-7 Annex B's mdoc-specific OpenID4VP
  scheme) in the manifest's intent-filter and `DeepLinkClassifier` - a link
  using this scheme was silently dropped as `Unknown` before reaching the
  app at all, since Android has no intent-filter to route it through
  (#145)

## [0.9.0]

Highlights since v0.8.0 (16 commits). Sample app: versionName 0.9.0, versionCode 9.

### Added
- DC API/OpenID4VP: run the shared DCQL matching engine alongside the built-in
  matcher, then let it decide which credentials actually qualify (#138, #140)
- Delete button next to Renew on fully-exhausted ("shadow") credential cards -
  previously the only way to remove one was renewing it first
- Wired RICAL reader-trust controls into the in-session Settings tab (#129)

### Fixed
- BLE peripheral-server mode: fixed a permanent-hang bug where a stale session
  from a prior connection attempt silently swallowed every retry with no
  response and no completion callback, leaving the presentation screen stuck
  indefinitely - added a bounded overall timeout and an explicit session-
  termination status instead of silently dropping late messages (#143)
- BLE: both roles now report failure when their own connection attempt never
  completes, instead of hanging forever waiting for the other role (#135, #137)
- `eligibleInstances` (and the credential-list "shadow" display state) now
  also checks signing-key availability, not just consumption count, so a
  credential with a lost key can no longer masquerade as usable (#139)
- A `null` `kid` on a stored credential no longer silently masks a lost key
  binding (#142)
- The default ("softkey") WSCD plugin's private keys now correctly survive an
  app restart - a JSON-shape mismatch at the Rust/Kotlin FFI boundary
  (`UniFFISigner.exportPrivateKeypairs()`) was silently dropping every
  generated key before it ever reached persisted storage, making any
  softkey-issued credential look "shadow" (no available key) after the very
  next cold start
- A property-ordering bug (`fido2RegisteredTransport` read before its own
  declaration during `wallet`'s eager construction) silently degraded FIDO2
  plugin registration to a stateless instance every cold start
- `SessionStore.privateDataJwe` now persists with a blocking, durable write
  instead of `SharedPreferences.apply()`'s async flush, closing a window
  where a hard-kill shortly after credential issuance could lose the
  just-written encrypted key container
- Engine WebSocket: disconnect a prior session before reconnecting, instead of
  leaking a duplicate concurrent client (#141)
- DC API/OpenID4VP x5c trust checks now have a local-anchor fallback path
  (#132), and a decline now returns a real structured OpenID4VP error
  response instead of an opaque exception (#130)
- Fail closed on an explicit trust-evaluation denial rather than falling back
  to local validation (#127)
- CI: trigger the Play Store upload from the tag, not `release: published`
  (#128)

### Changed
- DC API registration now lives in the SDK, on our own matcher (Phase 6, #131)
- Target API 36 (Android 16) (#134)

## [0.8.0]

Highlights since v0.7.0 (12 commits). Sample app: versionName 0.8.0, versionCode 8.

### Added
- `VegaProofSystem`: real Vega ZK mdoc proving, end-to-end tested against a live
  verifier on device (#116)
- `BbsProofSystem`: the blind BBS presentation path (#117), plus the wallet's half
  of blind BBS issuance (#123)
- Our own DC API credential matcher, Phase 1, behind the `-PcustomDcMatcher` build
  flag (#118)
- VICAL-based issuer-trust evaluation for mdoc presentation (#114)
- Sample app: a "Computing proof…" indicator during Vega ZK proof generation, so the
  multi-second prove step is no longer a silent freeze (#124)
- `prepProve`/`prove` timing logs for ZK proof generation (#119)

### Changed
- `ZkProofSystem` generalized beyond mdoc-only, so non-mdoc credential formats can
  plug into the same proving interface (#115)
- `zk-cred-vega` bumped to 0.0.5 (r12 circuit revision) (#119, #125)
- Sample app requests `largeHeap`, which the Vega prover-key decompression needs (#120)

### Fixed
- Circuit decompression no longer double-buffers the decompressed artifact, roughly
  halving peak memory for both Vega and Longfellow (#122)
- AndroidSVG full-bleed `<image>` dark-band mis-render in credential logo previews (#121)
- BLE session-establishment callback race during proximity presentation (#114)
- Blank logo square for SVG credential logos (#114)

## [0.1.0]

### Added
- Initial SDK with 7 modules: transport, auth, keystore, flow, credentials, wallet, passkey-provider
- Sample app demonstrating registration, login, issuance, and presentation flows
- CI pipeline with build, test, and coverage gate (25%)
- CONTRIBUTING.md and ARCHITECTURE.md

### Fixed
- WmpSessionException and WmpTimeoutException now extend SirosException
- Redacted credential IDs and session UUIDs from log output

---

Releases v0.2.0 through v0.7.0 predate this changelog being kept up to date; their
notes are auto-generated on the corresponding
[GitHub release](https://github.com/sirosfoundation/siros-sdk-kotlin/releases).
