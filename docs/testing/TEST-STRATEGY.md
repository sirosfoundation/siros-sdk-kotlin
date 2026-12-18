# SDK test strategy — exhaustive automated testing + per-release fuzzing

Status: wave 1 is merged; wave 2's wallet harnesses and full WMP-vector seed
corpora are implemented here. The program's remaining scope is tracked in the
linked issue; this document is the design and the platform research behind it.

## Where we are today

The JVM unit-test backbone is strong: ~2,500 tests across every module, with
verbatim cross-repo vectors (WMP, privatedata-spec, TS12 hashes), a fixed-seed
in-repo fuzz loop (`EcdsaSignaturesFuzzTest`), API-diffing (`apiCheck`), and a
25% coverage gate. But four structural gaps keep the suite from being
*exhaustive*:

1. **Instrumentation tests never run in CI.** 19 `androidTest` files (76
   tests — every Compose UI test, every native-`.so` test, the BBS proof
   system, the WSCD bridge) run only manually on a handheld Pixel. No
   emulator, no Gradle Managed Devices, no device farm.
2. **No fuzzing program.** One fixed-seed loop is not coverage-guided, has no
   corpus, and no per-release budget. Release tags run `-x test` — nothing is
   verified on the exact bits we ship.
3. **Screenshot testing is dead config** (the Paparazzi workflow has `if:
   false`; the plugin is applied nowhere).
4. **Static analysis half-wired**: `detekt.yml` exists but is executed by
   nothing; the coverage gate (25%) is far under the 70%+ target
   CONTRIBUTING documents.

## What the platforms afford (2026 state)

### JVM-side fuzzing: Jazzer

[Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) is the de-facto
coverage-guided fuzzer for the JVM (it is what OSS-Fuzz runs for Java/Kotlin;
IEEE S&P 2026 paper). Its JUnit 5 integration is what this PR adopts:

- `@FuzzTest` methods run in **regression mode by default** — each replays
  its `@MethodSource` seeds plus every checked-in crash input as plain
  parameterized tests inside `./gradlew test`. Findings stay fixed forever:
  a crash input is checked into
  `src/test/resources/<pkg>.<Class>Inputs/<method>/` and gates every future
  PR at zero extra CI cost.
- `JAZZER_FUZZ=1` flips to **fuzzing mode**: in-process, coverage-guided
  (JaCoCo edges), with built-in bug detectors (SSRF, path traversal,
  deserialization, ReDoS). New coverage is written to `.cifuzz-corpus/`
  (persisted between CI runs by `fuzz.yml`'s cache action); crashes land in
  the Inputs directories.
- Kotlin works natively (OSS-Fuzz's JVM guide covers Kotlin; JetBrains'
  kotlinx.fuzz wraps the same engine with Kotlin-specific ergonomics — an
  option to revisit if Jazzer's coverage of Kotlin-specific constructs
  proves insufficient).
- Harnesses must target **pure-JVM code**: the parsers (CBOR, JSON-RPC,
  DC-API, DER) have zero `android.*` imports and already run on the JVM unit
  test path. UniFFI-backed surfaces (`siros-wscd-manager`, the engine, the
  BBS proof system) cannot be JVM-fuzzed — their fuzz targets belong to the
  Rust repos' own `cargo-fuzz` programs (out of scope here, noted for the
  cross-repo plan).

### Android instrumentation in CI: Gradle Managed Devices + ATD

The 2026 best practice (only ~11% of Android repos run instrumentation in CI
at all, per the 2025 MSR study — this is an advantage, not table stakes):

- **Gradle Managed Devices (GMD)** make the emulator a *build input*:
  `android.testOptions.managedDevices` declares the device matrix in
  version control, and `./gradlew <device>DebugAndroidTest` owns the whole
  lifecycle (AVD creation, boot, run, teardown, report). No hand-managed
  AVDs, identical devices on every machine and CI runner.
- **ATD images** (`aosp-atd` / `google-atd`) are stripped, headless system
  images purpose-built for CI: no setup wizard, no UI niceties, smaller,
  faster to boot, lower memory. The right default for our suite; a full
  Play-store image is only needed if a test genuinely requires GMS.
- `ubuntu-latest` GitHub runners have KVM, so no third-party emulator action
  is needed; `-Pandroid.testoptions.manageddevices.emulator.gpu=swiftshader_indirect`
  covers runners without GPU acceleration. Sharding across several emulator
  copies is built in (device groups) when the suite grows.
- This unlocks the 19 androidTest files: the native `.so` tests run on the
  x86_64 emulator (the AARs carry x86_64 slices), the Compose UI tests run
  under ATD, and the whole thing is PR-gated.

### Android device farm: Firebase Test Lab (release tier)

For release tags: `flank` runs the same instrumentation APKs on real devices
(Pixel line included) — the tier GMD cannot cover (real sensors, real
keystore, real radio). Nightly or per-release, not PR-gated (cost).

### Android screenshots: Roborazzi (wave 3)

The dead Paparazzi placeholder should be replaced with **Roborazzi**
(Robolectric-based, Compose-native, runs on the JVM in the normal test job —
no emulator) — goldens diffed in PRs, recorded with `recordRoborazzi`.

### iOS side (mirrored program in siros-sdk-swift — see that repo)

Swift Testing (JUnit-5-shaped: `@Test`/`#expect`, exit tests in WWDC25) is
the future of the unit tier; coverage-guided fuzzing on Swift uses the
libFuzzer runtime with a swift.org toolchain (the apple/swift-protobuf
pattern — Xcode's bundled toolchain does not ship libFuzzer).

## The fuzzing program (this PR: wave 1)

Harnesses live next to the code they fuzz, in each module's `src/test`,
under `org.siros.sdk.<module>.fuzz`:

| Harness | Target | Why |
| --- | --- | --- |
| `transport.WmpCodecFuzzTest` | `WmpCodec.decodeMessage/Request/Response` | WMP wire bytes arrive off the network; JSON-RPC 2.0 with a closed method vocabulary |
| `credentials.MdocCborFuzzTest` | `MdocCbor.parseStoredCredential` | holder-side ingestion of issuer-produced credential bytes |
| `keystore.DeviceRequestParserFuzzTest` | `DeviceRequestParser.parse` | holder-side ingestion of reader requests (proximity, decrypted session) |
| `keystore.EcdsaSignaturesGuidedFuzzTest` | `EcdsaSignatures.derToRawLowS` | the DER parser behind signature verification (guided companion to the fixed-seed loop) |
| `verifier.MdocQrEngagementFuzzTest` | `MdocQrEngagementParser.parse` | verifier-side ingestion of an untrusted QR string |
| `verifier.MdocNfcHandoverFuzzTest` | `MdocNfcHandoverParser.parse` | verifier-side ingestion of raw NDEF bytes off an NFC tag |
| `wallet.DCAPIRequestFuzzTest` | `DCAPIRequestParser.parse` | browser/verifier-controlled DC-API envelopes and signed JWS/JAR requests |
| `wallet.TransactionDataJsonFuzzTest` | `TransactionDataDecoder.decode` | strict base64url, UTF-8 and duplicate-key JSON checks on transaction data |
| `wallet.OfferDeepLinkFuzzTest` | `classifyDeepLink`, `resolveIssuanceStart` | issuer/verifier-controlled offers and deep links, with no IO |

Property (uniform across harnesses): every input either parses or is
refused by the parser's **documented typed refusal channel**
(`SerializationException`/`IllegalArgumentException`/`CBORException`/
`KeystoreException("invalid_signature")`/`MdocEngagementParseException`/
`MdocNfcHandoverParseException`). Anything else — any other exception, any
`Error` (stack overflow, OOM), any sanitizer hit — is a finding. This is
the fail-closed discipline the SDK already documents, made executable.

Seeds are the existing test fixtures: the WMP wire shapes, the official
ISO 18013-5 Annex D.33 DeviceEngagement, a real captured `DeviceRequest`,
and a freshly generated ES256 signature. (Wave 2 loads the full
`wmp-vectors` resources as seed corpora and adds the wallet-module
harnesses: DC-API request JWS parsing, transaction-data strict JSON,
offer/deep-link parsing.)

**Budgets** (`fuzz.yml`): PRs/main get a 30s-per-method smoke (regression
replay is the real gate; the smoke only proves live mode); **release tags
`v*` get 10 minutes per `@FuzzTest` method** — the per-release fuzz the
program promises; nightly repeats the release budget against main so drift
cannot hide findings between releases. Corpus persists via the cache action
(findings upload as artifacts and are checked into the Inputs directories so
regression mode gates them permanently. Verified locally: the WMP codec
harness ran 12.2M inputs in 91s without a finding; the budget applies per
method, so the transport module's three decode harnesses each get the full
budget).

## Waves

- **Wave 1 (this PR)**: Jazzer harnesses ×6 across transport/credentials/
  keystore/verifier + `fuzz.yml` + this strategy + the corpus/crash-input
  plumbing. Regression replay rides the existing `test` job.
- **Wave 2 (this round)**: wallet-module harnesses (DC-API request,
  transaction-data strict JSON, offer/deep-link parsing) on the JUnit Platform;
  both complete wmp-vectors resources loaded as seed corpora. The COSE parse
  harness and sample-app JUnit-Platform migration remain for a later round.
- **Wave 3**: GMD/ATD instrumentation matrix in CI (`api30` + `api36`,
  `google-atd`), unlocking the 19 androidTest files behind a PR gate.
- **Wave 4**: Roborazzi screenshots (retiring the Paparazzi placeholder);
  wire the dead `detekt.yml` into CI; per-module coverage gates toward 70%.
- **Wave 5**: Firebase Test Lab (flank) on release tags; mutation testing
  (PIT) evaluation; baseline profiles + macrobenchmark smoke.

## Notes and guardrails

- Regression mode is hermetic (fixed seeds, no network, no emulator) — it
  complies with CONTRIBUTING's "no tests that depend on external/shared
  environments" rule by construction.
- Live fuzzing never blocks a PR: the smoke budget runs as a separate job
  and only the regression replay (inside `test`) is gating.
- Jazzer's bug detectors (SSRF, path traversal) are left enabled for the
  parsers — a parser that starts doing IO on attacker input is a finding
  we want.
- The JUnit 5 platform migration is scoped to the four fuzzed modules; the
  vintage engine keeps every existing JUnit 4 test running on the same
  platform (verified locally: full `test` run green).
