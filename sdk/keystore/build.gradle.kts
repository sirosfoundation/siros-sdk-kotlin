plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "org.siros.sdk.keystore"
    compileSdk = 36

    defaultConfig {
        minSdk = 28
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.all { it.useJUnitPlatform() }
    }
}

dependencies {
    api(project(":sdk:credentials"))
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.serialization.cbor)
    implementation(libs.kotlinx.coroutines.core)
    // BiometricPromptAuthenticator: Dispatchers.Main, and BiometricPrompt (its constructor takes a
    // FragmentActivity, so the biometric library is part of this module's API).
    implementation(libs.kotlinx.coroutines.android)
    api(libs.androidx.biometric)
    // Real CBOR codec for ISO 18013-5 mdoc (IssuerSigned/DeviceResponse parsing,
    // COSE_Sign1 construction) - replaces hand-rolled byte-packing.
    implementation(libs.upokecenter.cbor)
    implementation(libs.nimbus.jose.jwt)
    implementation(libs.play.integrity)
    implementation(libs.timber)
    // OkHttpR2psTransport, the default R2psTransportProvider.
    implementation(libs.okhttp)

    // siros-wscd-manager UniFFI bindings (AAR from local maven or CI artifact).
    // The AAR is built by `make aar` in the siros-wscd-manager crate.
    // For local development, publish to mavenLocal:
    //   cd siros-wscd-manager && make aar && make publish-local
    // 0.15.1 (2026-12-09): the generic FFI public key — `FfiPublicKey`
    // (Ec2/Okp/Akp, replacing the x/y-only FfiEcPublicKey), the
    // `FfiKeyForm` vocabulary with `supportedKeyForms(pluginId)`,
    // `decodeCosePublicKey` over any key form, and the fully-specified
    // Ed25519/Ed448 FfiAlgorithm variants (siros-wscd-manager #178) —
    // the FFI key-form vocabulary #480's key abstraction is fed by.
    // 0.15.0 (2026-12-09): ES384 software holder keys + the Android
    // Keystore callback bridge's ES384 API (siros-wscd-manager #172).
    implementation("org.siros:siros-wscd-manager:0.15.1")
    // JNA is required by UniFFI-generated Kotlin bindings.
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    // Circuits fetched from go-zk-circuits (see ZkCircuitClient, sdk/credentials)
    // are zstd-compressed; zk-cred-longfellow's initializeProver expects
    // already-decompressed bytes (confirmed against wallet-frontend's
    // feat/longfellow-zk reference implementation) - decompression is the
    // caller's responsibility, not the native crate's.
    //
    // The `@aar` classifier is required on Android: the plain jar artifact
    // only bundles desktop/server-glibc native libraries (linux/aarch64,
    // freebsd, aix, ...), never real Android/Bionic .so files, and silently
    // resolves at runtime to the wrong one ("Unsupported OS/arch... cannot
    // find /linux/aarch64/libzstd-jni-....so", a genuine dlopen failure on
    // a real device, not just a missing-file warning) - confirmed via a
    // real androidTest run on a Pixel. zstd-jni's own README documents this
    // separate `zstd-jni.aar` artifact for Android 5.0+.
    // 1.5.7-12 is the newest SDK-36-compatible release with 16 KB-aligned
    // native libraries; 1.5.7-13 and later require compileSdk 37.
    //
    // 16 KB page size (measured 2026-11-19, the Play Console diagnostic
    // "compiled using an older Android NDK version"): both of -12's ABIs
    // ship p_align = 0x4000 (16 KB) — arm64-v8a and x86_64 — and the crash
    // class (4 KB-aligned segments) ended at 1.5.7-2 (zstd-jni #354, fixed
    // in -3). zstd uses no PAGE_SIZE macro, so the diagnostic's other risk
    // does not apply either; the Play warning is the not-NDK-r28 build
    // heuristic and may be acknowledged in Play Console. -13…-20 (NDK
    // r28-built) all carry minCompileSdk=37 (read from their
    // aar-metadata.properties) — unreachable at compileSdk 36; when the
    // SDK tree moves to 37, bump to the then-newest measured-aligned line.
    implementation("com.github.luben:zstd-jni:1.5.7-12@aar")

    testImplementation(libs.junit)
    testImplementation(libs.mockk)
    testImplementation(libs.kotlinx.coroutines.test)
    // JUnit 5 platform: the fuzz harnesses (Jazzer's @FuzzTest, Jupiter-only)
    // live here; the vintage engine keeps every existing JUnit 4 test running
    // on the same platform. Regression mode replays checked-in fuzz crash
    // inputs as plain parameterized tests during `./gradlew test`.
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.vintage.engine)
    testImplementation(libs.jazzer.junit)

    // Real-device instrumented tests: the native zk_cred_longfellow/
    // siros_wscd_manager UniFFI libraries only load on an actual Android
    // ABI (arm64-v8a/x86_64 inside the AAR), never in a plain JVM unit
    // test - see LongfellowZkVectorTest (androidTest), which needs these.
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test:runner:1.6.2")
    // AndroidKeystoreSignerInteractiveTest: an EmptyFragmentActivity to show BiometricPrompt over.
    androidTestImplementation("androidx.fragment:fragment-testing:1.8.5")
    // fragment-testing's EmptyFragmentActivity must be declared in the manifest merged into the APK under test;
    // the -manifest artifact provides that. Without it ActivityScenario.launch() fails before the test runs.
    debugImplementation("androidx.fragment:fragment-testing-manifest:1.8.5")
    androidTestImplementation("androidx.test:core:1.6.1")
}
