plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "org.siros.sdk.transport"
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
    // The wallet-core AAR's version: MUST match the vendored UniFFI bindings
    // (uniffi/engine_adapter_sdk) - both come from the same wallet-core
    // release, bump them together (issue #396).
    val walletCoreVersion: String = providers.gradleProperty("walletCoreVersion").getOrElse("0.2.9")

    // `api`, not `implementation`: FlowStartMessage.authorizationDetails is a
    // public field of type AuthorizationDetail, so a consumer of this module
    // needs that type on its compile classpath.
    api(project(":sdk:credentials"))
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.okhttp)
    implementation(libs.timber)
    // The LOCAL WMP engine's native library (libengine_adapter_sdk.so) -
    // published per release tag by siros-wallet-core's release.yml, consumed
    // here so the in-process engine mode ships its .so with the SDK build
    // instead of the hand-built jniLibs workaround (issue #396). The version
    // MUST match the vendored UniFFI bindings (uniffi/engine_adapter_sdk):
    // both come from the same wallet-core release - bump them together.
    implementation("org.siros:siros-wallet-core:$walletCoreVersion") {
        // The AAR's POM carries JNA as a plain jar; this SDK consumes
        // net.java.dev.jna:jna:5.19.1@aar (sdk/keystore's wscd wiring) -
        // without the exclude the two packagings duplicate every class.
        exclude(group = "net.java.dev.jna", module = "jna")
    }

    testImplementation(libs.junit)
    // JNA for the UniFFI tests: the wallet-core AAR exclude above removes
    // its jna (the @aar packaging conflict), so the test classpath needs
    // its own — without it the tests skip (the UnsatisfiedLinkError in
    // memberLoadable/engineLoadable is the JNA dispatcher itself).
    testImplementation("net.java.dev.jna:jna:5.14.0")
    testImplementation(libs.mockk)
    testImplementation(libs.kotlinx.coroutines.test)
    testImplementation(libs.turbine)
    testImplementation(libs.okhttp.mockwebserver)
    // JUnit 5 platform: the fuzz harnesses (Jazzer's @FuzzTest, Jupiter-only)
    // live here; the vintage engine keeps every existing JUnit 4 test running
    // on the same platform. Regression mode replays checked-in fuzz crash
    // inputs as plain parameterized tests during `./gradlew test`.
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jazzer.junit)
    testRuntimeOnly(libs.junit.vintage.engine)
}

// The native-library path for the UniFFI tests (the MLS round-trip, the
// in-process engine): `WALLET_CORE_NATIVE` names the wallet-core target
// dir (its release .so), the env var the developer passes — the CI runs
// without it and the tests skip (the assumeTrue pattern), a local run
// against a built wallet-core executes them for real.
tasks.withType<Test>().configureEach {
    System.getenv("WALLET_CORE_NATIVE")?.let { path ->
        systemProperty("jna.library.path", path)
    }
}
