# Building and using PR-built native libraries (nymauth)

The `circuit_zk` prover for the `nymauth-*` circuits runs in two native libraries, `zk-cred-vega` (`vega-nymauth`) and
`zk-cred-longfellow` (`longfellow-nymauth`). Their nymauth entry points are in open pull requests (both
`feat/nymauth-prove`, PR #13). Until those are released, build the AARs from the PR heads and point Gradle at them.

The default `longfellow-nymauth` implementation is a third library, `nymauth-native` (Google's longfellow-zk), built in
this repository: `native/nymauth-native/scripts/build-android.sh` builds `org.siros:nymauth-native:0.2.0` into `~/.m2`
and regenerates its Kotlin bindings (vendored under `sdk/credentials/src/main/kotlin/uniffi/nymauth_native`). See
`native/nymauth-native/README.md`. zk-cred-longfellow stays a dependency: it is the alternative implementation
(`UniffiNymAuthNativeProver.withBindings(ZkCredLongfellowNymAuthBinding)`) and carries the legacy ZK presentation path.

## Pins

The SDK is built against exactly these commits (full SHAs; check a PR's head before building, it can move):

| Library | Commit | Version built as |
|---|---|---|
| `zk-cred-vega` | `d6f0955bf60379e4e81c242e13b5ecbd8e28a271` | `0.0.7` (the crate says `0.0.6`, which is already released without nymauth; a build under that version would collide with the released AAR in `~/.m2` and the Gradle cache) |
| `zk-cred-longfellow` | `cf2eba996ba1fac247539d515d8bab502da48f94` | `0.1.2` (the crate says `0.1.1`; it is built under the next version so it cannot be mistaken for the released AAR) |

The UniFFI Kotlin bindings vendored under `sdk/credentials/src/main/kotlin/uniffi/` are generated from these builds. They check
the library's API checksums when it loads, so a binding and a library from different builds do not load: the version
properties below and the vendored files move together.

## Build

```
git -C <zk-cred-vega> checkout d6f0955bf60379e4e81c242e13b5ecbd8e28a271
git -C <zk-cred-longfellow> checkout cf2eba996ba1fac247539d515d8bab502da48f94
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/27.3.13750724     # an installed NDK
tools/build-native-aars.sh --vega <zk-cred-vega> --longfellow <zk-cred-longfellow> [--vendor]
```

This needs `cargo`, `cargo-ndk`, the NDK and the rustup targets `aarch64-linux-android`, `armv7-linux-androideabi`,
`x86_64-linux-android`. It writes a Maven directory (default `build/native-repo`). `--vendor` regenerates the Kotlin bindings
from the built libraries.

## Use

```
./gradlew -PsirosNativeRepo=$PWD/build/native-repo :sample-app:installDebug
```

`sirosNativeRepo` adds that directory as the first repository (`settings.gradle.kts`). It can also go in
`~/.gradle/gradle.properties`. The dependency versions default to the ones above; `-PzkCredVegaVersion=` and
`-PzkCredLongfellowVersion=` override them. Nothing is published and `~/.m2` is not touched.

## Android NDK status

See the table in the pull request description (updated with every build of these pins).

## CI and release coordinates

`checkNativeLibraries` (runs before every build of the SDK modules) fails with the coordinates and the way out, instead of a
resolution error in a compile task, when an AAR cannot be resolved, and when it resolves to an older build of the same
version that has no nymauth entry points.

CI and CodeQL build `org.siros:nymauth-native:0.2.0` once through `.github/workflows/nymauth-native.yml` and share its Maven
repository with every Gradle job; no sibling checkout or pre-published AAR is needed. Release and Play Store builds use the
same reusable workflow. The other native artifacts keep their existing repositories and coordinates:

- `org.siros:zk-cred-vega:0.0.7` (the PR branch's Cargo.toml still says 0.0.6, which is released and has no nymauth: bump it to 0.0.7 before tagging)
- `org.siros:zk-cred-longfellow:0.1.2` (Cargo.toml says 0.1.1: bump to 0.1.2 before tagging)

Before tagging the SDK, publish `org.siros:nymauth-native:0.2.0` (AAR and POM) to Maven Central after confirming all linked
third-party licenses: run the "Publish nymauth-native to Maven Central" workflow
(`.github/workflows/central-publish-nymauth-native.yml`, manual trigger), which builds the version in
`native/nymauth-native/Cargo.toml` and uploads it signed. `publish-maven` checks both files and stops before uploading any SDK artifact when they are absent, so
a release cannot publish credentials POMs with an unresolvable native dependency. Regenerate the vendored bindings from the
same tagged native build and keep the version defaults in `sdk/credentials/build.gradle.kts` aligned.

`nymauth-native` implements only the nym_auth prover host. Generic circuit-ZK composition and additional profile
registration are documented in `docs/CIRCUIT_ZK_PROFILES.md`.
