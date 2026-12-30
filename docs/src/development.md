# Development and testing

Read the root [contributor guide](https://github.com/Busnes-app/KyDrive-for-Android/blob/main/CONTRIBUTING.md)
and the AGENTS.md chain for paths you will change. The repository uses Gradle's Android
application plugin and a version catalog; use its committed wrapper, not a globally
installed Gradle.

## Toolchain

- JDK 25 for the Gradle daemon and the Android SDK with API 36.1.
- For Krotri builds, which build a Go library from source: the submodule
  (`git submodule update --init`), the Go version named in `gocore/kydrive-server/go.mod` and the
  Android NDK named in `gocore/NDK_VERSION`. `kyFdroid` needs none of them.
- `ANDROID_HOME` pointing to that SDK; platform-tools for `adb`.
- An API 36 disposable emulator for device regressions, with hardware acceleration.
- A built Krotri Drive server for integration tests; CI builds a pinned public commit.
- mdBook 0.5.4 and Python 3 to build and check this manual.

For throwaway test server instances, clear `PUSH_RELAY_URL=` and `APNS_RELAY_URL=` so
test instances never communicate with production push relays.

## Build and install

Branding (`brand`: `krotri` / `ky`) and channel (`channel`: `play` / `github` / `fdroid`) produce four valid variants: `krotriPlay`, `krotriGithub`, `krotriFdroid`, and `kyFdroid` (`kyPlay` and `kyGithub` are disabled). All four share application ID `org.kysecurity.drive`.

`assembleKrotriGithubStaging` builds the app for Krotri's staging servers, as
`org.kysecurity.drive.github.staging` beside the released one. The APK comes out unsigned. A sign-in
returns to it only when it is signed with the key those servers name.

From the repository root:

```sh
./gradlew assembleKrotriPlayDebug
adb install -r app/build/outputs/apk/krotriPlay/debug/app-krotri-play-debug.apk
```

On Krotri builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`), the launcher shows **Drive** under the icon and the app shows **Krotri Drive** (from `app/brand-build-krotri.json`); on `kyFdroid`, both show **KyDrive** (from `app/brand-build.json`).
The debug APK uses your local debug signing key. A production release signing
and distribution process has not been published; `assembleRelease` currently builds
unsigned APKs for all four variants to exercise R8 and resource shrinking.
Release builds of Krotri Drive run on 64-bit ARM phones only; debug builds also run on x86-64 emulators.

To move the Go library to another server version, check out that commit in
`gocore/kydrive-server` and commit the submodule. `./gradlew checkGoCorePin` fails unless the
library was built from exactly the committed version. Building a Krotri Drive APK or bundle runs that check too;
tests and lint don't.

## Required checks

```sh
./gradlew \
  testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest \
  lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug \
  checkExportedComponentsKrotriPlayDebug checkExportedComponentsKrotriGithubDebug \
  checkExportedComponentsKrotriFdroidDebug checkExportedComponentsKyFdroidDebug \
  checkExportedComponentsKrotriPlayRelease checkExportedComponentsKrotriGithubRelease \
  checkExportedComponentsKrotriFdroidRelease checkExportedComponentsKyFdroidRelease \
  checkGoCorePin assembleRelease
git diff --exit-code -- gradle/verification-metadata.xml
scripts/check-no-binaries.sh
mdbook build docs
python3 scripts/check-docs.py
```

Record commands, results and skips in the PR. A plain JVM run skips `RealServerTest`
unless the server binary is supplied; it does not establish integration success.

### Real server

```sh
KYDRIVE_SERVER_BIN=/absolute/path/to/kydrive-server ./gradlew testKrotriPlayDebugUnitTest --tests '*RealServerTest'
```

Use a binary matching the commit pinned in `.github/workflows/ci.yml` when reproducing
CI. That job fails if the integration report contains skipped or zero tests.

### Fuzzing

```sh
JAZZER_FUZZ=1 ./gradlew testKrotriPlayDebugUnitTest --tests 'org.kysecurity.drive.core.LinkUriFuzzTest'
```

The fuzz run is bounded by `maxDuration` in the test. Ordinary unit runs replay the
committed seeds. Preserve a fixed finding as a regression input instead of claiming
that one clean fuzz run proves the parser has no bugs.

### Device tests

```sh
./gradlew connectedKrotriPlayDebugAndroidTest
```

Use a disposable emulator. `LockRecreationTest` checks lock gating across Activity
recreation. Certificate-floor device tests require a dedicated debug build trusting
their throwaway CA; their exact invocation and no-skip report checks are in
`.github/workflows/ci.yml`. Regular builds trust only system CAs. Test keys/certificates
must never enter a production APK.

The fixture CA's private key is public in the repository. An APK explicitly built to
trust it is for isolated synthetic tests only; never link a real account with that APK.

## Dependency verification

Gradle verifies artifact SHA-256 values from `gradle/verification-metadata.xml`, and CI
fails if that file changes unexpectedly. Dependency updates require their own reviewed
metadata regeneration commit. Follow the clean-home procedure in AGENTS.md; do not
disable verification or add metadata writes to ordinary CI.

## Screenshots

`scripts/screenshots.sh` creates phone/tablet captures in light/dark mode. A debug-only
`allowScreenshots` property permits those captures. With `KYDRIVE_SERVER_BIN` set, the
script starts a seeded throwaway server and trusts its generated CA through
`-PscreenshotCa`. Ordinary and release builds retain secure windows and system-CA trust.

Changed screens need matching light/dark phone/tablet captures in the PR. A source-only
TLS change does not require inventing a new screen for documentation.

## Build the documentation

```sh
mdbook build docs
python3 scripts/check-docs.py
```

Open `docs/book/index.html` from the build output. Navigation, search and the print
view are generated by mdBook. The `documentation-book` CI artifact contains the same
static book for review; it does not publish a production documentation site.
