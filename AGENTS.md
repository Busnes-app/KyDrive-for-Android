# Engineering principles

- Across the Ky repositories, require automated tests for major new functionality. Address compiler/linter warnings by fixing valid warnings or documenting false positives in the source or check configuration; do not silently ignore them.

**Boundary discipline.** Validate, narrow types, and handle errors at system boundaries — CLI
args, config files, network and wire formats, external APIs. Inside the boundary, trust the
types: no redundant nil checks deep in call chains. Business logic lives in pure functions the
transport layer just calls. Do not re-export transport, storage, or framework types through a
public surface. Test: "is this data crossing a boundary right now?" If no, the validation is
redundant.

**Separate before serializing shared state.** When two concurrent actors might write the same
file, branch, key, or object, first eliminate the sharing — give each its own owned file or
key and merge at the read boundary. Two workers writing their own field into one `state.json`
is still shared mutation; `indexer-state.json` + `metrics-state.json` is not. Reach for a lock,
sequential phase, or single-writer actor only when one shared write target is a real invariant.
Treat "we need a lock" as a smell to check, not the default answer.

# DOX framework

- DOX is highly performant AGENTS.md hierarchy installed here
- Agent must follow DOX instructions across any edits

## Core Contract

- AGENTS.md files are binding work contracts for their subtrees
- Work products, source materials, instructions, records, assets, and durable docs must stay understandable from the nearest applicable AGENTS.md plus every parent AGENTS.md above it

## Read Before Editing

1. Read the root AGENTS.md
2. Identify every file or folder you expect to touch
3. Walk from the repository root to each target path
4. Read every AGENTS.md found along each route
5. If a parent AGENTS.md lists a child AGENTS.md whose scope contains the path, read that child and continue from there
6. Use the nearest AGENTS.md as the local contract and parent docs for repo-wide rules
7. If docs conflict, the closer doc controls local work details, but no child doc may weaken DOX

Do not rely on memory. Re-read the applicable DOX chain in the current session before editing.

## Update After Editing

Every meaningful change requires a DOX pass before the task is done.

Update the closest owning AGENTS.md when a change affects:

- purpose, scope, ownership, or responsibilities
- durable structure, contracts, workflows, or operating rules
- required inputs, outputs, permissions, constraints, side effects, or artifacts
- user preferences about behavior, communication, process, organization, or quality
- AGENTS.md creation, deletion, move, rename, or index contents

Update parent docs when parent-level structure, ownership, workflow, or child index changes. Update child docs when parent changes alter local rules. Remove stale or contradictory text immediately. Small edits that do not change behavior or contracts may leave docs unchanged, but the DOX pass still must happen.

- Keep this root file under 16 KB; put new detail in the child doc that owns it.
## Hierarchy

- Root AGENTS.md is the DOX rail: project-wide instructions, global preferences, durable workflow rules, and the top-level Child DOX Index
- Child AGENTS.md files own domain-specific instructions and their own Child DOX Index
- Each parent explains what its direct children cover and what stays owned by the parent
- The closer a doc is to the work, the more specific and practical it must be

## Child Doc Shape

- Create a child AGENTS.md when a folder becomes a durable boundary with its own purpose, rules, responsibilities, workflow, materials, or quality standards
- Work Guidance must reflect the current standards of the project or user instructions; if there are no specific standards or instructions yet, leave it empty
- Verification must reflect an existing check; if no verification framework exists yet, leave it empty and update it when one exists

Default section order:
- Purpose
- Ownership
- Local Contracts
- Work Guidance
- Verification
- Child DOX Index

## Style

- Keep docs concise, current, and operational
- Document stable contracts, not diary entries
- Put broad rules in parent docs and concrete details in child docs
- Prefer direct bullets with explicit names
- Do not duplicate rules across many files unless each scope needs a local version
- Delete stale notes instead of explaining history
- Trim obvious statements, repeated rules, misplaced detail, and warnings for risks that no longer exist

## Closeout

1. Re-check changed paths against the DOX chain
2. Update nearest owning docs and any affected parents or children
3. Refresh every affected Child DOX Index
4. Remove stale or contradictory text
5. Run existing verification when relevant
6. Report any docs intentionally left unchanged and why

## Purpose
KyDrive for Android is the native Android client for a self-hosted KyDrive server
(`Busnes-app/kydrive-server`): browse, preview, upload, share in, photo backup and offline
copies. It is not a two-way folder sync client; that is `kydrive-desktop`. iOS follows, so
the wire layer stays portable. The approved design and its owner decisions are
`docs/DESIGN.md`.

## Ownership
Root owns the product contract, the build, CI and the policy documents beside this file:
`README.md`, `SECURITY.md`, `CONTRIBUTING.md` and `CHANGELOG.md`. `docs/` owns the user manual
(`docs/src`, `book.toml`) and the approved design (`docs/DESIGN.md`). The server's
`internal/api` and `internal/drive` own every wire shape; this repo never invents one. A
change the server must make goes in a separate `kydrive-server` PR.

## Local Contracts

Read [docs/agents/local-contracts.md](docs/agents/local-contracts.md) before changing Android product or documentation contracts.

## Work Guidance
- Gradle, emulators and instrumented tests run on the Major build host, never on the
  owner's workstation, each inside a memory-capped `systemd-run` scope.
- Every PR description is a change brief. PRs carry light and dark screenshots of every
  changed screen, on a phone and a tablet.
- Do not tag or cut releases.

## Verification

- Merge gate `ci-unit` requires every application CI job in `.github/workflows/ci.yml` to succeed on pull requests and merge-queue candidates.
- `ci-lock-recreation` runs `LockRecreationTest` on an Android emulator on non-draft pull requests, `main`, and merge-queue candidates, prebuilding test APKs while the cached API 36 system image boots, and proves stale setup gates the replacement activity after the original lifecycle coroutine is cancelled.
- Scripts that use a device source `scripts/adb-limit.sh`, which gives every `adb` call a time limit
  (`ADB_LIMIT`, 60 s), so a frozen emulator fails the job within minutes. Both emulator jobs run
  their tests with `scripts/device-tests.sh`. Wrap other calls that wait for the device in `with_limit`.
- `scripts/emulator-ready.sh` waits until the emulator's first start is over (`settle`) and closes
  "isn't responding" windows of other apps, never one of ours (`windows`). It and its test are the
  same files in every Android repository: change them in all.
- **Release runs:** `release.yml` only signs the Play bundle and keeps it as the `play-bundle` artifact
  (7 days; in a public repository anyone signed in to GitHub can download it). It makes a tag, a
  provenance record and a public GitHub release only when started with `publish`. Both kinds of run refuse an empty
  or staging key in `app/trust/production.json` (`scripts/check_release_trust.py`).
- **Play upload:** somebody uploads that bundle in Play Console, or starts `release.yml` with
  `upload_play` (or `publish`) to run the last job, `publish-play`, which sends it to Play's
  internal track as a draft without creating a public GitHub release unless `publish` is also set;
  without `PLAY_SERVICE_ACCOUNT_JSON` in the `release` environment it only warns. Play takes each `versionCode` once.
- CI runs `./gradlew testKrotriPlayDebugUnitTest testKrotriGithubDebugUnitTest testKrotriFdroidDebugUnitTest testKyFdroidDebugUnitTest testKrotriGithubStagingUnitTest lintKrotriPlayDebug lintKrotriGithubDebug lintKrotriFdroidDebug lintKyFdroidDebug compileKrotriPlayDebugAndroidTestKotlin compileKyFdroidDebugAndroidTestKotlin resolveAndroidTestDependencies checkExportedComponents{KrotriPlay,KrotriGithub,KrotriFdroid,KyFdroid}{Debug,Release} checkExportedComponentsKrotriGithubStaging` plus `python3 -m unittest discover -s scripts -p 'test_*.py' -v` (shared `scripts/release_verify.py` SHA-256 guard, `release.yml` parity, and hostile fixtures) in `ci-unit-tests` (warming the UTP/androidTest dependency cache for read-only emulator jobs) and `./gradlew :app:assembleRelease -x lintVitalKrotriPlayRelease -x lintVitalKrotriGithubRelease -x lintVitalKrotriFdroidRelease -x lintVitalKyFdroidRelease` plus canonical ZIP and fixture checks in `ci-release-build` (full lint already runs in `ci-unit-tests`). `SourceRulesTest` checks the rules above that a reviewer would
  otherwise have to remember: no logging, every activity extends `SecureActivity` (zxing's
  scanner calls `secureWindow` instead), `core` has no Android imports, and the backup and
  TLS settings in the manifest and `res/xml`.
- `CertFloorTest` and `TlsFloorTest` cover the floor on the JVM: the policy over each fixture
  chain, and a real HTTPS connection where a refused chain fails inside the handshake and the
  server records no request line. `TlsFloorTest` also checks factory reuse for an unchanged
  pin and separation when the pin changes or a credential-free rollover lookup starts.
  `CertFloorDeviceTest` proves the key-strength floor through
  `driveApi`, including a strong-chain/wrong-pin refusal; SHA-1 refusal is attributed to
  Android, and P-224 retains policy-level coverage.
  `ci-tls-floor` runs the device suite on API 36 with
  `-PscreenshotCa=app/src/test/resources/tls/ca.pem` and fails if the tests skipped.
  `scripts/tls-fixtures.sh` regenerates the throwaway certificates in `app/src/test/resources/tls`,
  which the device tests read as androidTest assets. No fixture may reach `src/main`.
  The release-build CI job also inspects the actual APK for fixture key/certificate files.
- `RealServerTest` runs the wire layer against a real `kydrive-server` when
  `KYDRIVE_SERVER_BIN` names a built binary, and is skipped otherwise. The `ci-real-server`
  job builds the pinned commit in `.github/workflows/ci.yml` and fails if the test skipped.
  Bump that pin when the app needs a newer route.
- `EndToEndTest` runs everything below the screens against the server pinned in `gocore/kydrive-server`, with an
  encrypted workspace, other workspaces the server names in its place, and a folder shared by a friend: sign-in, the question whose files these are, folders, open, save, old and missing answers, revocation, a file another app holds open at a lock and a revocation, and the app killed
  during a sign-in, a download and an erase. `ci-end-to-end` starts that server (`scripts/e2e/server.sh`),
  builds with `-Pe2eServer` and `-PscreenshotCa`, and runs `scripts/e2e/run.sh`; every other run skips the test.
  Not covered: the screens, a real browser and KyIdentity. The server's part, `phone_server_test.go.txt`, uses that repository's
  own test helpers, so moving the submodule can break it.
- Unit tests run on the JUnit Platform: JUnit 4 tests through the vintage engine, Jazzer
  `@FuzzTest`s (Java, so Jazzer and Scorecard find them) through Jupiter. A plain run replays
  each fuzz test's inputs in `app/src/test/resources/.../<Class>Inputs/<method>/`; `ci-fuzz`
  fuzzes with `JAZZER_FUZZ=1` for `maxDuration`. Add a finding's input there once fixed.
  `LinkUriFuzzTest` covers the QR link parser, the first untrusted input.
- `VerdictTest` covers which server answers may delete anything, the 24-hour outage pause and
  saves over an existing file; `SessionStoreTest` covers what each ending of a link deletes.
- `EncryptedTest` records every byte sent while each call on files meets an encrypted workspace or
  server, with marked names and content, and fails for a new `Drive` call that takes no
  `PlainWorkspace`; `EncryptedRulesTest` keeps `Session.drive` and `Drive.plain` the only ways in.
- `NativeSignInTest` and `SignInFlowTest` replay `app/src/test/resources/signin/answers.json`, recorded from the real server code; record
  a changed route again, never write a body by hand. `GoCoreTest` covers the library's half on a device.
- `Api` names the format on every `/api/vault…` request, because KyDrive refuses one without it. `NativeAnswers` refuses it too: keep that when you add a route.
- `PinnedTlsTest` runs `Api` against a local HTTPS server whose CA only the test trusts and
  proves a wrong leaf fails the handshake with nothing sent, and the rollover rules end to end.
- `checkGoCorePin` fails unless the Go library was built from the committed `gocore/kydrive-server` commit; packaging a
  Krotri APK or bundle runs it. `ci-release-build` fails unless it is in Krotri APKs only, `arm64-v8a`, with 16 KB segments. `FloorsStoreTest` covers the
  safety record, `ErasePreferencesTest` the PIN and settings after an erase; `GoCoreTest` runs the library over a real Keystore in `ci-lock-recreation`.
- `checkExportedComponents<Variant>` fails unless the merged manifest exports exactly
  `allowedExportedComponents` in `app/build.gradle.kts` (plus the sign-in's callback on Krotri), has the expected package name and takes links of its own server only.
- A new or bumped dependency means regenerating `gradle/verification-metadata.xml` with
  `--write-verification-metadata sha256` in its own commit. CI fails if it changes.
  Generate against an empty Gradle home (`-g <new dir>`) and the full CI task list: a warm
  cache skips the BOMs and parent POMs that a CI runner downloads. Empty `<components>`
  first: Gradle never prunes, and Scorecard reports every version left in the file.
- Advisory floors for build tools are the `build-tool-floors` bundle in
  `gradle/libs.versions.toml`. They apply to the root buildscript classpath and to
  `androidLintTool`, which lint resolves on its own.
- `mdbook build docs` builds the manual and `python3 scripts/check-docs.py` checks every
  internal link and anchor in the built book. The `documentation` workflow runs both on each
  non-draft PR that touches `docs/`, a root Markdown file or the checker itself.
- `scripts/screenshots.sh` captures every screen into `docs/screenshots/`, light and dark,
  phone and tablet, on its own AVDs. With `KYDRIVE_SERVER_BIN` set it starts a seeded
  throwaway server (`scripts/screenshot-server.sh`, behind socat TLS), links each emulator
  through the `screenshot_link` extra and captures the linked screens too. The
  `screenshots` workflow does that on every non-draft PR that touches `app/src/main` and uploads the
  PNGs as an artifact; attach them to the PR. Add each new screen to the script.

## Child DOX Index

- `docs/agents/AGENTS.md` - detailed agent contracts; read before changing topic guidance.

- `docs/agents/local-contracts.md` - Android product and documentation contracts; read before changing those areas.
- `app/src/androidTest/` — device-only regressions: lock lifecycle, the certificate floor and the hourly check; also owns `app/src/androidTestKrotri/`.
- `docs/` — the mdBook user manual (`src/`, `book.toml`) and the approved design and owner
  decisions (`DESIGN.md`).
