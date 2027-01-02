## Local Contracts
- Flavor dimensions are split into `brand` (`krotri` / `ky`) × `channel` (`play` / `github` / `fdroid`),
  filtered via `androidComponents.beforeVariants` to the four valid variants: `krotriPlay` (Google Play),
  `krotriGithub` (GitHub Releases, Google-free), `krotriFdroid` (Krotri F-Droid repo, Google-free), and
  `kyFdroid` (main F-Droid repo, Google-free). `kyPlay` and `kyGithub` are disabled.
- Display names, operator line and theme palette come from ky-ui's per-brand files
  (`app/brand-build-krotri.json` for `krotri`; `app/brand-build.json` for `ky`).
  `krotri` builds (`krotriPlay`, `krotriGithub`, `krotriFdroid`) ship Krotri Drive (launcher label Drive,
  Heather Light/Dark and Krotri launcher icons in `app/src/krotri/res/`, round icon override in
  `app/src/krotri/AndroidManifest.xml`, Play listing art in `store/play/en-US/images/`, operator line
  `"Krotri, built on Ky Technologies."`); `kyFdroid` ships KyDrive (launcher label KyDrive, Busnes
  Light/Dark and Ky launcher icons in `app/src/main/res/`, `"Built on Ky Technologies."`). Strings that
  name the product take `brand_name` as `%1$s` via `Context.branded`, and layouts never show formatted
  strings directly (`SourceRulesTest`). The package ID (`org.kysecurity.drive`, shared by all four
  variants; the `staging` build type, `krotriGithub` only, adds `.github.staging` and has its own origins), Keystore aliases, `kydrive://` and `KyDrive-*` headers stay.
- Linking is by QR code (`kydrive://link?srv=<origin>&code=<code>`, optionally with `&pin=`)
  on Ky (`kyFdroid`) builds, redeemed with `POST /api/devices/token`,
  `grant=qr&code=&name=&platform=android`. On Krotri (`krotriPlay`, `krotriGithub`, `krotriFdroid`) builds, the unlinked screen adds
  **Sign in with Krotri Account** (no server address field, standalone without Krotri Auth; see below; it
  opens `https://drive.krotri.app/api/sso/kysignon/login` instead when the server offers no such sign-in, or the phone was linked with a code), **Enter pairing code** (`core/ReviewPairing.kt`
  + `Api.exchangeReviewCode`, routing `KR-` 100+-bit Crockford review codes exclusively to compiled-in
  `https://id.demo.krotri.app/review/pair`, requiring returned `origin` and `kydrive://link` payload
  to match `https://drive.demo.krotri.app`, failing closed on malformed `KR-` codes, refusing normal
  links for the demo origin, and delivering outcomes via process-scoped `ReviewExchangeState`), and
  offline in-memory **Try demo** (`DemoDrive.kt` / `DemoMode`, zero network/disk/Keystore writes,
  **Exit demo** in Settings). Ky builds leave `HOSTED_SERVER`, `REVIEW_PAIR_URL` and `REVIEW_APP_ORIGIN`
  empty and keep their sign-in screen unchanged.
- `SignInFlow` signs in with an account; `HostedSignIn` runs it outside any screen, one step at a time.
  - The page opens only in a browser `Browsers` lists by package and signing certificate, and only once Android verified this app for the server's
    links: the answer carries the account's keyring. The Go library checks the page, the link and the identity handed over.
  - Any app can send `SignInCallbackActivity` a link. One that isn't the answer to the waiting sign-in changes nothing; a link counts once.
  - A new link replaces the old one before anything else is asked with it, and only while the old session is still the stored one, so an unlink
    or a wipe in between wins. What can't be stored is unlinked again. The key a lost answer may have left at the server is offered again.
  - These tokens (`kyd_ro.`) only read. The vault identity is sealed with its own key, needs an unlocked phone, and belongs to one token.
    It opens only for the stored session, and a renewal deletes it before it stores the next one, or stops.
  - `sign_in_again` (`Verdict.SIGN_IN`) pauses and asks for a sign-in; it deletes nothing, and the hourly check goes on.
  - The phone counts the 24 hours itself (`Session.signInOver`: running time and boot count, from just before the exchange), also with no
    network, at every read of an open file and whenever the screen returns. A restart, or no known start, counts as over until
    `GET /api/vault/account` confirms the sign-in (`SessionStore.signInConfirmed`); within one start no answer makes it longer.
- The `kyd_` device token is encrypted under a non-exportable Android Keystore AES-GCM key,
  stored in `noBackupFilesDir`. It is never logged, put in a URL or shown.
- Every token request is signed (owner, 2026-11-16): `DeviceSigningKey` makes a P-256
  Keystore key per link (alias `kydrive-device-signing-v1-<uuid>`, saved in the session;
  TEE, no user authentication, so background work signs) before the code is redeemed, and
  `redeem` enrols it as `publicKey`. `core/Signing.kt` is `kydrive-request-v1` from
  KyDrive-server `internal/api/devicesig.go`; `app/src/test/resources/device-signing-v1.json`
  is a byte-for-byte copy of the server's golden vector. Headers a request sends go through
  `Api.open(headers, body)` so they are signed; never set one on the connection afterwards.
- No server answer deletes keys, files or the link except a confirmed revocation (owner,
  2026-12-22). `Api.judge` (`core/Verdict.kt`) decides: `device_revoked` with a boolean `wipe`
  counts only when a second route (`GET /api/drive/device`, or `GET /api/drive/workspaces` when
  the device route answered first) says the same. A read-only link (`kyd_ro.`) needs it from both
  `GET /api/drive/device` and `GET /api/vault/account`, wherever it was met first. That route overrules the revocation only with its
  own well-formed answer; any other `200` pauses. An answer about an earlier link of this phone
  touches nothing and says so (`Verdict.STALE`). `wipe: true` erases everything
  (`SessionStore.wipe`); `wipe: false` deletes only the signing key, the session and its key, in
  that order. The revocation is recorded first (`revoked`: a hash of the token and the wipe flag),
  synced to the disk; while that fails it is held in memory and every `load` tries again.
  No new link replaces a session while such a revocation may be about it (`SessionStore.unfinished`).
  A link made with a code replaces only the session it began with, not one that ended meanwhile, and takes an earlier
  sign-in's vault identity and waiting sign-in away before it is stored (`SessionStore.linked`). Its signing key is made
  through `keyForCode`: until `codeDone` only a wipe deletes it. Every other left signing key goes with the next link or the end of this one.
  Until all of it is carried out, also while the session can't be read, `load` gives no session and
  goes on with it, and the app says that the clean-up isn't finished (`Ending`), never "unlinked".
  KyDrive's own `403` with the JSON `code` `org_not_active` (`Verdict.INACTIVE`) pauses access too and
  offers only **Try again**: no new link, no retry in the background but the hourly check; any other 403 is about the request.
  `401 device_clock` (`Verdict.CLOCK`) pauses the same way and names the clock.
  Any other 401 (`device_wipe_pending` included) pauses access, unless the device route still
  accepts the phone; each load tries again. Outages
  pause access after 24 hours of running time, or at once if the phone restarted during one
  (`OutageClock`: `elapsedRealtime` and the boot count, never the wall clock), and never delete. `OutageClock.overdue` is asked at every read and lookup of a file open in another app and
  whenever the screen returns, without waiting for a request to fail. Every request counts, background jobs and open files included: `failure` decides the
  pause and ends files open in other apps. Trouble on the phone itself is a `LocalError`, never
  an outage.
  Only a success ends a pause or an outage: after a 403, a 404 or a plain 401 the app asks the device
  route, and its yes ends the outage.
  It counts from when the server's answer is complete, not from the end of a save's local copy.
  `AccessCheckJob` asks the device route about every hour while there is a link or an unfinished erase, also
  when nobody opens the app and also during a pause. It goes through `failure` like every request, so it
  deletes nothing by itself. Android refuses the job without `ACCESS_NETWORK_STATE` and
  `RECEIVE_BOOT_COMPLETED`. `keep` reads whether it is needed and schedules or cancels it under one lock;
  every end of a link calls it: a confirmed revocation, the unlink in Settings and the wrong-PIN erase.
  `UpdatedReceiver` starts the app after an update, so the check waits also when nobody opens it.
- Encrypted workspaces and servers get no readable name, file or content (owner, 2026-12-23). Every
  call on files takes a `PlainWorkspace` (`core/PlainWorkspace.kt`), and only `Drive.plain` makes one,
  from a fresh `vault` and `e2e_only` and from the marks this phone kept (`SessionStore.marks`: hashes
  in `noBackupFilesDir/encrypted`, closed by a checksum line; `encrypted.tmp` is a write that was interrupted and counts when whole; a
  damaged one, or none although the session notes `marks`, is `DamagedMarks`, which stops every call until a new link). Call it inside the action, never earlier: a mark may appear in
  between. A mark is never taken back; only a wipe deletes it. `BuildConfig.HOSTED_SERVER` is always
  marked. `Encrypted` is not an `IOException`: it starts no outage, and nothing retries it.
  `Session.drive` is the only way the app builds a `Drive`. Photo backup, share-in, offline copies and a
  DocumentsProvider, once built, take the same type: queued work for an encrypted workspace ends
  with a message and leaves the phone's file alone, a backup that points to one switches itself off
  and says so once, and a DocumentsProvider leaves the workspace out of its roots. No text may claim
  such a file was uploaded or backed up.
- Unlink and the wrong-PIN erase always wipe: Keystore keys first, then the cache and token, with a
  marker, on the disk before the link, its keys or the app lock is touched, that resumes a wipe after a
  crash. If it can't be stored, cached and offline copies go first to make room, then the session file is
  renamed to it. A phone that can do neither keeps the link whole, gives no session while the app runs and
  tries again on every `load`. The marker goes only once the preferences
  (PIN, settings, outage clock) are cleared on the disk and no key and no file but the safety records is
  left; a PIN that can't be cleared keeps `pin-pepper`. Until then `load` gives no session and no new link is stored. A session that cannot be read is
  kept; only a new link may replace its key. A new preference file goes into the wipe too.
- `FloorsStore` keeps one safety record per account: the newest workspace states this phone has seen, which
  a server may never go below. With the phone's ID beside it, it is the only thing every erase and sign-out leaves, file and Keystore key
  (`FloorsStore.keepsFile`, `keepsKey`), and neither names the account. A later write that was interrupted goes when its record is there. An erase leaves
  a file it can't look at and isn't finished. A record that is lost or can't be read is an error, never an
  empty one: the Go library would start afresh.
- The Go library in `gocore/` does the cryptography and the checks for encrypted workspaces; Kotlin does
  HTTP, TLS, Keystore, files and screens and never decides that something is genuine. The submodule's
  gitlink is the only record of its `kydrive-server` commit, `gocore/NDK_VERSION` names the NDK, and
  `buildGoCore` builds it from source, never from a prebuilt AAR. Only Krotri builds carry it: code that uses
  it lives in `src/krotri`, its device tests in `src/androidTestKrotri`, and `kyFdroid` must build without
  the submodule, Go and the NDK. Krotri release builds hold `arm64-v8a` only; debug builds add `x86_64`.
- `Vaults` is the only way to an encrypted workspace. It keeps one `VaultClient` per link token, with the keys in
  memory; `SessionStore` closes it, under its own lock, whenever a link ends, changes or is wiped, so
  `VaultHolder` never asks the session while it holds its lock. The app's own lock doesn't close it: a
  save goes on. Closing it closes every open file and takes the keys from every workspace the app still
  holds. The keys the app trusts are compiled in from `app/trust/<server>.json`. An empty witness
  key, or a server that names others, refuses with "update the app"; the app never takes a key from a server.
- An outcome of the Go library deletes nothing. One about the link becomes an `ApiError` and goes through `judge`
  like any answer (`VaultOutcome.requireLink`). An error of the library proves nothing about a workspace.
- An encrypted file is stored encrypted only, in a file without a name, and read piece by piece in
  memory. Every piece passes `OpenVaultFile.allowed`: the same link, a sign-in in time, and the
  server's word on this workspace, asked after 5 minutes and at most 10 minutes old (`VaultAccess`). A refusal
  ends the file for good; no answer only until the next good one. A file that keeps its name isn't used (`unnamed`).
- `Vaults.personal` opens the account's own workspace: the server names it, and `personalScreen` compares it with the one
  this phone knows (`FloorsStore.knownVault`, stays with the safety record). Another one, or none, opens nothing until the
  person agrees, and it is noted only once its files show. A damaged note is an error, never a first use.
- `vaultScreen` maps every result of a check to files or to a text, a code it doesn't know to a refusal. A first
  open and a restored copy ask before anything shows. A refusal is checked again on every load and never replaced by a failed request.
- `LastCheck` holds the newest result of a personal check. `Vaults.open` and `Vaults.versions` use a screen's workspace only while that result is good,
  and check again otherwise; opening a specific version confirms it against the checked workspace's version list, and trashed reads require `allowTrashed`. A question or a refusal, found by any later check, ends every file and save from an earlier one.
  Trouble ends nothing. What it ends for other apps is closed too (`OpenProvider.forget`). While a check runs, every read and save waits for it (`stands`; never on the main thread or inside a check),
  but only until `WAIT_MS` after it began, whatever it waits for itself; then it throws `StillChecking`, and a later read may go on.
  When checks overlap, the newest one that said something counts. A second question (`sure`) closes with the panel it is about. `KeptScreen` is only what the screen draws, and is dropped when `Vaults.stands` says so.
- `VaultTree.kt` walks the confirmed personal workspace on-device for encrypted **Search** (`searchVault`, live items only, zero network queries, `privateText` input) and encrypted **Trash** (`vaultTrash` / `vaultTrashFolderExists`, read-only).
- A signed-in phone reads only its own workspace: no plain route, no change, no list of what others share.
- An encrypted file given to another app is closed when it is the oldest of more than four that nobody reads
  (`RecentFiles`), and by everything that calls `OpenProvider.forget`. The newest one never goes to make room: its app may not have opened it yet.
  They are closed on their own thread, because closing waits for a running read.
- Cancelling a download is no failure: it never goes through `failure`, which would start an outage.
- `screenshot_vault` (builds with `ALLOW_SCREENSHOTS` only) draws made-up results of `SampleVault.kt`; it can open nothing.
- Requests for encrypted workspaces have a limit for the whole answer (`Deadline`), not only for a silence. So does every request a personal check makes, because reads wait for it, and the fetch of a new TLS pin.
  A refusal whose body runs into the limit is an outage, not a plain `401`, and so is the Go library's own time limit (`checkFailed`).
- `FloorsStore.phoneId` is this phone's lasting place in the account's record of its devices. It stays with the
  safety record, so signing in again does not use up another place.
- A save downloads and checks the file in an unnamed temporary file first, and only then replaces
  the document the user chose (`saveTo`). A failed download changes nothing there, and a save never
  deletes a document: the app can't tell a new one from one that already existed. When the provider
  reports the document's size and it differs from the download, the save is reported as incomplete.
- TLS only, against system CAs only. Never cleartext, never user-installed CAs, with no
  option to enable either (owner, 2026-11-15). Refuse redirects.
  Explicit `-PscreenshotCa` debug builds can also trust the per-run screenshot server CA
  or the committed TLS-test CA via `debug-overrides`. The committed CA's key is public:
  that APK is for isolated synthetic tests only, never real accounts. `-Pe2eServer` puts the address
  and the keys of the end-to-end test's server into a debug build. It takes only `10.0.2.2` and `127.0.0.1`,
  and never reaches a release or staging build. `src/main` and
  every other build trust system CAs only.
- Every HTTPS connection carries the certificate floor (`core/Tls.kt`, `DeviceTls.kt`): RSA
  keys of at least 2048 bits, elliptic-curve keys of at least 256, and a SHA-2 or stronger
  signature, over the chain `X509TrustManagerExtensions` validated — leaf, intermediates and
  the trust anchor. A key or signature algorithm it cannot measure is refused. A self-signed
  final trust anchor's own self-signature is not measured: nothing verifies it, and system roots still
  carry SHA-1 ones. The floor runs inside the handshake, so a refused chain never carries a
  request byte. The same trust manager checks the leaf pin after the floor; SSL contexts
  are cached only for the current pin, so resumed sessions cannot cross pins. It only narrows
  the platform's decision: trust anchors, the network
  security config and hostname verification stay the platform's. `driveApi` is the only place
  the app builds an `Api`, so no connection can leave without the floor; an `Api` on an HTTPS
  origin built without one fails before it connects.
- On top of system trust, each session pins the server's TLS leaf (owner, 2026-11-16):
  SHA-256 of its SubjectPublicKeyInfo, checked by `core/Tls.kt` after the certificate floor
  inside the handshake, so a wrong leaf never sees a header. Pin the leaf, never an issuer.
  Linking pins the QR link's optional `pin=sha256/<base64>`, else the leaf the redemption
  meets; a session linked earlier pins the leaf of its next 2xx answer. `identity_key`
  (Ed25519) is learned once, over the pinned leaf, from `POST /api/devices/token` or
  `GET /api/drive/device`, and never replaced. A renewal is accepted only through
  `kydrive-tls-pin/1` (KyDrive-server `internal/api/tls_pin.go`;
  `app/src/test/resources/tls-pin-v1.json` is a byte-for-byte copy of its vector): one
  credential-free `GET /api/devices/tls-pin`, rules in `TlsPins.accept`, compare-and-swap
  under the `SessionStore` lock, one retry. Without an identity key a mismatch fails closed
  and the user links again.
- `FLAG_SECURE` on every screen, except debug builds with `-PallowScreenshots=true`.
  `KeyboardPrivacy` on every text field. No `android.util.Log` in main sources.
  `allowBackup=false`, and the data-extraction rules exclude every domain.
- The app lock gates the UI only; background work keeps the token. The PIN is 8–12 digits,
  stored as PBKDF2 mixed with a non-exportable Keystore HMAC key, and every PIN check goes
  through `AppLock.attempt` (delay ladder, erase after 30 wrong PINs by default). Turning
  the lock off or weakening it asks for the PIN. Biometric unlock is strong-only and bound to
  a key that a new enrolment invalidates. A PIN check, PIN setup or biometric prompt unlocks
  only if the app is on screen and has not locked or left since `AppLock.entered()` was read
  at submission; otherwise it is `Stale`. PIN setup completion is published by the process to every started protected activity, so recreating or destroying the submitting activity cannot leave its replacement outside the lock gate. Locking ends every file handed to another app, and
  `OpenProvider` serves nothing while locked. A wipe removes the lock with everything else.
- The default build has no Google Play Services and no proprietary SDKs, so F-Droid can
  ship it. No analytics and no crash SDK.
- Signed release artifacts are built unsigned and then inspected, signed, attested, tagged,
  and published by `.github/workflows/release.yml` (`workflow_dispatch` on `main` with the
  `version` input; protected by `concurrency: release`; never push release tags by hand).
  By default a run stops after signing and keeps only the Play bundle as the `play-bundle` artifact;
  `upload_play` uploads that signed bundle to Play's internal track as a draft without creating a tag
  or GitHub release, and the provenance record, tag and GitHub release need the input `publish`.
  `scripts/check_release_trust.py` stops both kinds of run before the build if `app/trust/production.json`
  has no witness key, a malformed one, or staging's. An empty `seen_witness_key` passes and is named in the
  run's log: the app then tells the library that there is no second witness (`no_seen_witness`).
  `validate-and-build` checks out `github.sha`, verifies `main` ancestry, matches `version`
  against `app/build.gradle.kts`, enforces monotonic `versionCode` and non-decreasing
  `versionName`, runs `scripts/check-no-binaries.sh`, builds unsigned `krotriPlay` AAB and
  `krotriGithub`/`krotriFdroid` APKs (`kyFdroid` is built and signed by the main F-Droid
  repository), and runs `checkExportedComponents*Release`, zero-Google mapping, and fixture
  checks. A dedicated read-only `inspect-unsigned` job (`permissions: { contents: read }`, no
  `id-token`, no signing environment, no repo checkout) validates canonical ZIP structure
  (accepting local extra fields up to 16 KiB for AGP/`zipalign` alignment padding, central-
  directory extra fields, standard mode bits, and `aapt2 optimize` mixed-case short names
  under `res/`; refusing prepended/trailing bytes, archive/entry comments, gaps, ZIP64, header
  mismatches, encryption, unsupported methods, unsafe names, Unicode NFC/NFD collisions, case
  collisions outside `res/`, corrupt CRC/deflate streams, and zip bombs) and inspects all
  three unsigned files with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool`
  (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exactly
  the native libraries in `expected_so` (`libgojni.so` for `arm64-v8a`), no fixtures, and manifest `org.kysecurity.release.brand`/`channel`
  consistency — which catches mislabelled/swapped files, while protection against compromised
  build dependencies relies on `gradle/verification-metadata.xml`, commit-pinned Actions, and
  review) before emitting verified SHA-256 digests. The isolated `sign-and-publish` job
  (`environment: release`, no repo checkout, no `bundletool`/`aapt2`) re-checks `main`
  ancestry, reads `gradle/release-signing-cert-sha256.txt` at `github.sha` (failing closed if
  empty), verifies the unsigned files match those digests, checks the keystore certificate
  SHA-256 before signing, signs the AAB (`jarsigner -sigfile RELEASE`) and APKs (`zipalign
  -P 16` + `apksigner` v2/v3 only, `--v1-signing-enabled false`, verified at
  `--min-sdk-version 31`), verifies certificate SHA-256 on every signed file, verifies via a
  single entry point that every ZIP entry's decompressed content is unchanged (allowing only
  `META-INF/MANIFEST.MF`, `META-INF/RELEASE.SF`, and `META-INF/RELEASE.{RSA,EC,DSA}` on the
  AAB and zero added entries on APKs), and with `publish` attests provenance for `github.sha`, creates
  `refs/tags/v<version>` via the Git Refs API and reads it back, uploads to a draft release,
  verifies asset names, `state=uploaded`, sizes, and `sha256:` digests by release ID, and
  publishes. Halfway recovery: a failed release can leave a harmless public provenance record;
  once `refs/tags/v<version>` exists it is public and **must never be deleted or moved**;
  **never** publish a partial draft (delete only an unfinished draft if needed), fix the
  issue, and bump `versionCode` + `versionName` on `main`. The byte-identical shared
  `scripts/release_verify.py`, app config `scripts/release_config.json`, and hostile-fixture +
  parity/SHA-256 suite `scripts/test_release_verify.py` run in CI. `settings.gradle.kts` reads
  Maven Central through `MavenCentralMirror` before `mavenCentral()` and filters
  `gradlePluginPortal()` with `excludeGroupByRegex("org\\.jetbrains\\.kotlin.*")` so non-Kotlin
  plugin dependencies route through the mirror without Kotlin marker drift. Unsigned PR builds
  omit `KY_RELEASE_STORE_FILE`. Store listing, Data Safety, and reviewer qualification notes
  live in `docs/play-store/` and `fastlane/metadata/android/en-US/`.
- The wire layer is `org.kysecurity.drive.core`: no Android imports, so iOS can mirror it.
  It uses the platform's `HttpURLConnection` and `org.json`.
- User documentation is the mdBook manual under `docs/`, in the Ky suite's documentation
  format (owner, 2026-11-16); `docs/AGENTS.md` is its contract. A change that alters what a
  user sees or does updates the manual in the same PR.
- Transfer blocks submitted to process-owned `Work` capture the application context,
  never an Activity or its views, so uploads and saves may outlive their screen.
- The look and the Android conventions follow `KyPost-for-Android`: Busnes palettes, the
  adaptive shell with the rail on the right, Activity Embedding and app lock. The
  benchmark is Google Drive.
