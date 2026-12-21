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
  variants), Keystore aliases, `kydrive://` and `KyDrive-*` headers stay.
- Linking is by QR code (`kydrive://link?srv=<origin>&code=<code>`, optionally with `&pin=`)
  on Ky (`kyFdroid`) builds, redeemed with `POST /api/devices/token`,
  `grant=qr&code=&name=&platform=android`. On Krotri (`krotriPlay`, `krotriGithub`, `krotriFdroid`) builds, the unlinked screen adds
  browser sign-in (**Sign in with Krotri Account** -> `https://drive.krotri.app/api/sso/kysignon/login`,
  no server address field, standalone without Krotri Auth), **Enter pairing code** (`core/ReviewPairing.kt`
  + `Api.exchangeReviewCode`, routing `KR-` 100+-bit Crockford review codes exclusively to compiled-in
  `https://id.demo.krotri.app/review/pair`, requiring returned `origin` and `kydrive://link` payload
  to match `https://drive.demo.krotri.app`, failing closed on malformed `KR-` codes, refusing normal
  links for the demo origin, and delivering outcomes via process-scoped `ReviewExchangeState`), and
  offline in-memory **Try demo** (`DemoDrive.kt` / `DemoMode`, zero network/disk/Keystore writes,
  **Exit demo** in Settings). Ky builds leave `HOSTED_SERVER`, `REVIEW_PAIR_URL` and `REVIEW_APP_ORIGIN`
  empty and keep their sign-in screen unchanged.
- The `kyd_` device token is encrypted under a non-exportable Android Keystore AES-GCM key,
  stored in `noBackupFilesDir`. It is never logged, put in a URL or shown.
- Every token request is signed (owner, 2026-11-16): `DeviceSigningKey` makes a P-256
  Keystore key per link (alias `kydrive-device-signing-v1-<uuid>`, saved in the session;
  TEE, no user authentication, so background work signs) before the code is redeemed, and
  `redeem` enrols it as `publicKey`. `core/Signing.kt` is `kydrive-request-v1` from
  KyDrive-server `internal/api/devicesig.go`; `app/src/test/resources/device-signing-v1.json`
  is a byte-for-byte copy of the server's golden vector. Headers a request sends go through
  `Api.open(headers, body)` so they are signed; never set one on the connection afterwards.
- `device_revoked` and Unlink always wipe: delete the Keystore keys first, then the cache,
  jobs and token. A wipe marker makes the wipe resume after a crash. The phone holds no
  unsaved user work.
- TLS only, against system CAs only. Never cleartext, never user-installed CAs, with no
  option to enable either (owner, 2026-11-15). Refuse redirects.
  Explicit `-PscreenshotCa` debug builds can also trust the per-run screenshot server CA
  or the committed TLS-test CA via `debug-overrides`. The committed CA's key is public:
  that APK is for isolated synthetic tests only, never real accounts. `src/main` and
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
- Signed release artifacts are built by `.github/workflows/release.yml` on `v*` tags in the
  `release` environment using env-backed `signingConfigs.release` (`KY_RELEASE_STORE_FILE`,
  `KY_RELEASE_STORE_PASSWORD`, `KY_RELEASE_KEY_ALIAS`, `KY_RELEASE_KEY_PASSWORD`), producing
  the signed Krotri artifacts (`krotriPlay` AAB, `krotriGithub` APK, and `krotriFdroid` APK
  for our own F-Droid repo) with fixture scans across both the `.aab` and APKs, SHA-256
  checksums, and provenance attestation (`kyFdroid` is built and signed by the main F-Droid
  repository). Unsigned PR builds omit `KY_RELEASE_STORE_FILE`. Store listing, Data Safety,
  and reviewer qualification notes live in `docs/play-store/` and `fastlane/metadata/android/en-US/`.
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
