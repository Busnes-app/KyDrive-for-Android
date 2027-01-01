# Google Play Release Qualification — Krotri Drive

## Permissions & Policy Declarations

- `android.permission.INTERNET` — HTTPS communication with the user's Krotri Drive server.
- `android.permission.CAMERA` — Optional QR code scanning for pairing (`zxing-android-embedded`); not required to launch or use hosted sign-in / demo mode.
- `android.permission.USE_BIOMETRIC` — Optional strong biometric unlock when App Lock is enabled.
- **No** `MANAGE_EXTERNAL_STORAGE`, **no** background location, **no** `REQUEST_INSTALL_PACKAGES`, **no** foreground media/call service permissions.

## App Access for Google Play Reviewers

Krotri Drive supports two reviewer access paths without requiring a production Krotri account:

1. **Try demo (offline):** Tap **Try demo** on the sign-in screen to inspect sample workspaces, folders, files, previews, and Settings offline with zero network writes.
2. **Store-review pairing code (`KR-`):** Tap **Enter pairing code** on the sign-in screen and enter the single-use `KR-...` code provided in Play Console App Access instructions (exchanged exclusively against `https://id.demo.krotri.app/review/pair` for `https://drive.demo.krotri.app`).

## Build & Signing Checklist

- `krotriPlay` release bundle (`.aab`) and `krotriGithub`/`krotriFdroid` APKs are built unsigned and then inspected, signed, attested, tagged, and published via `.github/workflows/release.yml` (`workflow_dispatch` on `main` with the `version` input; attestation, tag and GitHub release only with the input `publish`, otherwise the run ends with the signed bundle as an artifact; signing runs in `environment: release` without checking out repository code and checks the signing certificate SHA-256 against `gradle/release-signing-cert-sha256.txt`). `kyFdroid` is built and signed by the main F-Droid repository and is not published by this workflow.
- **CI (`.github/workflows/ci.yml`):** runs `scripts/check-no-binaries.sh`, unit tests, lint, `scripts/test_release_verify.py` (shared `scripts/release_verify.py` SHA-256 guard, `release.yml` parity, and hostile fixtures), `checkExportedComponents*` across debug/release variants, `git diff --exit-code -- gradle/verification-metadata.xml`, Jazzer fuzzing, real-server tests, emulator TLS-floor & lock-recreation tests, and `:app:assembleRelease` (APKs only) with zero-Google mapping checks, canonical ZIP validation, and fixture scans.
- **Release (`.github/workflows/release.yml`):** does not re-run unit tests or lint (those run in `ci.yml`); it builds unsigned `krotriPlay` `.aab` and `krotriGithub`/`krotriFdroid` APKs with `scripts/check-no-binaries.sh`, `checkExportedComponents*Release`, monotonic `versionCode`/non-decreasing `versionName` checks, and zero-Google mapping checks. A dedicated read-only `inspect-unsigned` job (`permissions: { contents: read }`, no `id-token`, no signing environment, no repo checkout) runs canonical ZIP validation and inspects unsigned artifacts with pinned `aapt2` (`36.0.0`) and SHA-256-pinned Google `bundletool` (`applicationId`, `versionName`, `versionCode`, non-debuggable, single `base` module, exactly the native libraries in `expected_so` (`libgojni.so` for `arm64-v8a`), no fixtures, and manifest `org.kysecurity.release.brand`/`channel` consistency — which catches mislabelled/swapped files, while protection against compromised build dependencies comes from `gradle/verification-metadata.xml`, commit-pinned Actions, and review) before emitting verified SHA-256 digests. `sign-and-publish` (`environment: release`, no repo checkout, no `bundletool`/`aapt2`) re-checks `main` ancestry, reads `gradle/release-signing-cert-sha256.txt` (failing closed when unset), verifies inspected digests, signs AAB (`jarsigner -sigfile RELEASE`) and APKs (v2/v3 only, verified at `--min-sdk-version 31`), checks certificate SHA-256 before and after signing, verifies decompressed-entry equivalence and, with `publish`, attests provenance, creates the tag via Git Refs API, verifies uploaded draft assets by release ID, and publishes.
- Note for hosted E2EE Vault launch: full native vault sync and Wave 3 keyring handoff are tracked under `kydrive-server/docs/superpowers/specs/2026-12-11-native-vault-clients.md` (requires `KyIdentity-server` `0b` and `kydrive-server` `4a+` server routes first).
