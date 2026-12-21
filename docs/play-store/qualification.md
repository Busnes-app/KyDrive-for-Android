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

- `krotriPlay` release bundle (`.aab`) and `krotriGithub`/`krotriFdroid` APKs are built and signed via `.github/workflows/release.yml` (tag `v*`, `environment: release`). `kyFdroid` is built and signed by the main F-Droid repository and is not published by this workflow.
- All three release artifacts (including the `krotriPlay` `.aab` bundle and both APKs) are verified free of Google Play Services / Firebase and scanned for test certificate/key fixtures (`.pem`, `.key`, `.crt`, `.p12`, `.jks`).
- `checkExportedComponents` passes across all release variants.
- Note for hosted E2EE Vault launch: full native vault sync and Wave 3 keyring handoff are tracked under `kydrive-server/docs/superpowers/specs/2026-12-11-native-vault-clients.md` (requires `KyIdentity-server` `0b` and `kydrive-server` `4a+` server routes first).
