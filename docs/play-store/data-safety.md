# Google Play Data Safety — Krotri Drive

## Summary

- **Does your app collect or share any of the required user data types?** Yes (user files and account identifiers strictly to sync with the user's Krotri account; zero sharing with third parties).
- **Is all of the user data collected by your app encrypted in transit?** Yes (TLS with strict certificate strength floor and leaf pinning; cleartext disabled).
- **Do you provide a way for users to request that their data is deleted?** Yes (account and data deletion via Krotri Account settings and `https://krotri.com/privacy.html`, plus immediate local wipe on Unlink or on a confirmed device revocation that asks for one).

## Data Types

| Category | Type | Collected | Shared | Purpose | Ephemeral / Optional |
|---|---|---|---|---|---|
| Personal info | Account identifier / email | Yes | No | App functionality, Account management | Required for signed-in accounts (not used in Try demo) |
| Files and docs | User-selected files & folders | Yes | No | App functionality (user-initiated upload/download/sync) | User-initiated |
| App info and performance | Crash logs / diagnostics | No | No | — | Zero crash/analytics SDKs |
| Device or other IDs | Device pairing ID (per-link random UUID) | Yes | No | Fraud prevention, security, and compliance (signed requests & remote revocation) | Cleared on Unlink / wipe |

## Security Practices

- Zero Google Play Services, Firebase, advertising, or analytics SDKs in any variant.
- `android:allowBackup="false"` and strict `data_extraction_rules.xml` excluding all domains.
- Device token and signing key held in Android Keystore (`noBackupFilesDir`).
- `FLAG_SECURE` enabled on every release screen.
