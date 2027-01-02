# Changelog

## 0.1.3 — pending

- In encrypted **My files**, Krotri Drive can now search file and folder names on the phone, browse trashed
  files and folders (read-only), and open or save earlier verified versions of a file from **Actions → Versions**.
- Krotri Drive opens your encrypted files only if your own account created their workspace. The first time on a
  phone, also after this update, it asks whether these are your own files before it shows any name.
- PIN fields show dots instead of the digits.
- Saving a file a second time keeps its ending: "Plan (1).txt", not "Plan.txt (1)".
- The hourly check whether this phone is still linked ends together with the link, not up to an hour later.
- Settings shows whether fingerprint or face unlock is on each time you return to it. After a fingerprint was
  added, the switch could still say "on" until Settings was opened again.

## 0.1.2 — pending

- The app says when a workspace is encrypted, and stops before sending to it. It shows "This
  workspace is encrypted. Open it in the browser." with a button that opens the server's web page.
  On a server that stores only encrypted files, Krotri Drive among them, it says so for the whole
  server. An upload chosen before such a change ends with a message, and the file on the phone
  stays as it is. The phone remembers what it has seen as encrypted until it is erased or unlinked in Settings.
  Readable workspaces work as before; the app asks the server two short questions more before it
  opens a folder or changes something.
- Krotri Drive now contains the library that opens encrypted workspaces, built from source.
  The app is about 6 MB larger, and its release builds run on 64-bit ARM phones only.
  KyDrive on F-Droid is unchanged.
- Krotri Drive can sign in with a Krotri Account in the browser, without a second screen and a code,
  once the server offers it. The phone then only reads, and signs in again after 24 hours at the latest.
  The phone counts that time itself, also without a connection, and asks the server again after a restart.
- Krotri Drive opens and saves your own encrypted files after such a sign-in. It checks first that the server
  shows their real and newest state, and shows none if not. Files shared by others, changes and files without a
  connection stay in the browser. A phone linked with a code says, as before, that it can't open encrypted files.
- When the phone's clock is wrong, the app says so instead of "Signed out". A refused upload says
  whether the workspace is full or the file is too large, when the server names the reason. A part of
  an upload that took too long is sent again. A list too long for the app no longer looks like a lost connection.
- An upload no longer fails when the server is busy for a moment while saving it. The app waits as
  long as the server asks and tries that last step again, up to five times, without sending the file
  again.
- While an organization is stopped, the app says "Your organization isn't active right now", closes
  files open in other apps and offers only **Try again**. Nothing is deleted and the phone stays
  linked. An upload that was under way ends and has to be started again.
- A list from the server in a form the app can't read counts as a lost connection, like any other unusable answer.
- An unexpected server answer no longer deletes anything on the phone. A revocation is confirmed
  with a second request first. With an erase it removes everything as before; without one it
  removes only the link and its keys. Any other refusal, or 24 hours without an answer, pauses
  access and offers **Try again**. A session the phone cannot read for a moment is kept.
- The app asks the server about once an hour whether this phone is still linked, also when nobody opens
  it. A phone that was revoked with an erase no longer keeps its data until the app is opened. This needs
  two ordinary permissions, to see whether there is a network and to go on after a restart.
- An erase or a removal that couldn't delete everything goes on each time the app opens, and the app
  says so instead of reporting it as done. Files open in other apps close after 24 hours without an
  answer, also when nothing is requested. The 24 hours run on the phone's own running time: changing
  its date or time makes no difference, and after a restart during an outage the server is asked first.
- An erase also resets the display settings, and counts as done only when the PIN is really gone.
- Saving over an existing file no longer empties or deletes it when the server refuses the download.
  A saved file whose size does not match the download is reported as possibly incomplete.

- Krotri (Play) builds show "Krotri, built on Ky Technologies." as the operator line in the
  sign-in footer and About (was "Krotri is operated by busnes.app LLC. Built on Ky Technologies.").
  Krotri is a registered d/b/a; ky-ui 0.19.1. F-Droid and GitHub builds are unchanged.

- The app is now Krotri Drive: **Drive** under the icon, **Krotri Drive** in the
  app, its messages and the manual. The name comes from ky-ui's `brand-build.json`
  (`app/brand-build.json`). The package ID, Keystore aliases and stored data are unchanged.

- Update Gradle to 9.9.2 and Android Gradle Plugin to 9.5.3. Updating the app
  requires no account, key or data migration.

## 0.1.1 — pending

- Prepare application version `0.1.1` (from `0.1.0`) for the compatible dependency refresh. Rebuild or install the updated application; this version bump requires no additional data, account, key or configuration migration.

- Refresh compatible Android and build-tool dependencies; no account, key or stored-data migration.


## 0.1.0 — unreleased

- Project skeleton: Gradle build with dependency verification, CI, the Busnes light and
  dark theme with Space Grotesk, a Files and Shared shell (bottom bar on phones, rail on
  tablets) and Settings (mode, rail side, about).
- Security baseline: `FLAG_SECURE` and overlay protection on every screen, no backups or
  device transfer, TLS against system CAs only.
- QR device linking with server/account confirmation and a per-link Android Keystore
  P-256 key that signs API requests.
- Personal and shared workspace browsing, streamed open in another app, verified save
  to device, resumable uploads, folders, rename, trash, undo and restore.
- Optional PIN/strong-biometric app lock, persistent attempt delays and configurable
  wipe threshold. Unlink/revocation erases local keys and session data.
- Automated unit, real-server, emulator lifecycle and QR parser fuzz tests; Android
  lint, exported-component checks, dependency verification and CodeQL in CI.
- Current user instructions, version/release policy, security reporting and live
  OpenSSF Best Practices/Scorecard badges.
- Certificate strength checks during the HTTPS handshake: RSA 2048 / EC 256 minimum
  keys and SHA-2 verified signatures across the platform-validated chain, including
  the anchor's key. Only the final self-issued anchor's unused signature is exempt.
- TLS leaf public-key pinning with signed certificate rollover on top of system trust
  and the certificate-strength floor. Upgrading an existing session learns its pin on
  the next successful request; a changed certificate without the learned server identity
  key requires relinking. Background transfers avoid retaining their Activity.
- A 14-chapter mdBook manual, contributor guide and documentation build/link checks in CI.

No user release has been published. Upgrading between development commits may require
relinking a phone when the server's device protocol changes. Planned photo backup,
persistent offline copies and the DocumentsProvider are not included in this version.
