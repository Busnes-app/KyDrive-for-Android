# Privacy and security

The authoritative reporting process and maintainer commitments are in
[SECURITY.md](https://github.com/Busnes-app/KyDrive-for-Android/blob/main/SECURITY.md).
This chapter explains what a person using the app can rely on and where protection ends.

## Data on the phone

The device token and linked account record are stored in the app's private
`noBackupFilesDir`, encrypted with a non-exportable Android Keystore AES-256-GCM key.
The per-link P-256 request-signing key also stays in Keystore. Display preferences and
the salted, iterated PIN verifier are separate from that token; the verifier is mixed
with a Keystore HMAC key. Raw PINs are not saved.

After a sign-in with an account (Krotri Drive only), the app also stores the key that opens your
encrypted workspaces. It is encrypted with its own Keystore key that works only while the phone is
unlocked, and it is deleted when you sign out, when the server's revocation is confirmed, and on every
erase. The browser hands it over encrypted to a one-time key of this phone, and the app keeps it only when
it is the key the server lists for your account.

An erase leaves one encrypted [record of the workspace versions this phone has seen](unlinking.md#unlink-from-the-phone).

The current app keeps no files for use without a connection. It streams readable files. An encrypted file is
downloaded whole, still encrypted, into a file without a name that Android removes when it is closed. The app decrypts
only the pieces another app reads, in memory. **Save to this phone** deliberately creates a copy at the destination you choose.
That destination and any external viewer have their own storage and confidentiality
rules. Krotri Drive cannot revoke or erase copies they already received.

Android backup and device-transfer extraction are disabled. There is no Android-session
export or restore feature. If the installation or its Keystore keys are lost, link
again; authoritative files remain on the server. Server disaster recovery is the
server operator's responsibility, not a backup performed by this Android client.

## Encrypted files

Krotri Drive's own service stores only encrypted files. Your phone decrypts them; the server can't. It still sees sizes,
times and who has access.

Before it shows files, the app checks the signed history of your workspace, compares it with what this phone and
your other devices saw before, and asks an independent witness for the newest state. Older or changed files are refused.

**The first time has a limit.** When this phone opens a workspace for the first time and your account has no earlier
record of it, the app has nothing to compare its newest state with but the witness. It opens only a workspace that
your account created: its first record must carry the signature of your key, or of an earlier key of yours that
your present one provably replaced. It can't tell which of several workspaces your account created is **My files**,
so it asks you before it shows anything. It keeps your answer and checks all later changes against it.

After your access is withdrawn, a file that is open or being saved can stay readable for up to 10 minutes. The
app's own lock closes open files, but a save you started goes on.

## Network trust

The app uses HTTPS to the confirmed server origin, with Android's system CAs and normal
hostname verification. It refuses redirects and cleartext traffic. The certificate
strength policy adds checks during the TLS handshake: RSA keys of at least 2048 bits,
elliptic-curve keys of at least 256 bits, and SHA-2 or stronger verified certificate
signatures across the validated chain. The self-signature of a trust anchor is not
used as a security proof; the anchor's key strength is still checked.

The current policy accepts measurable RSA and EC certificate keys and signature
algorithm names that identify a SHA-2 or SHA-3 digest. Ed25519 certificate keys are refused.
An RSA-PSS signature is refused if Android reports only `RSASSA-PSS` without a digest
in the algorithm name; behavior depends on the certificate provider's name. These
compatibility limits do not classify those algorithms as weak. Operators need a
certificate chain the policy supports.

The linked session also pins the server certificate's public key. A QR link can supply
that pin; otherwise it is learned from the successful linking exchange. Existing sessions
learn it on their next successful request. A certificate renewal can update the pin only
with a fresh statement signed by the server identity key learned over the pinned connection.
The rollover lookup sends no device token or request signature and still enforces system
trust and certificate strength. Without that identity key, a changed certificate requires
linking again. There is no switch to bypass a mismatched pin.

Each linked-device request is signed using its non-exportable P-256 key and SHA-256.
The signed request format binds origin, method, target, timestamp, nonce, selected
state-changing headers and body digest. The server enforces device permissions and
replay checks. These signatures supplement HTTPS; they do not hide file contents
from the server or from a TLS endpoint the phone trusts.

Dedicated developer screenshot/test builds can trust a throwaway CA through Android's
debug-only configuration. This does not enable user CAs or certificate bypass in a
production build.

## Screens and app lock

Production screens use Android's secure-window and overlay protection. Text fields ask
keyboards not to learn from entered text. An installed keyboard and Android remain
part of the trusted device environment; these requests are not a defense against a
compromised OS or malicious root-level software.

The optional PIN/strong-biometric lock gates the screen and further reads through
Krotri Drive's shared-file stream. It does not require user authentication for the device
token/signing key because in-process background transfers must continue while locked.
Set a secure Android screen lock as well as the app lock.

## Collection and limits

The app has no analytics, crash SDK, advertisements or Google Play Services requirement.
It sends API requests and selected uploads to your configured Krotri Drive server. The
server and its operators can read files in workspaces that are not encrypted.
A phone linked with a code cannot open encrypted workspaces, and sends no names or files to a
workspace it knows to be encrypted. It asks before each action. If an empty workspace becomes
encrypted right after that, the server may still receive a new name, or the piece of up to 8 MB
that an upload is sending. The app then stops.
The first mark comes from the server, so a server that never says a workspace is encrypted
receives what you put there. The phone keeps the marks as hashes, without names.

The app cannot protect against a compromised server, root-level phone compromise,
bytes retained by another app, or copies you saved outside it. No independent security
audit is claimed. Review this chapter before relying on the pre-release app for
sensitive work.
