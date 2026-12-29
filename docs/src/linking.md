# Link a phone

Linking authorizes this installation to access your account. Each phone has its own
device token and signing key, so an administrator can revoke one phone independently.

## Sign in with an account

On Krotri Drive, a Krotri Account links the phone without a second screen:

1. Tap **Sign in with Krotri Account**. The sign-in page opens in Chrome or Firefox. Other browsers
   aren't used, because the page's answer carries your encryption key, locked so that only this phone can open it.
2. Sign in there as usual. The browser then hands the answer back to the app.
3. Wait for **Signed in as …**. The app then offers its own lock, which you can skip.

If Android would keep that answer in the browser, the app says so first and opens the settings where
you turn on **Open supported links**.

A phone that signed in this way can only read. The server ends each sign-in after 24 hours at the
latest, and the app then shows **Sign in again**. The phone counts the 24 hours too, so files close in time without a
connection. After a restart of the phone the app has to reach the server once before it goes on. Nothing is deleted by that. Signing in again takes
the place of the old link, so the phone doesn't count twice.

**Files** then shows your [encrypted files](files.md#encrypted-files-on-krotri-drive) to open and save.

If the server doesn't offer this sign-in yet, the button opens the server in your browser instead. Link the phone with a code then.

A phone that was linked with a code keeps that link. To use the sign-in there, unlink it first.

## Scan and confirm

1. Sign in on another screen using your ordinary account.
2. Open **Settings → Phones & apps → Link a phone** and complete the server's step-up
   check. The server may label its device-management section differently in older versions.
3. On Android, tap **Scan the code** (or **Enter pairing code** on Krotri Drive to paste a link or review code). Allow camera access and scan the QR code displayed
   by the server.
4. Read the server hostname in **Link this phone?**. Continue only if it is the server
   where you opened the link screen yourself, then tap **Link**.
5. Wait for **Linked as …**. Open Settings to check the server and account.

On Krotri Drive, you can also tap **Try demo** on the first-run screen to explore sample workspaces, folders, Trash, and Shared items offline on your device. Demo mode makes no network calls and stores nothing on disk; choose **Exit demo** in Settings when finished.

The code is single-use and expires after two minutes. If it is already used or expired,
show a fresh one and scan again. Do not send the QR code to someone else or attach it
to a bug report: anyone who redeems it in time may link a device.

The app generates a non-exportable signing key before redeeming the code and verifies
that the returned device token belongs to the account the server identified. It then
stores the encrypted session and pins the server certificate's public key on the phone.
A pin included in the QR code must match during the exchange. Scanning a code without confirming and
successfully completing the exchange does not link a phone.

## Linking again

If the app says **Signed out**, the server did not accept the phone. Nothing was deleted:
tap **Try again**, or open the app again later. If it stays, show a new code on the
same server and for the same account. A signed-out installation retains its account
binding. Linking it directly to a different account or server is refused; first use
[Unlink this phone](unlinking.md#unlink-from-the-phone).

If the server revokes the device, the app asks a second time and then deletes its local
session. It must then link again as a new device.

## After linking

The app offers **Lock Krotri Drive with a PIN?**. Choose **Choose a PIN** to enable it, or
**Not now** and configure it later under Settings → Security. See
[Settings and app lock](settings.md) for the consequences of each setting.
