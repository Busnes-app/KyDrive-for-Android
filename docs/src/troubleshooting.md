# Troubleshooting

## Linking and connection errors

| Message or symptom | What to check |
|---|---|
| That is not a Krotri Drive link code | Scan the server's phone-link QR code, not a browser sign-in, desktop link or file-share QR code |
| Code was already used or expired | Generate a fresh code and scan within two minutes |
| Signed out, or access is paused | Nothing was deleted. Tap **Try again**, or open the app again once the server is reachable. If **Signed out** stays, link again with a new code for the same account |
| Sign in again | Your sign-in has ended, at the latest 24 hours after it began, or the phone was restarted and hasn't reached the server since. Nothing was deleted. Check the connection and tap **Try again**, or sign in again |
| Signing in needs Chrome or Firefox | Install or enable one of them. If your default browser is one of the two, the app uses that one |
| Your account has no encryption key yet | Open Krotri Drive in the browser once and finish its setup, then sign in on the phone again |
| The encryption key isn't the one the server has for your account | Nothing was opened. Sign in again. If it stays, contact support |
| Your account has reached its limit of linked phones | Remove one you no longer use under **Settings → Phones & apps** in the web app |
| Check this phone's clock | The clocks of the phone and the server are more than 5 minutes apart. Nothing was deleted. Turn on automatic date and time in Android's settings, then tap **Try again**. If the phone's time is right, ask the operator to check the server's |
| Your organization isn't active right now | Nothing was deleted, and your files open again when it is active. Tap **Try again** then. An upload that was under way has to be started again |
| Phone holds another account's files | Unlink in Settings before switching account or server |
| Still deleting its earlier data | An earlier link ended and its data isn't all deleted yet. Close the app, open it again, then link or sign in. If the message stays, clear the app's storage in Android's settings: that deletes everything the app keeps on the phone, unfinished uploads included |
| Something else changed this phone's link | A sign-in finished, or the link ended, while the code was being used. The app shows the link that is there now. Scan a new code only if you still need one |
| Could not reach the server | Check Wi-Fi/mobile data, LAN/VPN requirements, DNS and the exact HTTPS hostname |
| Phone does not trust the certificate | Ask the operator to check validity dates, hostname and complete certificate chain to Android system CAs; the app also enforces its certificate-strength policy |
| Server could not prove it is the same server | Check the hostname and contact the operator; certificate rollover needs the server identity key and a fresh signed statement. Link again only after confirming the server |
| Server refused to link this phone | Check server compatibility and its device quota; provide the error number to the operator |
| Camera cannot scan | Grant camera permission in Android settings, improve lighting and show a fresh unobstructed code |

The app has no "ignore certificate errors" switch. User-installed CAs are intentionally
not trusted. Fix the server certificate or use an appropriately trusted HTTPS endpoint.
Android's clock must be accurate for both certificate validity and signed-request time
checks. Older servers may require an upgrade to support phone linking and device signing.

## Files and workspace access

| Message or symptom | Next step |
|---|---|
| Shared is empty | Ask the workspace owner to verify your group membership or direct share |
| You don't have permission | Refresh; ask the owner about current access |
| This workspace is encrypted | A phone linked with a code cannot open it. Tap **Open in the browser** |
| This server stores only encrypted files | A phone linked with a code cannot open them. Use the server in the browser. On Krotri Drive, unlink the phone and sign in with your account. If that is no longer true of your own server, unlink the phone in Settings and link it again |
| Are these your own files? | Normal the first time on this phone, or once after an update. Tap **Yes, open my files** if you expect your files here |
| This isn't your own workspace | Your account didn't create what the server shows. Don't add files. Nothing was opened. Tell your administrator |
| This phone can't confirm that this workspace is yours | If you replaced your encryption key yourself, use the browser. If not, tell your administrator |
| These files are older than before, or this workspace can't be checked | Don't add files, also not in the browser. Nothing was deleted. Tell your administrator |
| This isn't the encrypted folder this phone knows | The server names another folder than before. Ask your administrator before you use it |
| No files to show yet | Open Krotri Drive in the browser once and finish its setup |
| Re-check this phone | Only if your administrator restored or reset your device record. This phone keeps what it saw of each workspace |
| Shared says that files open in the browser | This version shows only your own encrypted files |
| The saved file may be incomplete | The save stopped midway, for example because the phone is full. Delete the copy, free some space and save again |
| A workspace is encrypted, but this phone could not note that | The phone may be full. The app must note which workspaces are encrypted before it goes on, so readable ones wait too. Free some space and try again |
| The list of encrypted workspaces on this phone is damaged | The app stops rather than guess what is encrypted. Tap **Open Settings**, unlink the phone and link it again. Files on the server and files you saved outside the app stay. Start an unfinished upload again |
| That is no longer there | Refresh; the item may have moved, been trashed or become inaccessible |
| Changed on the server/name taken | Refresh and use a different name where appropriate |
| Not enough space | Ask the workspace manager about quota, trash and retained versions |
| The file is larger than the server accepts | Upload a smaller file, or ask the operator about the limit |
| Too many uploads are under way | Wait until one has finished, then try again |
| The server has no storage left for this upload | Ask whoever manages the server |
| This list is too long for the app | Open that folder in the browser |
| No app opens this kind of file | Install a compatible viewer, or save a copy using the file's Actions menu |
| Can't upload: name/size unknown | Choose a normal file whose document provider exposes a valid name and size |
| File changed or arrived damaged | Refresh the listing and retry; remove any partial destination if its provider refused cleanup |

Write controls depend on the current workspace and role. They are absent in read-only
destinations and trash, and the server independently checks every request.

## Lock problems

For **Too many wrong PINs**, wait for the displayed delay. Restarting the app does not
clear failed attempts. If biometrics stopped after enrollment changed, unlock with
the PIN and enable biometrics again. If you forgot the PIN, see
[If you forget the PIN](settings.md#if-you-forget-the-pin).

A blank recent-app card or blocked screenshot is intentional screen protection in
production builds. It is not a rendering failure.

## Report a bug

Use [GitHub Issues](https://github.com/Busnes-app/KyDrive-for-Android/issues) for ordinary
bugs. Include the app version/source commit, Android version and device type, the
server version, reproduction steps, expected result, actual result and displayed
error number. Say whether it happens on Wi-Fi, mobile data or a VPN.

Do not include device tokens, PINs, QR codes, private filenames or file contents.
Report suspected vulnerabilities privately through
[SECURITY.md](https://github.com/Busnes-app/KyDrive-for-Android/blob/main/SECURITY.md).
