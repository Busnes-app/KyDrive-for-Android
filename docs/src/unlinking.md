# Sign-out, revocation and unlinking

These actions have different effects. Copies you saved outside Krotri Drive are not part of
the app's local session and are not removed by any of them.

| Event | What the phone does | What remains on the server |
|---|---|---|
| Ordinary invalid/expired token | Shows signed out, deletes nothing and tries again each time the app opens; retains the account binding | Server files and the server's device record |
| Server cannot be reached or has a fault | Deletes nothing; after 24 hours, or a restart of the phone meanwhile, access pauses until it answers | Everything |
| The clocks of the phone and the server are more than 5 minutes apart | Deletes nothing; access pauses until they agree again | Everything |
| Your sign-in with an account has ended, or the phone restarted and hasn't reached the server since | Deletes nothing; asks you to sign in again, and still asks the server whether this phone was revoked | Everything |
| Your organization isn't active right now | Deletes nothing; access pauses until it is active again | Everything |
| Server revokes this device and asks for an erase | Asks the server a second time, then erases all local keys and data | Server files; server manages the revoked record |
| Server revokes this device without an erase | Asks the server a second time, then deletes only the session and its keys; the app lock stays | Server files; server manages the revoked record |
| Unlink this phone | Tries to revoke the device, then erases local keys/session even when unreachable | Server files; remove a stale device record manually if the request failed |
| Wrong-PIN erase threshold reached | Erases the app's local keys/session | Server files; manage the old device record in the web app |

The app asks the server about once an hour whether this phone is still linked, also when you don't
open it. Android decides the exact moment, and waits longer with an app you rarely use or while the
phone saves power.

## Link again after sign-out

Generate a fresh code for the same account and server, then [link again](linking.md).
The app refuses a replacement link to another account or origin until you unlink.

## Unlink from the phone

1. Open **Settings → Account → Unlink this phone**.
2. Read the confirmation naming the server, then choose **Unlink this phone**.
3. The app attempts revocation and wipes its local session regardless of the result.
4. If it says the server could not be reached, remove that phone under **Settings →
   Phones & apps** in the web app too.

Unlinking deletes keys before removing the stored session, making encrypted session
data unreadable. The app lock, its PIN and your display settings go too. A wipe that was interrupted or couldn't delete
something goes on each time you open the app. Until it is finished, the app shows nothing and can't
be linked again.
It does not delete your server workspace or files you saved through Android's picker.

On a phone that signed in with an account, the button is called **Sign out** and does the same.

One small record stays after unlinking, signing out and every erase: which versions of your encrypted workspaces this
phone has already seen, which of them is your own, and a random number for this phone. With it, the app can notice a server that later
shows an older version or another workspace. The versions are encrypted. The record holds no files, names, passwords or keys, and its file name doesn't tell the account. Uninstalling the app
or clearing its storage in Android's settings removes it. An app version that never opened an encrypted
workspace has not written one.

## Revoke a lost phone

Use an authorized browser session to revoke the phone in the server's device settings.
Future server requests using that credential are refused. A phone that is offline
cannot receive the revocation until it contacts the server; revocation is not a
remote guarantee that every previously delivered byte has vanished.

Also use Android's own lost-device controls as appropriate. Protect separately saved
copies and copies already delivered to other apps using their own controls.
