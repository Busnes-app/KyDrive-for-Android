# Files and workspaces

## Navigate

**Files** opens **My files**, your private personal workspace. The server creates that
workspace on first use if necessary. **Shared** lists organization workspaces you may
access and files or folders shared directly with you.

Tap a workspace or folder to enter it. The Up button and Android Back move through the
current tab's folder history. Files and Shared keep separate histories during the
current session. Workspaces and folders appear before files, sorted by name; file rows
show their size and modification date when available.

Use **More options → Refresh** to reload the current listing. An empty personal folder
says **This folder is empty**. An empty Shared list means there are no visible shared
destinations for this account; ask the workspace owner about membership.

## Encrypted files on Krotri Drive

After a [sign-in with your Krotri Account](linking.md#sign-in-with-an-account), **Files** shows your own
encrypted files. You can open them, save a copy, inspect earlier versions, browse the trash and search file
and folder names on your phone. Adding, renaming, moving, restoring and deleting stay in the
browser, and so do files others share with you and files without a connection. If you never used Krotri Drive before, open it
in the browser once: that sets up your encrypted files.

- **Search:** tap **Search** in the top bar to find files and folders in your encrypted **My files** by name.
  Search runs on this phone over names already checked by the app and sends no search terms to the server.
- **Versions:** open a file's **Actions** menu and choose **Versions** to list stored versions, then open or
  save any verified version to this phone.
- **Trash:** choose **More options → Trash** to browse trashed encrypted files and folders and open, save or
  inspect their versions. Restoring and permanently deleting stay in the browser.

Each time, the app first checks that your account created the workspace, and that the server shows the real and
newest state of your files.

- **Are these your own files?** is normal the first time you open your files on a phone, and once after the
  update that added this question. The app can't tell which of
  several workspaces your account created is **My files**, so it asks before it shows any name. Tap **Yes, open my
  files** if you expect your files here. From then on, this phone notices older or changed files, and another
  workspace in their place. If you then see other files than in the browser, tell your administrator.
- **This isn't your own workspace** means that your account didn't create what the server shows. Nothing opens. Tell
  your administrator.
- **This phone can't confirm that this workspace is yours** can follow after you replaced your encryption key. If
  you did that yourself, open your files in the browser. If not, tell your administrator.
- **This workspace was restored** means that the server went back to a backup and somebody accepted that newer
  changes are lost. The app says who. Your choice counts on this phone only.
- If the files are older than before, or differ from what your devices saw, the app shows none of them and says
  why. Tell your administrator. Nothing is deleted.
- **This isn't the encrypted folder this phone knows** means that the server now names another one. Ask your
  administrator before you use it.

To open a file, the app downloads all of it, checks it and only then hands it to another app. You see the
size and the progress, and can cancel. The download stays encrypted on the phone. The last four files stay
open for a second look; locking the app, signing out or a pause closes them. So does a later check that refuses
your files or has a question; it also stops a save that is still running. While a check runs, reading and saving wait for it,
for up to two minutes. After that, reading fails until the check is done, and a save stops as incomplete. While a file is open, the app keeps asking the
server whether you may still read it, so it can stay readable for up to 10 minutes after your access ended.

## Encrypted workspaces on your own server

A phone linked with a code can't open encrypted files. An encrypted workspace has a lock in the **Shared**
list. When you open it, the app says **This workspace is encrypted. Open it in the browser**,
and **Open in the browser** opens your server's web page. Some servers store only encrypted
files. There the app says so instead of showing files.

The app asks the server before it opens a folder, adds or changes something, and sends no file
names and no files to a workspace that is encrypted by then. Only an empty workspace can
become encrypted. If that happens in the moment after the question, the name of a new folder
or file may still be on its way. During a long upload the app asks again before each further
piece of 8 MB, so one piece may still be on its way. The app then stops, tries to cancel the
upload on the server and says that the file was not uploaded. Once this phone has seen a workspace or a
server as encrypted, it keeps to that, even if the server later stops saying so. Unlinking the
phone in Settings ends it.

## Permissions

| Label | What Android exposes |
|---|---|
| Can view | Browse, open and save permitted files |
| Can edit | View actions, uploads, new folders, rename, trash and restore |
| Can manage | The same file actions; permission management uses the web app |

The server remains authoritative. A permission can change while a screen is open, and
the server can refuse an action even when it was previously visible. A direct share
does not grant access to the rest of its workspace. People and group membership are
managed through the suite's directory and web administration, not the Android app.

## Open a file

Tap the file, or use its **Actions → Open** menu. Android starts a compatible installed
viewer. Krotri Drive grants that viewer read access to a stream of the selected revision;
it does not make a persistent offline copy. If the file changes on the server, the
old stream cannot silently switch to the new revision.

If no viewer is installed, the app says **No app on this phone opens this kind of
file**. Install a suitable viewer, or use [Save to this phone](transfers.md#save-a-copy).
Changes made in another app are not automatically uploaded to Krotri Drive.

## New folder and rename

1. Open a writable workspace and the destination folder.
2. For a new folder, choose **Add → New folder**. To rename an item, open the **Actions**
   button beside its name and choose **Rename**.
3. Enter the name and tap **OK**. Cancel leaves the item unchanged.

Names must occupy 1–255 UTF-8 bytes, without slashes, backslashes, control/format
characters or leading/trailing whitespace; `.` and `..` are not accepted. Some
non-English characters occupy several bytes. The server can also reject a conflicting
name. Refresh the listing before retrying a conflict.

## Trash and restore

Choose **Actions → Move to trash** to trash an item. The confirmation message offers
**Undo**, which asks the server to restore it. To restore later:

1. Open its workspace and choose **More options → Trash**.
2. Find the item, open **Actions**, and choose **Restore**.
3. Return to the live listing and refresh if needed.

Trash is a flat list for the workspace. Restore requires write permission. Android
does not expose permanent deletion or trash-retention controls. Trashed content and
retained versions may still count against the server's storage quota.
