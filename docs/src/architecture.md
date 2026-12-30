# Architecture and API reference

This chapter is for developers integrating or changing the Android client. The Krotri Drive
server source defines the API; the Android app does not define a separate wire protocol.

## Layout

| Path | Responsibility |
|---|---|
| `app/src/main/java/org/kysecurity/drive/core/` | Portable wire models, request signing, file operations, transfer and certificate policy; no Android imports |
| `MainActivity.kt`, `Rows.kt` | Files/Shared navigation, item actions and system file pickers |
| `Session.kt`, `DeviceSigningKey.kt`, `DeviceTls.kt` | Android storage, Keystore and platform TLS adapters |
| `OpenProvider.kt`, `RecentFiles.kt` | Read-only proxy file descriptors for external viewers, and how many encrypted copies stay; not a DocumentsProvider |
| `Vaults.kt`, `VaultClient.kt`, `core/Vault.kt` | Encrypted workspaces: one client per link, the requests, the limits on access |
| `VaultScreens.kt` | What each result of a check shows, and which workspace this phone takes for the account's own |
| `app/src/krotri/`, `gocore/` | The Go library that decrypts and checks, and its binding; Krotri builds only |
| `lock/`, `SecureActivity.kt`, `UnlockActivity.kt` | PIN/biometric policy and protected-screen lifecycle |
| `Work.kt` | Process-owned background transfers and user-facing error mapping |
| `app/src/test/`, `app/src/androidTest/` | JVM tests, fuzz seeds, TLS fixtures and device lifecycle/transport tests |

## Linking input and output

The QR payload is `kydrive://link?srv=<encoded-origin>&code=<code>`. `srv` must be a bare
HTTPS origin with a hostname, optional port, no user information, query or fragment.
`code` is exactly 43 base64url characters. An optional `pin=sha256/<base64>` supplies
the expected leaf public-key hash; encode it as a query value, including any `+` character.
Duplicate/unknown parameters, malformed escapes and unsupported origins are refused
before a network request.

`POST /api/devices/token` sends form fields `grant=qr`, `code`, `name`, `platform=android`
and `publicKey` (standard-base64 SPKI DER). The response supplies a `kyd_` token,
`user_id` and `user`, and may supply the server's Ed25519 `identity_key`.
`GET /api/drive/device` may also supply that key and must identify the same account before
the session is saved. `DELETE /api/devices/self` revokes the current phone.

Never log or place the device token in a URL. The app sends it as `Authorization:
Bearer …`; request signatures are separate headers. The signature golden vector in
`app/src/test/resources/device-signing-v1.json` is shared with the server.

## Certificate rollover

All HTTPS connections, including the credential-free `GET /api/devices/tls-pin` lookup,
pass platform trust and the certificate-strength floor. Credentialed requests also check
the saved leaf pin inside the same handshake. A pin mismatch permits one lookup and one
retry; the lookup sends no token or signing headers. `TlsPins.accept` requires a statement
signed by the stored identity key for the observed leaf and hostname, within 24 hours of
the phone clock and newer than the saved freshness floor. The identity key is learned
once over the pinned connection and never replaced. `tls-pin-v1.json` is shared with the
server; a missing identity key requires relinking after a certificate change.

## File operations

| Operation | Request | Result used by the client |
|---|---|---|
| Visible workspaces | `GET /api/drive/workspaces` | Array with workspace ID, name, kind, role and head; `vault` marks an encrypted one |
| What the server stores | `GET /api/settings` | `e2e_only` marks a server that stores only encrypted files |
| Ensure personal workspace | `POST /api/drive/personal-workspace` | Workspace ID, followed by a workspace reload |
| Folder/file listing | `GET /api/drive/workspaces/{id}/folders` and `/files` | Arrays; `?trash=true` selects trash |
| Direct shares | `GET /api/drive/shared-with-me` | Shared item kind, IDs, workspace name and role |
| Shared folder children | `GET /api/drive/folders/{id}/children` | `folders` and `files` arrays |
| File metadata | `GET /api/drive/files/{id}` | Revision, size, SHA-256 digest and modification time |
| New folder | `POST /api/drive/workspaces/{id}/folders` | New folder metadata |
| Rename | `PUT /api/drive/files/{id}/location` or `/folders/{id}/location` | Updated item; files include an expected revision |
| Trash/restore | `PUT /api/drive/files/{id}/trash` or `/folders/{id}/trash` | Change confirmation; the client reloads |
| Download/open | `GET /api/drive/files/{id}/download` | File bytes; range opens require `206` and bind the listed digest with `If-Range` |
| Upload | `POST /api/drive/workspaces/{id}/upload-sessions`, then `PUT /api/drive/upload-sessions/{id}` and `POST …/complete` | Session ID, accepted offset and completed file metadata |

Every call on files takes a `PlainWorkspace` (`core/PlainWorkspace.kt`). Only `Drive.plain` makes
one: it reads the workspace list and the settings, and throws `Encrypted` when the workspace or the
server is marked now or was before (`Marks`, kept by `SessionStore.marks`). The app asks inside each
action, and every request asks the marks again. A `403` with the `code` `e2e_only` or the server's
`409` for an encrypted workspace adds a mark, and nothing is tried again. A missing mark, or a `4xx`
from the settings, changes nothing; no answer from the settings is a failed request.
The workspace list leaves out the workspace of a direct share. Then `GET /api/drive/shared-with-me`
must name it, which costs one more question: a workspace with a file or folder in it cannot become
encrypted. An ID in neither list is a `404`. Between the last answer and the request an empty
workspace can still become encrypted, so one request may follow the change. A long upload reads the
workspace list again before each further piece. An upload that ends this way is cancelled with
`DELETE /api/drive/upload-sessions/{id}`.

## Encrypted files

A signed-in phone never uses the plain file routes. Its requests to
`/api/vault…` carry `KyDrive-Vault-Format: 2`; the server refuses them without it.

| Operation | Request |
|---|---|
| The sign-in, and the keys the server names | `GET /api/vault/account` |
| The account's own workspace | `GET /api/drive/workspaces`, the `vault` of the entry of kind `personal` |
| Whether this phone may still read it | `GET /api/vaults/{id}/notices` |
| One version of a file | `GET /api/vaults/{id}/files/{file}/versions/{revision}`, with the signed manifest in `Kydrive-Vault-Revision` |

The Go library makes the other requests of a check through the app and names the result. `vaultScreen` maps every
result to files or to a text; a code it doesn't know is a refusal. No result deletes anything.

## Answers and errors

Names from the server are display values, not local paths. API JSON responses are
bounded; malformed JSON becomes an I/O failure. Non-success replies expose a status,
structured error code and optional wipe field internally. Raw server error text is
not displayed verbatim to users.

`401` with `device_revoked` and a boolean `wipe` counts only when a second route gives the
same answer. Then `wipe: true` erases the app's keys and data, and `wipe: false` deletes only
the session and its keys. Any other `401` pauses access and deletes nothing, and so does an
outage of 24 hours or one that lasts past a restart of the phone; each load tries again, and so
does the background check of `GET /api/drive/device` about every hour. A `403`
with the `code` `org_not_active` (the organization is stopped) pauses it the same way. Other status codes map to the messages in
[Troubleshooting](troubleshooting.md).

## Change the wire contract

Read the server's current API and both repositories' AGENTS.md files before changing
a request. Put server changes in a separate server PR. Update the shared signature
vector and interoperability tests when its format changes. Bump the real-server CI
pin when a client needs newer routes; a local test against a different server is not
evidence that the pinned CI integration ran.
