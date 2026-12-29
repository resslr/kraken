# Kraken architecture

## Concept

- **Personas.** Credentials belong to a persona (Personal, Work, Burner…). Each persona has its own key, which is the unit for future sharing.
- **Signed history.** The vault is an append-only log of signed commits rather than a mutable database. History is browsable and tampering is detectable.
- **Local-first.** The vault works fully offline. Sync (planned) exchanges commits, so a server only relays ciphertext.

## Cryptography

| Purpose | Primitive | Implementation |
|---|---|---|
| Password → key | Argon2id, default m=64 MiB, t=3, p=4 | `argon2` 0.6 |
| Key separation | HKDF-SHA-256 | `hkdf` 0.13 |
| Symmetric encryption | XChaCha20-Poly1305, random 192-bit nonce | `chacha20poly1305` 0.11 |
| Key encapsulation | X-Wing (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem-06 | `libcrux-kem` 0.0.12 |
| Signatures | Ed25519 **and** ML-DSA-65 (FIPS 204); both must verify | `ed25519-dalek` 3.0, `libcrux-ml-dsa` 0.0.13 |
| Hashes / IDs | SHA-256 | `sha2` 0.11 |

Randomness comes from `getrandom` (OS RNG natively, `crypto.getRandomValues` in the browser).

### Key hierarchy

```
master password ──Argon2id(salt)──▶ master ──HKDF──┬─▶ encryption key ──wraps──▶ account key (random 256-bit)
                                                    └─▶ server-auth key (reserved for sync login)

account key ──encrypts──▶ identity seeds (X-Wing seed, Ed25519 seed, ML-DSA-65 seed)
account key ──encrypts──▶ account-scope ops, which carry each persona key
account key ──encrypts──▶ previous account keys (after a password change)
persona key ──encrypts──▶ that persona's item ops
```

Changing the master password rotates keys. It makes a new account key and a new key for every persona, and stores the replaced account keys sealed under the new one. New writes use the newest keys; history is still read with the older ones. So someone who holds the old password and an old copy of the vault file can't read anything written after the change.

Rotation covers confidentiality only. The identity's signing keys aren't rotated, and history encrypted under old keys is still accepted. So that same person, if they can also write to this browser's storage, could inject signed edits. Stopping that needs per-device identities and revocation (roadmap item 2).

A device still on the old password keeps working. Its edits merge, because the newer device holds every older key, but it can't read changes made after the rotation until it unlocks a copy that has the new password.
The server-auth key is derived separately so a sync server could authenticate the user without being able to decrypt anything.
KDF parameters read from a vault file are bounded (m 19–256 MiB, t 2–10, p 1–8), so a tampered header cannot force a weak derivation or exhaust memory.

### What is and isn't post-quantum

- Vault encryption is symmetric with 256-bit keys, and Argon2id is a password hash. Known quantum attacks (Grover) leave both with a large margin.
- Commit signatures need both Ed25519 and ML-DSA-65 to verify, so forging one requires breaking both.
- X-Wing is implemented and tested, but **nothing uses it yet**. It is for sharing personas and enrolling devices, which are not built.
- The hybrid signature is a plain conjunction of two independent signatures over the same message. It is not a standardized composite scheme.

## Commit log

```
SignedCommit { body: CBOR(CommitBody), signature: HybridSignature }
CommitBody   { version, author: SHA-256(public identity), parents: [commit id], lamport, timestamp_ms,
               envelopes: [{ scope: Account | Persona(id), ciphertext }] }
commit id    = SHA-256("kraken/v1/commit-id" || body)
```

- A commit is accepted only if the version is known, the author is a known identity, both signatures verify, every parent is already present, and its Lamport clock is greater than every parent's. A vault has exactly one root.
- A merge is all-or-nothing. One bad commit rejects the whole batch.
- Unlock is not. It keeps every commit that verifies and connects, sets the rest aside, and writes them back unchanged on the next save, so one damaged commit cannot lock the user out. The vault page shows how many were set aside.
- When the service worker restarts while unlocked, signatures are not checked again if the stored file is byte for byte the last one that verified in full. Its SHA-256 digest is kept beside the account key in `chrome.storage.session`. All other commit rules are still applied.
- State is rebuilt by replaying commits in `(lamport, id)` order. That is a topological order, and every replica computes the same one.
- Conflict handling for item fields and websites is **per field, last writer wins**, ordered by `(timestamp, lamport, commit id)`. Persona names, trash state and passkeys simply follow replay order. A new commit is stamped above every timestamp already in the log, so an edit made after seeing a value always beats it, even with a slow clock; only truly concurrent edits compare wall clocks. Concurrent edits to different fields merge. For concurrent edits to the same field, one value wins deterministically on every replica and the other goes into that field's history, so it isn't lost.
- Each persona-scoped op may touch only items in that persona. Ops that fail to decrypt or decode are skipped, so replay stays deterministic.

## Extension

- The service worker holds the unlocked session. The full message API is for extension pages only, checked by sender URL. The content script in a tab's top frame gets a few narrow requests (`PageRequest`): report a submitted login, ask whether to offer saving it, answer that offer, redeem a fill, and start or cancel a passkey request. The page address and tab always come from Chrome, never from the message. A sandboxed document, whose origin is opaque, is refused even though it has the site's address.
- The content script runs on every http and https page. That is what lets Kraken notice a sign-in, and it is why Chrome warns that the extension can read data on all sites.
- **Autofill** happens only when the user asks, with Fill in the popup or the keyboard shortcut, never on page load. Each request creates a single-use grant tied to one tab that expires after 10 seconds. The worker matches the page's address again before releasing one username and password. Frames and fields the page hides are not filled, though a field moved off screen or covered still counts as visible. Logins inside an embedded frame need copy and paste.
- **Saving a login.** A submitted login is held in the worker's memory, never written to disk unencrypted, until the user answers, another login replaces it, or the vault locks. It is offered for two minutes, only in the same tab and on the same registrable domain, once the page stops showing a password field. That is a guess at success, so a site that shows no password field after a failed login can trigger an offer. Nothing is captured while the vault is locked. A password is captured only if the user typed or pasted all of it, once per entry and once per click or key press, and every prompt has the same size. So page scripts cannot submit guesses of their own and learn from the prompt which logins are saved. Passwords the browser fills in are not offered. Pages can cause at most 10 saves between an unlock and the next lock.
- **Two-factor codes** (RFC 6238 with SHA-1, SHA-256 or SHA-512, and Steam's variant) are computed in the Rust core. The popup scans a QR code from a screenshot of the visible tab, taken only when the user presses the button. The image is decoded in the popup's own wasm instance, apart from the one that holds the vault. Keeping the code beside the password means one unlocked vault holds both factors.
- **Passkeys** are ES256 keys stored in the item, so they are encrypted, signed and merged like any other field. `webauthn.js` runs in the page and wraps `navigator.credentials`; it is as untrusted as the page. The worker takes the origin from Chrome, checks that the relying party ID is the page's host or a registrable parent, and needs approval in Kraken's own window. A page can open that window only after a user gesture, and once per gesture. The window ignores approval until it has had focus for half a second, so an Enter meant for the page does not approve. The user-verified flag is set only when the master password was just checked. Requests Kraken cannot serve go back to the browser, as do conditional (autofill) requests, security-key requests and requests inside frames. Attestation is `none` with an all-zero AAGUID. ES256 is not post-quantum. The site decides which signature schemes it accepts.
- **Backup** is the encrypted vault file itself. Restoring into the same vault merges its commits. A backup of another vault is refused.
- **Import** reads Bitwarden's unencrypted JSON, 1Password's .1pux, and CSV files whose first row names the columns. Whatever has no Kraken field (cards, identities, custom fields, unknown columns) goes into the notes. Attachments, favorites and the dates in password history are not kept, and 1Password does not put passkeys in a .1pux file. Archived 1Password items are imported like any other. A CSV file whose quotes or columns do not add up is refused as a whole. Importing the same file twice adds nothing new.
- A .1pux file is a zip archive. The vault page unpacks it in its own wasm instance and sends only the item data to the worker. The zip reader is Kraken's own and reads one file; inflating uses `miniz_oxide`.
- `chrome.storage.local` holds only the encrypted vault file, and content scripts are denied access to it. Chrome does that for local storage from version 140, which is why Kraken requires it. Firefox has no way to deny them, so there a compromised content script could copy the encrypted file.
- While unlocked, the account key is kept in `chrome.storage.session`. That storage is memory-backed, cleared when the browser exits, and unreadable by content scripts. It lets the session survive service-worker restarts.
- Wasm memory is not cleared when it is freed, so the allocator clears every block it frees, and a lock clears the stack after freeing the session. The smoke test searches the whole memory for them after a lock.
- Auto-lock happens after 15 minutes without vault activity (typing in the editor counts), and when the OS screen locks. Open vault tabs, popups and passkey windows replace their decrypted content with the unlock screen the moment the vault locks.
- Copied passwords, TOTP secrets and earlier values are blanked from the clipboard 30 seconds later by an offscreen document, which needs the `clipboardWrite` permission. The clear is unconditional, so anything copied after them in that window is blanked too.
- Site matching parses URLs with a WHATWG parser. Only http and https pages match; a login saved for https is never offered on http; ports must match; international domains compare in punycode. A page matches the exact saved host, or a subdomain of it. A saved host that is itself a public suffix on the compiled-in Public Suffix List (`github.io`, `co.uk`) matches only exactly, never the sites registered under it. Lookalike hosts such as `github.com.evil.test` and `evilgithub.com` never match.

## Threat model (current scope)

Defended:
- **Stolen vault file or storage dump.** The attacker gets only ciphertext and must run an offline Argon2id guessing attack against the master password.
- **Forged or altered commits.** These are rejected by signature and hash checks.
- **Web pages.** They cannot query the vault beyond what a prompt gives away (below). A page gets a login only when the user fills it there, and only if the login is saved for that site.

Not defended (yet or by design):
- **Malware on the device**, or a compromised browser while the vault is unlocked.
- **Rollback.** Someone with write access to browser storage can replace the vault with an older copy. Detecting that requires another replica or the sync server to remember the newest heads.
- **A malicious or compromised page the user fills.** Its scripts can read whatever is typed or filled into it. A page can also cover or remove the save prompt, or show a fake one; the prompt never asks for the master password.
- **A compromised renderer.** Code that takes over a page's process can speak for Kraken's content script there. It can save or change logins for that site, up to the limit above, and see a matching login's title and the persona names. The old values stay in the history. It cannot get a saved password without a fill, or a passkey without approval.
- **What a prompt gives away.** A site can tell from the missing prompt that the login just typed is already saved, and whether Kraken holds a passkey for that site.
- **Metadata.** Persona IDs, commit count, timing, Lamport values and ciphertext sizes are visible to anyone holding the vault file.

## Known limitations

- **No audit.** The libcrux crates are pre-1.0 (0.0.x), and X-Wing is still an IETF draft.
- **Vault size.** A vault file is limited to 128 MiB, and Kraken takes no new content past 112 MiB. The extension cannot restore a backup over 48 MiB yet.
- **Large signatures.** About 3.4 KB per commit (ML-DSA-65 is 3,309 bytes), and there is no log compaction or snapshotting yet.
- **One identity per account.** All devices share it, so there are no per-device keys and no device revocation yet.
- **Passwords in JavaScript.** Decrypted passwords pass through JS strings, which cannot be zeroized. The wasm module clears all memory it frees, but the copies JavaScript makes are out of its reach.
- **Password change has no page yet.** The core can change the master password and rotate the keys, but the extension does not offer it.
- **Firefox is untested.** `dist-firefox` replaces the service worker with a background page, drops the offscreen API and asks for access to all http and https pages.

## Roadmap

1. `kraken-server`: account login with the server-auth key, commit relay, and head tracking for rollback detection.
2. Per-device identities, device enrollment via X-Wing, and revocation.
3. Autofill inside login frames, with a check on both the frame and the page around it.
4. Persona sharing: wrap the persona key to the recipient's X-Wing key.
5. Social recovery: Shamir secret sharing of the account key.
6. Breach checks via HIBP k-anonymity.
7. Log compaction with signed snapshots.
