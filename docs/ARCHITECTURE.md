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
KDF parameters read from a vault file are bounded (m 19–1024 MiB, t 2–32, p 1–16), so a tampered header cannot force a weak derivation or exhaust memory.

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
- Unlock is not. It keeps every commit that verifies and connects, sets the rest aside, and writes them back unchanged on the next save, so one damaged commit cannot lock the owner out. The vault page shows how many were set aside.
- State is rebuilt by replaying commits in `(lamport, id)` order. That is a topological order, and every replica computes the same one.
- Conflict handling is **per field, last writer wins**, ordered by `(timestamp, lamport, commit id)`. A new commit is stamped above every timestamp already in the log, so an edit made after seeing a value always beats it, even with a slow clock; only truly concurrent edits compare wall clocks. Concurrent edits to different fields merge. For concurrent edits to the same field, one value wins deterministically on every replica and the other goes into that field's history, so it isn't lost.
- Each persona-scoped op may touch only items in that persona. Ops that fail to decrypt or decode are skipped, so replay stays deterministic.

## Extension

- The service worker holds the unlocked session. The full message API is for extension pages only, checked by sender URL. The content script in a tab's top frame gets four narrow requests (`PageRequest`): report a submitted login, ask whether to offer saving it, answer that offer, and redeem a fill. The page address and tab always come from Chrome, never from the message.
- The content script runs on every http and https page. That is what lets Kraken notice a sign-in, and it is why Chrome warns that the extension can read data on all sites.
- **Autofill** happens only when the user asks, with Fill in the popup or the keyboard shortcut, never on page load. Each request creates a single-use grant tied to one tab that expires after 10 seconds. The worker matches the page's address again before releasing one username and password. Hidden fields and frames are not filled, so logins inside an embedded frame need copy and paste.
- **Saving a login.** A submitted login is held in the worker's memory, never written to disk unencrypted, until the user answers, another login replaces it, or the vault locks. It is offered for two minutes, only in the same tab and on the same registrable domain, once the page stops showing a password field. That is a guess at success, so a site that shows no password field after a failed login can trigger an offer. Nothing is captured while the vault is locked.
- `chrome.storage.local` holds only the encrypted vault file, and content scripts are denied access to it.
- While unlocked, the account key is kept in `chrome.storage.session`. That storage is memory-backed, cleared when the browser exits, and unreadable by content scripts. It lets the session survive service-worker restarts.
- Auto-lock happens after 15 minutes without vault activity (typing in the editor counts), and when the OS screen locks. Open vault tabs and popups replace their decrypted content with the unlock screen the moment the vault locks.
- Copied passwords, TOTP secrets and earlier values are blanked from the clipboard 30 seconds later by an offscreen document, which needs the `clipboardWrite` permission. The clear is unconditional, so anything copied after them in that window is blanked too.
- Site matching parses URLs with a WHATWG parser. Only http and https pages match; a login saved for https is never offered on http; ports must match; international domains compare in punycode. A page matches the exact saved host, or a subdomain of it. A saved host that is itself a public suffix on the compiled-in Public Suffix List (`github.io`, `co.uk`) matches only exactly, never the sites registered under it. Lookalike hosts such as `github.com.evil.test` and `evilgithub.com` never match.

## Threat model (current scope)

Defended:
- **Stolen vault file or storage dump.** The attacker gets only ciphertext and must run an offline Argon2id guessing attack against the master password.
- **Forged or altered commits.** These are rejected by signature and hash checks.
- **Web pages.** They cannot query the vault. A page gets a login only when the user fills it there, and only if the login is saved for that site.

Not defended (yet or by design):
- **Malware on the device**, or a compromised browser while the vault is unlocked.
- **Rollback.** Someone with write access to browser storage can replace the vault with an older copy. Detecting that requires another replica or the sync server to remember the newest heads.
- **A malicious or compromised page the user fills.** Its scripts can read whatever is typed or filled into it. A page can also cover or remove the save prompt, or show a fake one; the prompt never asks for the master password.
- **Metadata.** Persona IDs, commit count, timing, Lamport values and ciphertext sizes are visible to anyone holding the vault file.

## Known limitations

- **No audit.** The libcrux crates are pre-1.0 (0.0.x), and X-Wing is still an IETF draft.
- **Vault size.** A vault file over 128 MiB is refused at unlock.
- **Large signatures.** About 3.4 KB per commit (ML-DSA-65 is 3,309 bytes), and there is no log compaction or snapshotting yet.
- **One identity per account.** All devices share it, so there are no per-device keys and no device revocation yet.
- **Passwords in JavaScript.** Decrypted passwords pass through JS strings, which cannot be zeroized. The Rust core wipes decrypted items, keys and the Argon2 working memory when it drops them, but copies made by JSON encoding and in JS are out of its reach.
- **Chrome only.** The extension targets Chrome MV3. Firefox needs `background.scripts` in place of the service worker.

## Roadmap

1. `kraken-server`: account login with the server-auth key, commit relay, and head tracking for rollback detection.
2. Per-device identities, device enrollment via X-Wing, and revocation.
3. Autofill inside login frames, with a check on both the frame and the page around it.
4. Persona sharing: wrap the persona key to the recipient's X-Wing key.
5. Social recovery: Shamir secret sharing of the account key.
6. TOTP code generation, import from Bitwarden/1Password/CSV, and breach checks via HIBP k-anonymity.
7. Log compaction with signed snapshots.
