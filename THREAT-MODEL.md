# Threat model: Kraken
<!-- threat-model-format: 1 -->

What Kraken defends, against whom, and where the code enforces it. Every invariant has a number and names the code that upholds it, so a report can point at the one it breaks.

## System
Kraken is a local-first password manager (MIT, pre-alpha, unaudited). The Rust core (`crates/kraken-core`) holds the crypto, the vault file format and a hybrid-signed commit log. `crates/kraken-wasm` exposes it to a Chrome MV3 extension (`extension/`). The extension's service worker holds the unlocked session; the popup and the full-tab vault page talk to it by `chrome.runtime` messages.
It runs only inside the user's browser profile; there is no server. The sync server, sharing and device enrollment are not built (README, ARCHITECTURE roadmap), so no code reaches the network.
The manifest declares two content scripts in the top frame of every http and https page (`content.js`, isolated, and `webauthn.js`, in the page's own world and untrusted), no `externally_connectable` and no `host_permissions`. The untested Firefox build adds `host_permissions` for the same pages.
A browser profile holds one vault, and a vault is meant for one person.
Does not ship: `extension/scripts/**` (build and smoke test), `#[cfg(test)]` modules, `extension/dist` and `extension/src/wasm` (build output, gitignored), `.impeccable/`, `DESIGN.md`, `PRODUCT.md`.

## Principals
- P1 Web pages and sites the user visits: any origin. Controls: the active tab's URL, which the popup sends as `itemsForUrl`; page content, including the DOM the content script reads and fills. Trusted for: nothing.
- P2 Other extensions and content scripts in the same browser: Controls: messages they can send to Kraken's runtime. This includes Kraken's own `content.js` if its renderer is compromised. Trusted for: nothing.
- P3 Holder of a copy of the vault file or a storage dump (stolen disk, backup, synced profile): Controls: nothing at rest; can read `chrome.storage.local`. With write access it controls every byte of the vault file (header, KDF params, wrapped keys, commits) that `unlock`/`resume` parse. Trusted for: nothing.
- P4 Future sync server and other replicas (not built): Controls: the `SignedCommit` list passed to `Vault::merge`. Trusted for: relaying ciphertext only (ARCHITECTURE "Local-first").
- P5 Build and dependency supply chain: crate and npm authors, registries. Controls: code in `Cargo.lock` and `extension/bun.lock` dependencies, the fonts copied into `dist`. Trusted for: the versions pinned in the lockfiles. CI checks the Rust ones against the RustSec advisories.
- P6 The person using the vault, at Kraken's extension pages: Controls: master password, persona and item fields, generator rules. Trusted for: everything in their vault.

## Assets
- A1 Item secrets: passwords, password history, notes, TOTP secrets, usernames.
- A2 Master password, the Argon2id-derived master keys, and the account key: each decrypts A1.
- A3 Persona keys and identity seeds (Ed25519, ML-DSA-65, X-Wing): signing a commit as the vault identity, or decrypting a persona.
- A4 Integrity of the commit log: what items, URLs and personas the vault contains, and their history.
- A5 Availability of the vault: a vault that no longer unlocks loses every credential in it.

## Wanted
- W1 Plaintext secrets, or a key that decrypts them, recovered from the vault file or `chrome.storage.local` without the master password, or for less than an Argon2id guess at the bounded parameters. Where: S2, S1. Why: ARCHITECTURE "Threat model", Defended, stolen vault file.
- W2 A forged, altered, reordered or foreign commit accepted by `merge` or `unlock`, or a persona-scoped op that changes an item or persona outside its scope. Where: S3. Why: ARCHITECTURE Defended, forged or altered commits; "Commit log".
- W3 A web page, content script or other extension that reads vault data or triggers a vault operation through the service worker. Where: S1, S4. Why: ARCHITECTURE Defended, web pages and content scripts.
- W4 The popup offers an item for a host that is neither the saved host nor a subdomain of it (lookalike, userinfo, port, IPv6 or trailing-dot tricks). Where: S4. Why: ARCHITECTURE "Extension", site matching.
- W5 The account key or decrypted data written anywhere but `chrome.storage.session`, or still usable or left in wasm memory after lock, the 15-minute auto-lock or the OS screen lock. Where: S1. Why: ARCHITECTURE "Extension".
- W6 Two replicas that merge the same commits reach different state, or a concurrent same-field edit is lost instead of going to history. Where: S3. Why: ARCHITECTURE "Commit log".
- W7 Script execution or markup injection in the popup or vault page from item or persona data. Where: S5. Why: extension pages show decrypted items and may send every request the worker accepts.
- W9 A login filled or released without a user action, into a page it is not saved for, into a frame, or more than once per grant; or a typed login offered in another tab or on another site. Where: S1, S7. Why: ARCHITECTURE "Extension", Autofill and Saving a login.
- W10 A passkey created or used without approval in Kraken's window, for a relying party the page's origin may not claim, or with the user-verified flag set when the master password was not checked. Where: S8. Why: ARCHITECTURE "Extension", Passkeys.
- W8 A crafted vault file or commit that panics the wasm module, exhausts memory or hangs unlock. Where: S2, S3. Why: A5; a panic or a hang at unlock locks the user out of every credential.

## Not wanted
- N1 Attacks that need malware on the device, or a compromised browser while the vault is unlocked.
  Reason: accepted risk. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N2 Rollback: replacing the stored vault with an older valid copy.
  Reason: needs another replica or the sync server; not defended yet. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N3 Visibility of metadata in the vault file: persona IDs, commit count, timing, Lamport values, ciphertext sizes.
  Reason: accepted. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N4 Decrypted passwords living in JS strings that cannot be zeroized, and copied secrets on the clipboard for up to 30 seconds.
  Reason: known limitation. Source: docs/ARCHITECTURE.md "Known limitations", Passwords in JavaScript.
- N5 Someone holding an old master password and an old vault file, who can also write this browser's storage, injecting signed commits after a password change.
  Reason: rotation covers confidentiality only; signing keys are not rotated until per-device identities exist. Source: docs/ARCHITECTURE.md "Key hierarchy", Roadmap item 2.
- N6 One identity shared by all devices; no per-device keys or device revocation.
  Reason: known limitation, Roadmap item 2. Source: docs/ARCHITECTURE.md "Known limitations".
- N7 Reports whose only content is that `libcrux` crates are 0.0.x, that X-Wing is an IETF draft, that the hybrid signature is a plain conjunction rather than a standardized composite, or that X-Wing is unused.
  Reason: stated design and limitation. Source: docs/ARCHITECTURE.md "What is and isn't post-quantum", "Known limitations".
- N8 Commit size (about 3.4 KB per signature) and the absence of log compaction.
  Reason: known limitation, Roadmap item 7. Source: docs/ARCHITECTURE.md "Known limitations".
- N10 A page reading a login the user chose to fill into it, or covering, removing or imitating the save prompt.
  Reason: accepted risk. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N11 A compromised renderer, which runs Kraken's content script, acting as the user on its own site: saving or updating logins for that site within I48, reading the title of a matching login and the persona names from the save prompt, testing a login it already knows, or opening passkey windows.
  Reason: accepted for now. It gets no saved password without a fill, and no passkey without approval. Closing it means confirming saves in Kraken's own window. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N12 A site learning, from whether a prompt or window appears, that Kraken holds the login the user just typed there or a passkey for that site.
  Reason: inherent to offering only what is new. Source: docs/ARCHITECTURE.md "Threat model", Not defended.
- N9 The absence of a feature listed as not built (sync server, sharing, social recovery, breach checks, mobile apps).
  Reason: not built. Source: README.md "What works today"; docs/ARCHITECTURE.md Roadmap.

## Validation
- V1 A finding names the principal (P1–P5), the input it controls (message, vault-file bytes, commit list, tab URL, dependency), and the path from the entry point to the sink with file and symbol.
- V2 A finding against S1 shows how the sender passes the check in the `chrome.runtime.onMessage` listener; `extension/public/manifest.json` declares no `externally_connectable`, and `content.js` may send only `PageRequest` messages.
- V3 A crypto or log finding gives concrete input bytes or a Rust test that fails against current code. Core tests: `cargo test` at the repository root.
- V4 Extension checks: `cd extension && bun install && bun run build && bun run test` (smoke test of the wasm build) and `bun run typecheck`.
- V5 A denial of service counts only if P1–P4 can cause it without the user's help. A user can always delete their own vault.

## Surfaces
### S1 Service worker message handler and session
- paths: `extension/src/background.ts`, `extension/src/messages.ts`, `extension/public/manifest.json`
- reached by: P1 and P2 through `content.js` (`PageRequest` only), P6 through the popup and vault page
- input: `Request` objects (`type`, passwords, ids, persona names, item fields, generator rules), sender metadata
- invariants:
  - I1 `handle` serves only senders whose `sender.id` is Kraken's runtime id and whose `sender.url` starts with Kraken's extension origin. Kraken's content script in the top frame of an http(s) tab reaches `handlePage` and `passkey` only, and only if `sender.origin` is the origin of `sender.url`, which refuses sandboxed documents. Enforced: `extension/src/background.ts` `isSite`, `chrome.runtime.onMessage.addListener` callback.
  - I2 `chrome.storage.local` holds only the output of `Session.export()` under `vault`. Enforced: `extension/src/background.ts` `persist`.
  - I3 The account key is stored only in `chrome.storage.session` and is removed, with the in-memory session freed, on lock. Enforced: `extension/src/background.ts` `remember`, `lock`.
  - I47 After a lock, the worker's wasm memory holds neither the account key, the master password nor an item password. Every heap block is cleared when it is freed, and the stack once the session is. Enforced: `crates/kraken-wasm/src/lib.rs` `Wiping`, `wipe_stack`; `extension/src/background.ts` `close`. Checked by `extension/scripts/smoke.ts` and `crates/kraken-core/tests/wipe.rs`.
  - I4 Every vault-reading or mutating request from an extension page, and every fill or save, resets the 15-minute alarm, and the alarm or an idle state of `locked` calls `lock`. Enforced: `extension/src/background.ts` `unlocked`, `touch`, `chrome.alarms.onAlarm` and `chrome.idle.onStateChanged` listeners.
  - I5 `create` refuses when a vault already exists. Enforced: `extension/src/background.ts` `handle` case `"create"`.
  - I6 Extension pages run only bundled script and load only their own resources: `default-src 'self'; img-src 'self' data:; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. Enforced: `extension/public/manifest.json` `content_security_policy`.
  - I30 A copied secret is blanked from the clipboard 30 seconds later, whether or not the page that copied it is still open. Enforced: `extension/src/api.ts` `copy`; `extension/src/background.ts` `clearClipboard`; `extension/src/offscreen.ts`.
  - I27 Requests run one at a time, and a session resumed after a service-worker restart is discarded if a lock or unlock happened while it was being read. A lock does not wait in that queue, and an unlock, create or restore requested before it is refused. A change that could not be stored is dropped from memory too. Enforced: `extension/src/background.ts` `serial`, `epoch`, `resume`, `locks`, `remember`, `change`.
  - I28 When `accountKey` leaves `chrome.storage.session`, every open vault page, popup and passkey window replaces its decrypted content with the unlock screen, and the passkey window forgets a typed master password. Enforced: `extension/src/vault.ts`, `extension/src/popup.ts` and `extension/src/passkey.ts` `chrome.storage.onChanged` listeners.
- sinks: `chrome.storage.local.set`, `chrome.storage.session.set`, `Session.*` mutations, returning `ItemDetail` with secrets

### S2 Vault file, unlock and key derivation
- paths: `crates/kraken-core/src/vault.rs`, `crates/kraken-core/src/crypto/**`, `crates/kraken-core/src/serde_util.rs`, `crates/kraken-core/src/identity.rs`, `crates/kraken-wasm/src/lib.rs`
- reached by: P3, P6
- input: vault-file CBOR (`format`, `kdf`, `salt`, `wrapped_account_key`, `wrapped_identity`, `identity`, `wrapped_previous_keys`, `commits`); master password; the account key from session storage on `resume`
- invariants:
  - I7 KDF parameters, including those read from a vault file, are within m 19–256 MiB, t 2–10, p 1–8 before Argon2id runs. Enforced: `crates/kraken-core/src/crypto/kdf.rs` `KdfParams::validate`, called from `derive`.
  - I8 A vault file with an unknown `format` is rejected. Enforced: `crates/kraken-core/src/vault.rs` `Vault::parse`.
  - I9 The account key is accepted only if it AEAD-opens `wrapped_identity`, and the cleartext public identity must equal the one derived from the sealed seeds. Enforced: `crates/kraken-core/src/vault.rs` `Vault::finish`.
  - I10 Every AEAD seal uses a fresh random 192-bit nonce and a purpose-specific AAD (`AAD_ACCOUNT_KEY`, `AAD_IDENTITY`, `AAD_PREVIOUS_KEYS`, `envelope_aad(scope)`); `open` rejects input shorter than nonce plus tag. Enforced: `crates/kraken-core/src/crypto/aead.rs` `seal`, `open`; `crates/kraken-core/src/vault.rs` `envelope_aad`.
  - I11 The encryption key and the server-auth key are separate HKDF outputs of the Argon2id master. Enforced: `crates/kraken-core/src/crypto/kdf.rs` `derive`.
  - I12 A new or changed master password has at least 12 characters, and `change_password` checks the current password first. Enforced: `crates/kraken-core/src/vault.rs` `Vault::create`, `Vault::change_password`.
  - I31 A password change replaces the account key and every persona key; new writes are sealed only under the newest keys, and replaced account keys are stored sealed under the current one. Enforced: `crates/kraken-core/src/vault.rs` `Vault::change_password`, `Vault::commit`, `wrapped_previous_keys`; `crates/kraken-core/src/model.rs` `Persona::key`.
- sinks: Argon2id memory allocation, `aead::open`, `Identity::from_seeds`, CBOR decoding of attacker bytes

### S3 Commit log verification, merge and replay
- paths: `crates/kraken-core/src/log.rs`, `crates/kraken-core/src/crypto/sig.rs`, `crates/kraken-core/src/model.rs`, `crates/kraken-core/src/vault.rs`
- reached by: P3 (commits in a tampered file), P4 (future sync), P6 (own edits)
- input: `SignedCommit` list: CBOR body (version, author, parents, lamport, timestamp, envelopes) and hybrid signature
- invariants:
  - I13 A commit is accepted only if its version is `COMMIT_VERSION`, its author fingerprint is a known identity, and both the Ed25519 (`verify_strict`) and the ML-DSA-65 signature verify over the body with context `kraken/v1/commit`. Enforced: `crates/kraken-core/src/log.rs` `SignedCommit::verify`; `crates/kraken-core/src/crypto/sig.rs` `HybridPublicKey::verify`.
  - I14 Every parent is already present, the Lamport clock exceeds every parent's, and a log has exactly one root with Lamport 1. Enforced: `crates/kraken-core/src/log.rs` `Log::insert`.
  - I15 Merge is all-or-nothing: commits are inserted into a clone, which replaces the log only when every insert succeeds. Enforced: `crates/kraken-core/src/vault.rs` `Vault::merge`.
  - I16 State is rebuilt by replaying in `(lamport, commit id)` order; envelopes that fail to decrypt or decode are skipped. Same-field conflicts are won by `(timestamp, lamport, commit id)`, and local commits are stamped above every timestamp in the log. Enforced: `crates/kraken-core/src/log.rs` `Log::ordered`, `Log::max_timestamp`; `crates/kraken-core/src/model.rs` `Register::set`; `crates/kraken-core/src/vault.rs` `rebuild`, `apply`, `commit`.
  - I29 Unlock applies only commits that verify and connect; the rest are kept unapplied and written back on export. Enforced: `crates/kraken-core/src/vault.rs` `Vault::load`, `Vault::export`.
  - I49 A change that would make the vault file too large to open again is refused, and new content stops early enough that a full vault can still delete items and change its password. Enforced: `crates/kraken-core/src/vault.rs` `MAX_LOG_BYTES`, `MAX_CONTENT_BYTES`, `commit`, `persona_change`, `merge`.
  - I41 `resume` skips signature checks only for a file whose SHA-256 digest equals one recorded after every signature in it verified. The digest is kept only in `chrome.storage.session`, beside the account key. Enforced: `crates/kraken-core/src/vault.rs` `Vault::resume`, `Vault::finish`; `extension/src/background.ts` `sessionKeys`, `resume`, `lock`.
  - I17 A persona envelope opens only with that persona's key and an AAD bound to its scope, and its ops change only items whose persona equals the envelope's. Enforced: `crates/kraken-core/src/vault.rs` `apply`, `envelope_aad`; `crates/kraken-core/src/model.rs` `State::apply_persona`, `in_scope`.
  - I18 A field overwrite keeps the old value in that field's history, capped at `HISTORY_LIMIT`. Enforced: `crates/kraken-core/src/model.rs` `Register::set`.
- sinks: `Log::insert`, `State::apply_account` (persona keys and names), `State::apply_persona`

### S4 Site matching
- paths: `crates/kraken-core/src/vault.rs`, `extension/src/popup.ts`
- reached by: P1 (tab URL), P6 (saved URLs)
- input: active tab URL from `chrome.tabs.query`; saved item URLs
- invariants:
  - I19 A page matches a saved URL only if it is http(s), an https-saved URL is not matched by an http page, the ports are equal, and the WHATWG-parsed host equals the saved host or is a subdomain of a saved host that is not itself a public suffix. Enforced: `crates/kraken-core/src/vault.rs` `site`, `site_matches`, `is_public_suffix`, `Vault::items_for_url`.
  - I20 Matching returns summaries only (no password); the password is fetched by a separate `item` request from the popup. Enforced: `crates/kraken-core/src/vault.rs` `summary`, `Vault::items_for_url`.
- sinks: the popup's list of matching items and its copy buttons

### S5 Extension pages and item input
- paths: `extension/src/api.ts`, `extension/src/popup.ts`, `extension/src/vault.ts`, `extension/public/*.html`, `crates/kraken-core/src/generator.rs`
- reached by: P6; P4 indirectly once sync exists (item and persona text written by other replicas)
- input: item fields, URLs, persona names, generator rules; decrypted item data rendered back
- invariants:
  - I21 UI is built with `document.createElement`, `setAttribute`, `textContent` and `append`; no `innerHTML` or other HTML-string sinks. Enforced: `extension/src/api.ts` `h`, `mount`.
  - I22 Item text fields are at most 64 KiB, URLs at most 64 entries of 2048 bytes, persona names 1–100 characters. Enforced: `crates/kraken-core/src/vault.rs` `check_text`, `check_name`, `Vault::diff`, `create_persona`, `rename_persona`.
  - I23 Items are created only in an existing persona and updated only if the item exists. Enforced: `crates/kraken-core/src/vault.rs` `create_item`, `update_item`.
  - I24 Generated passwords are 8–128 characters, drawn by rejection sampling from the OS/WebCrypto RNG. Enforced: `crates/kraken-core/src/generator.rs` `generate`, `uniform_index`.
- sinks: DOM construction, `navigator.clipboard.writeText` (`copy`), `chrome.tabs.create`

### S7 Content script, autofill and saving logins
- paths: `extension/src/content.ts`, `extension/src/background.ts`, `crates/kraken-core/src/vault.rs`
- reached by: P1 (page DOM and events), P2, P6 (Fill, the shortcut, the save prompt)
- input: `PageRequest` objects, typed usernames and passwords, page DOM; `sender.url` and `sender.tab.id` from Chrome
- invariants:
  - I32 A login is released only against a random single-use grant made by the popup or the shortcut, for the same tab, within 10 seconds, and only if the item matches `sender.url`. Enforced: `extension/src/background.ts` `newGrant`, `handlePage` case `"takeFill"`.
  - I33 A captured login stays in worker memory, is offered only in its own tab and on the same site, and is dropped on lock. Enforced: `extension/src/background.ts` `handlePage`, `forget`, `lock`; `crates/kraken-core/src/vault.rs` `same_site`.
  - I34 The save prompt acts only on trusted events, sits in a closed shadow root, has one size whatever it offers, and never contains the password. The worker cannot check the click itself (N11). Enforced: `extension/src/content.ts` `banner`, `STYLE`.
  - I48 Pages can cause at most 10 saves between an unlock and the next lock, fewer than the 32 values a field's history holds, and a save does not postpone auto-lock. Enforced: `extension/src/background.ts` `MAX_SAVES`, `handlePage` case `"decide"`.
  - I42 A login is captured only if the user typed or pasted its whole password, once per entry, and each trusted click or key press allows at most one capture and one passkey request. Enforced: `extension/src/content.ts` `follows`, `entered`, `gesture`, `armed`.
  - I35 Content scripts cannot read `chrome.storage.local` or `chrome.storage.session`. Chrome honours this for local storage from version 140, which the manifest requires. The Firefox build cannot do it, so there they can read the encrypted vault file. Enforced: `extension/src/background.ts` `setAccessLevel`; `extension/public/manifest.json` `minimum_chrome_version`; Chrome's default for session storage.
- sinks: page input values, `Session.createItem`, `Session.updateItem`

### S8 Passkeys, two-factor codes, import and backup
- paths: `crates/kraken-core/src/passkey.rs`, `totp.rs`, `qr.rs`, `import/`, `vault.rs`; `extension/src/webauthn.ts`, `ceremonies.ts`, `passkey.ts`, `codes.ts`, `data.ts`, `background.ts`
- reached by: P1 (passkey requests, QR images on a page), P6 (approval, scanning, files)
- input: `PasskeyAsk` objects, screenshots and image files, `otpauth://` text, Bitwarden JSON, 1Password .1pux archives, CSV files, backup files
- invariants:
  - I36 The origin signed into client data comes from `sender.url`, and the relying party ID is that host or a parent that is not a public suffix. Enforced: `extension/src/background.ts` `passkey`; `crates/kraken-core/src/vault.rs` `relying_party`, called again in `create_passkey` and `use_passkey`.
  - I37 A passkey is created or used only through `passkeyApprove`, which only an extension page can send; closing the window or leaving the page denies the request. Enforced: `extension/src/background.ts` `handle`; `extension/src/ceremonies.ts`.
  - I38 The user-verified flag is set only after `verify_password` succeeds for that request. Enforced: `extension/src/background.ts` `handle` case `"passkeyApprove"`.
  - I39 QR images are decoded and .1pux archives unpacked only in an extension page's own wasm instance, never in the worker's. Enforced: `extension/src/codes.ts` `scan`; `extension/src/data.ts` `readExport`.
  - I40 A backup merges only into the vault with the same identity, after its password opens it. Enforced: `crates/kraken-core/src/vault.rs` `Vault::merge_backup`.
  - I43 An import reads at most 32 MiB of text. A .1pux archive expands into one buffer of the size it declares, within that limit, and is refused if its size or CRC-32 differs. Enforced: `crates/kraken-core/src/import/mod.rs` `read`, `unpack_1pux`; `crates/kraken-core/src/import/zip.rs` `entry`.
  - I44 A CSV file with unmatched quotes, or with a row that does not match its header, is refused as a whole, so a password is never imported cut short. Enforced: `crates/kraken-core/src/import/csv.rs` `rows`, `read`.
  - I45 An imported item obeys the same limits as a typed one (I22), and an imported passkey the WebAuthn field sizes. An import never changes the fields of an item already in the vault. Enforced: `crates/kraken-core/src/vault.rs` `Vault::import`, `Vault::diff`; `crates/kraken-core/src/passkey.rs` `Passkey::import`.
  - I46 The passkey window ignores approval until it has had focus for half a second, focuses no button, and ignores held keys, so a key press or click meant for the page does not approve. Enforced: `extension/src/passkey.ts` `form`, `focused`.
- sinks: `Passkey::sign`, `Vault::persona_change`, `Vault::merge`

### S6 Build and dependencies
- paths: `Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`, `extension/package.json`, `extension/bun.lock`, `extension/scripts/build.ts`, `extension/tsconfig.json`
- reached by: P5
- input: dependency source, registry metadata, font files copied into `dist`
- invariants:
  - I25 Rust and npm dependency versions are pinned by committed lockfiles. Enforced: `Cargo.lock`; `extension/bun.lock`.
  - I26 The build runs tools by argument vector, not through a shell. Enforced: `extension/scripts/build.ts` `run` (`execFileSync`).
- sinks: compiled wasm and JS in `extension/dist`

## Global invariants
- G1 All randomness (keys, nonces, IDs, seeds, generator) comes from `getrandom`. Enforced: `crates/kraken-core/src/rand.rs` `bytes`, `id`.
- G2 Secret key material in Rust is wrapped in `Zeroizing` or zeroized on drop. Enforced: `crates/kraken-core/src/crypto/mod.rs` `Key32`; `crates/kraken-core/src/identity.rs` `IdentitySeeds`; `crates/kraken-core/src/crypto/sig.rs` `HybridSigner` `Drop`. The exception is the X-Wing private key inside `libcrux-kem`, a short-lived copy that only I47 clears.
- G3 Each signature, hash and key-derivation use in the vault format carries its own `kraken/v1/...` domain label. Enforced: `crates/kraken-core/src/log.rs` `SIG_CONTEXT`, `SignedCommit::id`; `crates/kraken-core/src/crypto/kdf.rs` `derive`; `crates/kraken-core/src/identity.rs` `PublicIdentity::fingerprint`. Passkeys and two-factor codes follow their own standards instead.
