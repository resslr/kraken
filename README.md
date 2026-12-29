<img src="kraken.png" width="96" alt="Kraken logo: a tentacle curled around a key">

# Kraken

> **Status: pre-alpha.**

## What works today

- Rust core (`crates/kraken-core`): Argon2id, XChaCha20-Poly1305, X-Wing hybrid KEM (X25519 + ML-KEM-768), hybrid Ed25519 + ML-DSA-65 signatures, personas, a signed append-only commit log with deterministic merge, password generator.
- WebAssembly bindings (`crates/kraken-wasm`).
- Chrome MV3 extension (`extension/`): create/unlock/lock, personas, item editor with password history, trash, popup with site matching and copy, autofill on request (popup button or keyboard shortcut), an offer to save or update a login after you sign in, two-factor codes with QR scanning, passkeys, import from Bitwarden, 1Password and CSV, encrypted backup and restore, 15-minute and OS-lock auto-lock.

Not built yet: sync server, sharing, social recovery, breach checks, mobile apps. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Install

Kraken needs Chrome 140 or later. Download `kraken-chrome-<version>.zip` from [Releases](https://github.com/resslr/kraken/releases) and unzip it into a folder you will keep. In `chrome://extensions`, turn on Developer mode, press **Load unpacked** and choose the folder. To update, replace the files in that same folder and press reload: removing the extension deletes its vault.

To check that a download was built by this repository, run `gh attestation verify <file> --repo resslr/kraken`.

## Build

Requires Rust (1.88+), the `wasm32-unknown-unknown` target, `wasm-bindgen-cli` 0.2.130, and [Bun](https://bun.sh).

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked

cargo test                       # core tests
cd extension && bun install
bun run build                    # builds wasm + extension into extension/dist
bun run test                     # smoke test of the wasm build
```

Load `extension/dist` via `chrome://extensions` → Developer mode → Load unpacked.

The build also writes `extension/dist-firefox` for Firefox 140 or later (`about:debugging` → This Firefox → Load Temporary Add-on). It has not been tested in Firefox yet.

## Layout

```
crates/kraken-core   crypto, vault, signed log
crates/kraken-wasm   wasm-bindgen API used by the extension
extension/           MV3 extension (TypeScript, no bundler)
docs/ARCHITECTURE.md design, crypto spec, threat model, limitations
```

## License

[MIT](LICENSE)
