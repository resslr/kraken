# AGENTS.md

Kraken is a local-first password manager: a Rust core compiled to WebAssembly, used by a Chrome MV3 extension.

## Layout

- `crates/kraken-core`: crypto, vault, signed commit log, site matching, passkeys, two-factor codes, import. Security decisions belong here, with tests.
- `crates/kraken-wasm`: thin wasm-bindgen API over the core. No logic.
- `extension/src`: `background.ts` (worker, holds the session), `content.ts` (isolated content script), `webauthn.ts` (runs in the page, untrusted), and the popup, vault and passkey pages.
- `docs/ARCHITECTURE.md`: design and crypto. `THREAT-MODEL.md`: numbered invariants. `DESIGN.md`: visual rules. `PRODUCT.md`: scope.

## Commands

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

cd extension
bun install --frozen-lockfile
bun run build        # dist (Chrome) and dist-firefox
bun run typecheck    # needs a build first
bun run test         # smoke test of the wasm build
```

All of these must pass before a commit. Use Bun, not npm. After a rebuild, reload the extension in `chrome://extensions`; never remove it, because that deletes its vault.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `type(scope): subject`.

- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`. Mark breaking changes, including vault format changes, with `!`.
- Scopes: `core`, `wasm`, `extension`, `release`, `deps`. Leave it out when a change spans several.
- Subject in the imperative, starting lowercase, no full stop, at most 72 characters. Explain why in the body when it is not obvious.
- One topic per commit, and every commit builds.
- Sign every commit and tag. Do not add co-author or tool attribution lines.

## Code

- Comment only what the code cannot say, mostly security reasoning.
- Build UI with the `h()` helper. Never use `innerHTML` or other HTML strings.
- No secrets in logs, errors, `chrome.storage.local` or messages to web pages.
- Wipe secrets in Rust with `zeroize`.
- Do not use a middle dot as a separator in the interface.

## Security rules

- Web pages and content scripts are untrusted. Take the origin and tab from Chrome's `sender`, never from a message.
- Content scripts may send only `PageRequest` messages. Add to that list only when there is no other way.
- Filling a login or using a passkey always needs a user action.
- Update `THREAT-MODEL.md` when a change adds an entry point or alters an invariant.
- Do not claim in docs or UI anything that is not built and checked. New dependencies need a reason.

## Releases

1. Set the same version in `Cargo.toml`, `extension/package.json` and `extension/public/manifest.json`, then run `cargo update --workspace`.
2. Commit as `chore(release): X.Y.Z` and push `main`.
3. Push a signed, annotated tag `vX.Y.Z` whose message is the release notes.

The release workflow runs CI, then attaches the builds to a draft release, or to the release for that tag if one already exists.
