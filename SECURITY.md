# Security policy

## Reporting a vulnerability

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do not open a public issue or pull request for a vulnerability.

Include the affected component (`kraken-core`, `kraken-wasm` or the extension), the version or commit, steps to reproduce, and the impact you expect.

## Scope

In scope: the Rust core, the wasm bindings and the Chrome extension in this repository. The intended guarantees and the known non-goals are listed in [THREAT-MODEL.md](THREAT-MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); a report that breaks a listed invariant is the most useful kind.

Out of scope: issues that require malware on the device or a compromised browser while the vault is unlocked, and the limitations already listed as not defended.
