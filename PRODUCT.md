# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
Privacy-minded power users first: technical people leaving Bitwarden or 1Password who care about post-quantum cryptography, self-hosting, and being able to inspect their vault's signed history. Everyday users are a second audience: the default surface stays simple, and technical detail (identity fingerprint, signed commits, password history) sits one step away rather than in front.

## Product Purpose
Kraken is an open-source (MIT) password manager. It stores logins in a local-first vault encrypted on the device, organised into personas (Personal, Work, …), and records every change as a signed, append-only commit. Success: users trust it enough to move their real credentials in, and find a login and copy or fill it in seconds.

## Positioning
Post-quantum hybrid cryptography (X25519 + ML-KEM-768 key exchange, Ed25519 + ML-DSA-65 signatures), a tamper-evident signed history instead of a mutable database, and personas as the unit of separation and future sharing. Works fully offline; sync is planned to relay only ciphertext.

## Operating Context
Used inside the browser: a 360px toolbar popup for the quick job (find the login for this site, copy username or password) and a full-tab vault page for managing personas and items. Sessions are short and frequent; the vault auto-locks after 15 minutes or when the OS locks, so unlock is a daily ritual.

## Capabilities and Constraints
- Built today: create/unlock/lock, personas, item editor (title, username, password, websites, notes, two-factor secret), password generator, password history, trash, site matching in the popup, copy to clipboard, autofill on request, offer to save or update a login after sign-in, two-factor codes with QR scanning, passkeys, import from Bitwarden, 1Password and CSV, encrypted backup and restore.
- Not built: sync server, sharing, social recovery, breach checks, mobile apps. The Firefox build is untested. Never present these as working.
- Chrome MV3 extension; vanilla TypeScript building DOM with a small `h()` helper, no framework, no bundler, no innerHTML. Strict extension CSP: no remote fonts, scripts, or images.
- Pre-alpha and unaudited.

## Brand Commitments
- Name: Kraken.
- Visual direction pinned by the user (2026-12-20, replacing an earlier vault-hardware skeuomorphism they rejected as "vibecoded nostalgiaslop"): refined like an industrial Swiss-army knife. Precision, compactness, every control a well-made tool; no literal props (vault doors, screws, pinstripe metal). Never use a real knife maker's marks (cross, shield, brand red-and-cross combinations).
- Visual direction re-pinned by the user (2026-12-21): the multi-tool build's buttons and tool keys were kept ("i like the buttons"), everything else rejected as lacking taste. Direction is now Braun / Dieter Rams quiet: warm neutral ground, hairlines instead of boxes and colour slabs, small sentence-case type, generous space, red only as a single point (the primary button, errors). No large red surfaces.

## Evidence on Hand
Logo: `kraken.png`, supplied by the user (2026-12-21): a violet (#9d00ff) tentacle curled around a key. Extension icons are derived from it.

No screenshots, testimonials, users, or audits exist. Do not invent customers, audit claims, or security certifications.

## Product Principles
- Never claim a security property the code does not provide.
- Speed over ceremony: the popup's job is done in seconds.
- Plain by default, inspectable on demand.
- Local first: nothing about the UI should imply a cloud account.

## Accessibility & Inclusion
Readability is a hard requirement: material texture and embossing must never cost contrast or scanning speed (WCAG AA text contrast in light and dark mode). Keep the popup light and fast; no heavy images or effects.
