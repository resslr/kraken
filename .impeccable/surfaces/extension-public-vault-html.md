---
version: 1
slug: "extension-public-vault-html"
primary_target: "extension/public/vault.html"
related_targets: ["extension/public/popup.html"]
---

# Kraken extension: vault page and popup

Scope: extension/public/vault.html (full-tab vault manager) and extension/public/popup.html (360px toolbar popup). Mode: Operate.

Audience and job: power users first, everyday users second. Popup: find this site's login and copy it in seconds. Vault page: manage personas and items, inspect history.

Constraints: user pinned "refined like an industrial swiss-army knife" after rejecting a literal vault-hardware skeuomorphism as nostalgia slop. Readable (AA), fast (no raster images), light and dark. Behaviour and copy unchanged; DOM via h(), no innerHTML. No knife-maker brand marks.

## Direction contract

THESIS: A password manager in the Braun / Rams manner: quiet, neutral, exact; the only machined parts are the buttons and tool keys, and red appears as a single point.

OWN-WORLD: Warm off-white ground (graphite in dark mode), three columns on one ground divided by 1px hairlines, no colour slabs or cards. Archivo in sentence case at small sizes; violet logo beside the lowercase wordmark. Machined steel-faced buttons and joined tool keys (kept from the previous build). Mono only for secrets and fingerprints. Selection is a faint warm tint; the active persona is a tinted, bordered item.

STORY: The visitor finds a login, copies it with a tool key that confirms with a check, and locks; nothing on screen competes with that.

FIRST VIEWPORT: Unlocked page: neutral rail (wordmark, personas with a bordered active item, New persona, Trash, identity at foot) | hairline | list pane with search, New item, Lock | open editor: title, persona line, label-column field rows on hairlines, Save and Move to trash. Locked: a 400px column with wordmark and hairline, heading, field, Unlock.

FORM: Braun / Rams quiet, user-pinned 2026-12-21 (replaces the industrial multi-tool world except its buttons). seed:115e1d39a9c36f93

Signature interaction: selecting an item pivots its copy tools out from the row edge like blades opening (180ms, transform-origin at a pivot; none under reduced motion); copy tools confirm with a check.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
