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

THESIS: A password manager built like a precision multi-tool: compact, exact, every control a tool that does one job; refuses both the flat grey SaaS form and nostalgic skeuomorphic props.

OWN-WORLD: Satin anodized aluminium ground with one committed anodized-red scale (the rail / header) separated from content by a thin steel liner edge. Hairline machined edges, 4px radii, minimal offset shadows. Archivo throughout, small tracked caps only for field labels; mono for secrets and fingerprints. Authored 1.5px-stroke SVG tool icons. Selection in graphite ink, destructive as quiet text.

STORY: The visitor finds a login, copies it with a tool button that confirms, and locks; personas read as the knife's layers.

FIRST VIEWPORT: Unlocked page: red scale rail (wordmark, personas, identity) | steel liner | list pane with search, New item, Lock | editor with tool groups attached to fields. Locked: one compact card, red scale on its left holding the wordmark, password field and Unlock on the right.

FORM: Industrial multi-tool, user-pinned (#1); the roll was not used because a user pin beats the roll. seed:115e1d39a9c36f93

Signature interaction: selecting an item pivots its copy tools out from the row edge like blades opening (180ms, transform-origin at a pivot; none under reduced motion); copy tools confirm with a check.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
