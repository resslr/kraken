---
name: Kraken
description: Local-first post-quantum password manager; browser extension popup and vault page.
colors:
  ground: "#f3f2ef"
  panel: "#f9f8f6"
  panel-sunk: "#ebe9e5"
  field: "#ffffff"
  line: "#e0ded9"
  line-strong: "#c2bfb8"
  text: "#1d1c1a"
  text-2: "#67645e"
  sel: "#e7e5e0"
  accent: "#b3232d"
  focus: "#1d1c1a"
  done: "#1f7a45"
  ground-dark: "#181817"
  panel-dark: "#1d1d1c"
  panel-sunk-dark: "#222220"
  field-dark: "#121211"
  line-dark: "#2c2b29"
  line-strong-dark: "#45433f"
  text-dark: "#ecebe7"
  text-2-dark: "#a09d96"
  sel-dark: "#2a2927"
  accent-dark: "#ea5a63"
  done-dark: "#5fd08f"
  scale: "#ab1f2a"
  scale-hi: "#be2a35"
  scale-lo: "#8c1922"
  on-scale: "#ffffff"
  steel-hi: "#ffffff"
  steel: "#efeeeb"
  steel-lo: "#dcdad5"
  scale-dark: "#a52029"
  scale-hi-dark: "#b72a33"
  scale-lo-dark: "#84161e"
  steel-hi-dark: "#363532"
  steel-dark: "#2b2a28"
  steel-lo-dark: "#232220"
typography:
  display:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "26px"
    fontWeight: 500
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 500
    letterSpacing: "-0.015em"
  wordmark:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 650
    letterSpacing: "-0.02em"
  body:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  caption:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "12.5px"
    fontWeight: 400
  label:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 450
  mono:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
rounded:
  radius: "4px"
  dot: "50%"
spacing:
  2xs: "4px"
  xs: "6px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "28px"
  2xl: "48px"
components:
  button:
    backgroundColor: "{colors.steel}"
    textColor: "{colors.text}"
    rounded: "{rounded.radius}"
    padding: "0 14px"
    height: "34px"
  button-primary:
    backgroundColor: "{colors.scale}"
    textColor: "{colors.on-scale}"
    rounded: "{rounded.radius}"
    padding: "0 14px"
    height: "34px"
  button-primary-hover:
    backgroundColor: "{colors.scale-hi}"
  button-quiet:
    backgroundColor: "transparent"
    textColor: "{colors.text-2}"
    rounded: "{rounded.radius}"
    padding: "0 14px"
    height: "34px"
  button-quiet-hover:
    backgroundColor: "{colors.panel-sunk}"
    textColor: "{colors.text}"
  tool-key:
    backgroundColor: "{colors.steel}"
    textColor: "{colors.text-2}"
    rounded: "{rounded.radius}"
    width: "34px"
    height: "34px"
  tool-key-pressed:
    backgroundColor: "{colors.steel-lo}"
    textColor: "{colors.text}"
  field-input:
    backgroundColor: "{colors.field}"
    textColor: "{colors.text}"
    rounded: "{rounded.radius}"
    padding: "7px 10px"
    height: "34px"
  nav-item:
    backgroundColor: "transparent"
    textColor: "{colors.text-2}"
    rounded: "{rounded.radius}"
    padding: "0 10px"
    height: "32px"
  list-row-active:
    backgroundColor: "{colors.sel}"
    textColor: "{colors.text}"
    padding: "11px 16px"
---

# Design System: Kraken

## Overview

**Creative North Star: "The Quiet Instrument"**

A password manager in the Braun / Rams manner: quiet, neutral, exact. A warm off-white ground (graphite in dark mode) carries everything; regions are separated by 1px hairlines, never by colour slabs, cards, or boxes. Type is Archivo, small and in sentence case. The only machined parts on screen are the buttons and the joined tool keys, kept from the previous build because the user liked them; everything around them stays flat and recessive so they read as the controls.

Red is a point, not a surface: the primary button and error text. Violet belongs to the logo alone. Selection is a faint warm tint; the active persona is a tinted, bordered item. Mono appears only where the content is machine material: secrets, fingerprints, TOTP input.

Confirmed rejections: the vault-hardware skeuomorphism (rejected 2026-12-20 as nostalgia slop: vault doors, screws, pinstripe metal) and the red-rail "industrial multi-tool" world (rejected 2026-12-21 as lacking taste: red scale rail, steel liners, persona plates; only its buttons and tool keys survived).

**Key Characteristics:**
- One warm neutral ground; hairlines (1px) divide, nothing floats.
- Red as a single point per region: primary button, errors.
- The violet tentacle logo beside the wordmark; violet appears nowhere else.
- Machined steel-faced buttons and joined tool keys are the only raised objects.
- Small sentence-case Archivo; mono only for secrets.
- Light and dark from the same token names via `prefers-color-scheme`.

## Colors

Warm greys with one red; dark mode swaps the same roles to graphite. Every `-dark` key is the dark-scheme value of the token of the same base name.

### Primary
- **Signal Red** (`accent` / `accent-dark`): the primary button, error text, and the selection tint (22% mix). Measured as text: 5.87:1 light, 5.2:1 dark.

### Neutral
- **Warm Ground** (`ground`): page and popup background, and the rail and detail columns.
- **Paper Panel** (`panel`): the list pane only, a barely lighter column.
- **Sunk Panel** (`panel-sunk`): hover wash on rows, nav items, quiet and bar buttons; disabled field fill.
- **Field White** (`field`): input interiors.
- **Hairline** (`line`): every region and row divider.
- **Strong Hairline** (`line-strong`): borders on buttons, tool keys, fields; scrollbar thumb.
- **Ink** (`text`): body text, active nav, focus ring (`focus`). Body contrast 15.2:1.
- **Secondary Ink** (`text-2`): labels, captions, counts, icons, placeholders. 5.27:1 on ground light / 6.56:1 dark; 4.68:1 / 5.37:1 on the selected row.
- **Selection Tint** (`sel`): background of the active list row.
- **Done Green** (`done` / `done-dark`): the check a tool key shows after a successful copy. Nowhere else.

### Button tokens
`scale`, `scale-hi`, `scale-lo`, `on-scale`, `steel-hi`, `steel`, `steel-lo` (and their `-dark` values) exist only to face the kept buttons and tool keys: red scale for the primary button, steel for default buttons and tool keys. They are not surface colours; never use them for rails, bars, panels, or plates.

### Named Rules
**The Single Point Rule.** Red appears as a point: the primary button, error text. No red rail, bar, slab, or large red surface.

**The One Ground Rule.** Columns sit on the same ground and are divided by `line` hairlines. The list pane's `panel` is the only tonal step.

## Typography

**Display Font:** Archivo (variable, self-hosted; system-ui fallback)
**Body Font:** Archivo
**Label/Mono Font:** JetBrains Mono 400/500, secrets and fingerprints only

**Character:** A plain grotesque at small sizes with intermediate variable weights (450, 550, 650) doing the hierarchy work instead of size jumps.

### Hierarchy
- **Display** (500, 26px, -0.02em): the item title in the editor, an inline editable input.
- **Headline** (500, 22px, -0.015em): the lock and setup heading.
- **Wordmark** (650, 17px, -0.02em, lowercase): the 24px logo, an 8px gap, then "kraken".
- **Body** (400, 14px, 1.5): everything else. Row titles 550, active row title 650, active nav 550.
- **Caption** (400, 12.5px): secondary row lines, popup state, history, notes beside the wordmark.
- **Label** (450, 12px): field labels in `text-2`; counts use tabular numerals.
- **Mono** (400, 13px for secret inputs, 12px for `code`).

### Named Rules
**The Sentence Case Rule.** All UI text is sentence case; the wordmark alone is lowercase. No uppercase labels, no tracking-out.

**The Machine Text Rule.** Mono is reserved for values a machine produced or consumes (passwords, TOTP secrets, fingerprints).

## Layout

Vault page: a three-column grid (220px rail | 300-360px list pane | fluid detail), full viewport height, columns divided by hairlines. The detail column pads 36px 48px 56px and caps the editor at 680px. Editor fields are rows of a 120px label column and a field, each row closed by a hairline. Lock and setup: a single 400px column centred on the ground, wordmark and note above a hairline, then heading and form. Popup: 360px wide, 48px header with hairline, 14-16px body padding, list bleeding to the edges.

Rhythm runs 4 / 6 / 8 / 12 / 16 / 28 / 48px; 28px separates major groups (rail sections, editor blocks, lock card header).

At 900px and below, the grid collapses to one column: the rail becomes a wrapping top bar with nav scrolling horizontally and identity behind a disclosure; editor rows stack label over field; detail padding drops to 24px 16px 40px.

## Elevation & Depth

Flat. The page has no shadows; structure is hairlines and one tonal step. Depth exists only on the kept controls: buttons and tool keys carry a top edge highlight and a 1px lift, and press into an inset well; fields sit as a shallow inset well. Values live in the sidecar.

### Named Rules
**The Only Raised Things Rule.** Buttons and tool keys are the only objects with lift. Panels, rows, nav, and the lock column never take a shadow. The one exception is a layer that floats over content, the open select list: it takes the soft `--pop` shadow (offset, blurred), because it covers what is beneath it.

## Shapes

One radius (4px) for buttons, tool keys, fields, nav items, and bar buttons. Joined tool keys share borders and round only their outer corners; a field followed by tool keys joins the same way. No decorative circles. Icons are 16px stroked SVG line drawings (1.5px stroke, round caps).

## Components

### Buttons
Machined and flat-faced, kept from the previous build.
- **Shape:** 4px radius, 34px tall, 1px `line-strong` border.
- **Default:** vertical steel gradient (`steel-hi` to `steel`), edge highlight and lift; hover flattens to `steel`; active and disabled press down 1px into the well.
- **Primary:** red scale gradient (`scale-hi` to `scale`), `scale-lo` border, white 600 text. One per region (New item, Save, Unlock, Create vault).
- **Quiet:** transparent, `text-2`, no shadow; hover takes `panel-sunk` and `text`. For secondary destructive or dismissive actions (Move to trash).
- **Bar button:** popup header variant, borderless 30px, `text-2` with icon.

### Tool keys
Compact square keys (34px; 30px in rows and history) that hang off a field or row as a joined group. Steel face, `text-2` icon; pressed state (`aria-pressed`) sinks to `steel-lo` with the well. After a copy the key swaps its icon for a check in `done` green, then reverts.

### Inputs / Fields
- **Style:** `field` fill, `line-strong` border, 4px radius, inset well, 34px.
- **Focus:** 2px `focus` outline at -1px offset.
- **Disabled:** `text-2` on `panel-sunk`.
- Selects use a drawn chevron; search carries a 16px icon inset at 10px.
- Where the browser supports `appearance: base-select` (Chrome 135+), the open select list is drawn by the page too:
  - a `panel` sheet with a `line-strong` hairline, the `--pop` shadow and 4px inner padding;
  - 32px option rows with a `sel` hover and keyboard-focus tint;
  - a drawn tick at the right of the chosen option;
  - a chevron that turns 180° while open.
  It fades in over 150ms from 4px above, and has no motion under reduced-motion. Older Chrome keeps the native list.
- Autofilled fields keep the `field` background and the ink colour, not Chrome's autofill tint.

### Navigation
Rail items: 32px, 4px radius, `text-2`, with a transparent 1px border so states never shift the layout. Hover takes `panel-sunk` and a `line` border. Active is `text` at 550 on `sel` with a `line-strong` border, matching the selected list row; never red. Pressing shows the active look at once, and focus stays on the chosen item after the page redraws. Counts sit right in tabular 12px. The "New persona" input is borderless until hover.

### List rows
Two-line rows (title 550, caption line) closed by hairlines. Hover `panel-sunk`; active `sel` with title at 650. When a row is selected with the pointer, its tool keys pivot out from the row's bottom-right corner (200ms, `--ease-out` = `cubic-bezier(0.23, 1, 0.32, 1)`, from -35deg at 0.2 opacity, second key 30ms later). Keyboard selection shows them without motion; no motion under reduced-motion.

## Do's and Don'ts

### Do:
- **Do** divide regions with 1px `line` hairlines on one ground.
- **Do** keep red to the primary button and errors, and violet to the logo.
- **Do** use the steel and scale button tokens only on buttons and tool keys.
- **Do** confirm copy actions by swapping the tool key's icon for a check.
- **Do** keep `text-2` at or above its measured AA ratios on `ground` and `sel` when adjusting tints.
- **Do** honour `prefers-reduced-motion` by removing all animation and transition.
- **Do** keep motion short and ease-out (`--ease-out`, under 300ms), never ease-in. Hover moves only `background-color`/`color` (and `border-color` on rail items) over 150ms (`--hover-dur`); the button sheen is a fixed overlay, because swapping gradients cannot interpolate and flashes. Press scales to 0.97 (160ms). Hover styles apply only under `(hover: hover) and (pointer: fine)`. Keyboard-initiated actions do not animate.

### Don't:
- **Don't** add cards, colour slabs, or shadowed panels; only buttons and tool keys are raised.
- **Don't** build a red rail, red bar, steel liner, or persona plate (the rejected multi-tool world).
- **Don't** use literal hardware props: vault doors, dials, screws, pinstripe or brushed metal (the rejected skeuomorphism).
- **Don't** use uppercase or letter-spaced labels; sentence case only.
- **Don't** use mono for prose, headings, or labels.
- **Don't** use a real knife maker's marks (cross, shield, red-and-cross combinations).
