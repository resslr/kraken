---
name: Kraken
description: Post-quantum, local-first password manager; browser extension vault page and popup.
colors:
  scale: "#ab1f2a"
  scale-hi: "#be2a35"
  scale-lo: "#8c1922"
  on-scale: "#ffffff"
  on-scale-2: "rgba(255, 255, 255, 0.88)"
  sel: "#24292e"
  on-sel: "#ffffff"
  focus: "#24292e"
  ground: "#e6e7e8"
  panel: "#f6f6f5"
  panel-sunk: "#eeeeed"
  field: "#ffffff"
  line: "#cdd0d3"
  line-strong: "#a9aeb3"
  text: "#15181b"
  text-2: "#50565d"
  steel-hi: "#ffffff"
  steel: "#eceded"
  steel-lo: "#d5d8da"
  confirm: "#1f7a45"
  scale-dark: "#9c1c26"
  scale-hi-dark: "#b0252f"
  scale-lo-dark: "#7a151d"
  sel-dark: "#e6e8ea"
  on-sel-dark: "#15181b"
  focus-dark: "#d9dcdf"
  ground-dark: "#121416"
  panel-dark: "#1a1d20"
  panel-sunk-dark: "#16181b"
  field-dark: "#101214"
  line-dark: "#2d3135"
  line-strong-dark: "#464c52"
  text-dark: "#eceeef"
  text-2-dark: "#a2a9b0"
  steel-hi-dark: "#3b4045"
  steel-dark: "#2b2f33"
  steel-lo-dark: "#23272a"
  confirm-dark: "#5fd08f"
  error-dark: "#f07a7f"
typography:
  wordmark:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 800
    letterSpacing: "0.06em"
    fontVariation: "'wdth' 125"
  headline:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 600
    letterSpacing: "-0.01em"
    fontVariation: "'wdth' 105"
  title:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 600
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  caption:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "12.5px"
    fontWeight: 400
  label:
    fontFamily: "Archivo, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 600
    letterSpacing: "0.09em"
  secret:
    fontFamily: "JetBrains Mono, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
rounded:
  sm: "4px"
  md: "6px"
spacing:
  xs: "6px"
  sm: "8px"
  md: "10px"
  lg: "12px"
  xl: "14px"
  2xl: "20px"
  3xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.scale}"
    textColor: "{colors.on-scale}"
    rounded: "{rounded.sm}"
    padding: "0 14px"
    height: "34px"
  button-primary-hover:
    backgroundColor: "{colors.scale-hi}"
  button-secondary:
    backgroundColor: "{colors.steel}"
    textColor: "{colors.text}"
    rounded: "{rounded.sm}"
    padding: "0 14px"
    height: "34px"
  button-quiet:
    textColor: "{colors.text-2}"
    rounded: "{rounded.sm}"
    padding: "0 14px"
    height: "34px"
  button-quiet-hover:
    backgroundColor: "{colors.panel-sunk}"
    textColor: "{colors.text}"
  tool:
    backgroundColor: "{colors.steel}"
    textColor: "{colors.text-2}"
    size: "34px"
  tool-pressed:
    backgroundColor: "{colors.steel-lo}"
    textColor: "{colors.text}"
  field-input:
    backgroundColor: "{colors.field}"
    textColor: "{colors.text}"
    rounded: "{rounded.sm}"
    padding: "7px 10px"
    height: "34px"
  list-row-active:
    backgroundColor: "{colors.sel}"
    textColor: "{colors.on-sel}"
  persona-plate:
    textColor: "{colors.on-scale-2}"
    rounded: "{rounded.md}"
    padding: "0 10px"
    height: "36px"
  persona-plate-active:
    backgroundColor: "{colors.steel}"
    textColor: "{colors.text}"
  scale-bar:
    backgroundColor: "{colors.scale}"
    textColor: "{colors.on-scale}"
    padding: "0 8px 0 14px"
    height: "46px"
---

# Design System: Kraken

## Overview

**Creative North Star: "The Industrial Multi-Tool"**

Kraken is built like a precision multi-tool: compact, exact, every control a tool that does one job. One anodized-red scale (the vault rail, the popup bar, the left of the lock card) holds the wordmark and personas; a thin steel liner separates it from satin aluminium panels where the work happens. Controls are machined: hairline borders, 4px radii, a one-pixel top highlight and a one-pixel lift, sinking into a well when pressed. Density is high and quiet; the red is the only loud thing on screen.

The system replaces a rejected skeuomorphic vault-hardware world (vault doors, dials, screws, pinstripe or brushed-metal textures), which the user called nostalgia slop. Metal here is expressed through tone and edge (steel gradients, liners, inset highlights), never through photographic texture or literal props. It also refuses the flat grey SaaS form: the scale, the liner and the machined keys are what make it Kraken.

Light and dark are both first-class, switched by `prefers-color-scheme`. Material never costs contrast: body text measures 14.1:1 on panel, and white at 0.88 alpha on the rail measures 4.86:1 (light) to 6.53:1 (dark).

**Key Characteristics:**
- One anodized-red scale per surface, always meeting content across a steel liner.
- Machined steel keys and tool groups that hang off fields and rows.
- Graphite ink for selection; red never marks a selected row.
- Archivo throughout, expanded only for the wordmark; JetBrains Mono only for secrets and fingerprints.
- Authored 24px-grid, 1.5px-stroke SVG icons at 16px.
- Copy tools pivot out of the selected row like blades and confirm with a check.

## Colors

Satin aluminium neutrals with a single anodized-red scale and graphite ink.

### Primary
- **Anodized Scale Red** (`scale`, highlight `scale-hi`, shadow `scale-lo`): the rail, popup header bar, lock-card scale, primary buttons and text selection. Rendered as a top-lit gradient (hi to base, base to lo on the tall rail). Dark mode deepens it (`scale-dark` family) so white text gains contrast.
- **White on Scale** (`on-scale`) and **Etched White** (`on-scale-2`, 0.88 alpha): primary and secondary text on red. Secondary text never drops below 0.88 alpha.

### Secondary
- **Graphite Ink** (`sel`, text `on-sel`): the selected list row and the focus ring. Inverts to pale steel in dark mode (`sel-dark`, `focus-dark`).

### Neutral
- **Satin Ground** (`ground`): the page behind panels.
- **Panel** (`panel`) and **Sunk Panel** (`panel-sunk`): list pane, editor, popup body; sunk for the editor foot, row hover and disabled fields.
- **Field White** (`field`): input wells, the brightest surface in light mode and the darkest in dark.
- **Hairline** (`line`) and **Machined Edge** (`line-strong`): row dividers versus control borders and editor section rules.
- **Ink** (`text`) and **Graphite Secondary** (`text-2`): body text versus labels, captions, placeholders and idle icons.
- **Steel** (`steel-hi`, `steel`, `steel-lo`): faces of keys and tools (hi to base gradient) and the pressed state (`steel-lo`).
- **Steel Liner**: a 2-3px gradient edge (`#8e959c` to `#e9ebec` to `#b5bbc0` in light) between red scale and content.

### Status
- **Confirm Green** (`confirm` / `confirm-dark`): only the copy tool's check, for 1200ms.
- **Error**: `scale-hi` text in light, `error-dark` in dark. Destructive actions (Move to trash) are quiet graphite text, not red.

### Named Rules
**The One Scale Rule.** Red lives on the scale (rail, bar, card scale), primary buttons, text selection and error text. Panels, rows and borders are never red.

**The Steel Liner Rule.** Wherever the red scale meets content it does so across a steel liner (2px on the popup bar, 3px on the rail and lock card), on the right edge when the scale is vertical and the bottom edge when it is horizontal.

**The Graphite Selection Rule.** Selection is graphite ink. Red marks the tool, never the item you are looking at.

## Typography

**Display Font:** Archivo variable (wdth 62-125%, wght 100-900), self-hosted, with system-ui fallback
**Body Font:** Archivo
**Label/Mono Font:** JetBrains Mono 400/500, self-hosted, with ui-monospace fallback

**Character:** A grotesque with a width axis, used narrow-to-normal for work and stretched wide only for the wordmark, like a stamped maker's mark; mono reads as engraved serial numbers.

### Hierarchy
- **Wordmark** (800, 15px, 125% width, 0.06em, uppercase): "Kraken" on the scale. The only expanded text.
- **Headline** (600, 22px, 105% width, -0.01em): the item title input in the editor head.
- **Title** (600, 20px, -0.01em): lock and setup card headings.
- **Body** (400, 14px, 1.45): everything else; row titles at 600.
- **Caption** (400, 12.5px): secondary row lines, popup result count, history timestamps. Sentence case.
- **Label** (600, 11px, 0.09em, uppercase): field labels only (Username, Password, Persona, Identity).
- **Secret** (JetBrains Mono 400, 13px): password and TOTP inputs; fingerprints and history values at 12.5px.

Counts and timestamps use tabular numerals.

### Named Rules
**The Labels-Only Caps Rule.** Small tracked caps name a field. They are never used as headings, kickers or section intros.

**The Mono-For-Secrets Rule.** JetBrains Mono appears only where the user reads characters, not words: secrets, fingerprints, codes.

## Layout

The vault page is a three-column grid: red rail (232px), list pane (300-360px), editor (fluid, editor capped at 760px, padded 24px 32px). The popup is a fixed 360px column: scale bar, then a 12px-padded body with search, caption and a list bleeding to the edges. Lock and setup are one centred card (max 560px) with a 148px red scale on the left.

Rhythm is tight: 6-14px inside controls and groups, 20px gutters in the editor, 32px only for the detail pane's outer padding. Rows are full-width with hairline dividers, not cards. The editor is a single machined body: head, labelled field rows on a 112px label column, foot.

Below 900px everything stacks: the rail becomes a horizontal scale bar with a bottom liner, personas scroll in a row, the Identity panel collapses behind a bordered disclosure with a chevron, editor fields stack label over input, and the lock card puts its scale on top.

## Elevation & Depth

Depth is machined, not floated. Raised parts carry a one-pixel inset top highlight (`edge`) and a one-pixel drop (`lift`); pressed parts lose both and sink into an inset `well`. Fields are always wells. Only two things rise further: the active persona plate (a 3px shadow as it crosses the liner) and the lock card (a soft two-layer shadow, its only appearance).

### Shadow Vocabulary
- **Edge** (`box-shadow: inset 0 1px 0 rgba(255,255,255,0.9)`; dark 0.06): top highlight on keys, tools, editor, card.
- **Lift** (`box-shadow: 0 1px 2px rgba(21,24,27,0.12)`; dark `rgba(0,0,0,0.5)`): resting raised controls and the editor body.
- **Well** (`box-shadow: inset 0 1px 2px rgba(21,24,27,0.08)`; dark 0.4 black): fields, pressed and disabled keys, pressed tools.

### Named Rules
**The Machined Edge Rule.** A control is raised by one pixel and pressed by one pixel (`translateY(1px)` plus well). No hover lifts, no glows.

## Shapes

Corners are small and consistent: 4px on keys, tools, fields and narrow-layout persona chips; 6px on the larger bodies (editor, lock card) and on the rounded tips of persona plates, which are square on the rail side and rounded on the open side. Tools in a group share borders, so only the group's outer corners round; a tool group attached to a field squares the field's right edge so they read as one piece.

## Components

### Buttons
Machined keys, flat-faced.
- **Shape:** 4px radius, 34px tall, 14px side padding, 16px icon with 7px gap.
- **Primary:** red scale gradient, `scale-lo` border, white 600 text. One per region (New item, Save, Unlock, Create vault, Restore).
- **Secondary:** steel gradient face with `line-strong` border, edge and lift (Lock).
- **Quiet:** borderless graphite text; hover fills `panel-sunk`. Used for destructive actions (Move to trash).
- **Hover / Active:** hover flattens the gradient to its base; active drops 1px into a well (80ms). Disabled shows the pressed state with a progress cursor.
- **Bar buttons:** transparent text-and-icon buttons on the scale bar, darkening 14% on hover, white focus ring.

### Tools
Compact square keys that hang off a field or row.
- **Shape:** 34px square (30px in rows and history), steel face, `line-strong` border, idle icon in `text-2`.
- **Groups:** adjacent tools share a border; the group rounds only its outer corners.
- **Pressed toggle:** `aria-pressed` tools sit in `steel-lo` with a well (Show password).
- **Copy confirmation:** icon swaps to a check in confirm green and the label reads "Copied" for 1200ms.
- **In the active row:** translucent white face on graphite.

### Inputs / Fields
- **Style:** `field` fill, `line-strong` border, 4px radius, inset well, 7px 10px padding.
- **Focus:** 2px solid focus-colour outline inset by 1px.
- **Disabled:** `text-2` text on `panel-sunk`.
- **Search:** 16px search icon inset 10px left; authored clear glyph. **Select:** authored chevron.
- **Rail input (New persona):** dashed translucent white border on red, solid on focus.

### Navigation (persona plates)
Personas read as the knife's layers.
- **Plates:** separate 36px plates 3px apart, 6px rounded tips on the open side, a darker translucent fill with a highlight and a 1px dark drop, etched-white text with item counts.
- **Active:** the plate turns to steel, widens 24px across the liner into the list pane, and takes ink text at 600 (160ms).
- **Order:** All items, personas, New persona directly beneath, then Trash as a separate group; Identity (label, mono fingerprint, signed-commit count) pinned to the rail foot.
- **Narrow:** plates become 4px-radius chips in a scrolling row; Trash separated by a hairline.

### List rows
Full-width rows with hairline dividers, title at 600 over a caption line, ellipsised. Hover fills `panel-sunk`; the selected row is graphite ink with its copy tools attached at the right edge.

### Editor body (signature)
A single machined body (6px radius, edge and lift): head with the headline-size title and a Persona label, field rows with labels on a 112px column and tool groups attached to fields, and a sunk foot with actions right and error left. Password history sits beneath as a chevron disclosure.

### Pivot tools (signature motion)
When a row is selected its copy tools swing out from the row edge: both hinge on one shared pin at the group's bottom-right corner, rotating from -80deg over 180ms on `cubic-bezier(0.2, 0.9, 0.25, 1)`, the inner tool 40ms later. It plays once per selection. All animation and transition is removed under `prefers-reduced-motion`.

## Do's and Don'ts

### Do:
- **Do** keep red to the scale, primary buttons, selection highlight and error text (The One Scale Rule).
- **Do** separate scale from content with the steel liner (2-3px).
- **Do** mark selection with graphite ink (`sel`), not red.
- **Do** attach icon actions to their field or row as a joined tool group, each with an aria-label and title.
- **Do** use authored 1.5px-stroke SVG icons on a 24px grid, rendered at 16px in `currentColor`.
- **Do** hold secondary text on red at 0.88 white alpha or stronger (4.86:1 minimum measured).
- **Do** use sentence case for captions, buttons and messages; small tracked caps for field labels only.
- **Do** ship both colour schemes from the same custom properties.

### Don't:
- **Don't** return to vault-hardware skeuomorphism: no vault doors, dials, screws, rivets, pinstripe or brushed-metal textures, no raster imagery.
- **Don't** use a real knife maker's marks (cross, shield, red-and-cross combinations).
- **Don't** colour destructive actions red; they are quiet text buttons.
- **Don't** use mono for prose or labels, or expand Archivo beyond the wordmark.
- **Don't** add hover lifts, glows or large diffuse shadows to controls; depth is one pixel up or down.
