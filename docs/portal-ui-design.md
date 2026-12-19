# Portal UI: role tokens, themes and components (rebuild stage S8a)

Owner: design-engineer. Consumers: the portal templates (`internal/scoreboard/view/templates/portal/`).
Direction (CEO decision 2026-12-02, C8): keep the current Falco cyan / dark look and polish it. No glow, no
blinking, no text under 13px, state and type never shown by color alone (T12: no per-Tactic colors).

## 1. Where things are

| What | File |
|---|---|
| Every color (hex) and every role token | `internal/scoreboard/assets/static/tokens.css` (section 1 = hexes, section 5 = `--ui-*` roles, light blocks after `:root`) |
| Rules of the existing panes, then the new components (end of file) | `templates/portal/css.tmpl` |
| Focus ring, reduced motion, placeholder, `.sr-only` | `templates/portal/css-a11y.tmpl` (served last) |
| Theme button (markup) | `templates/portal/portal.tmpl`, `#portal-theme-toggle` in `#portal-identity` |
| Theme button (script) | `templates/portal/core-util.tmpl`, the last IIFE |

Rules for anyone writing portal CSS:

- Read only `--ui-*` tokens. Do not add a hex, an `rgba()`, or a local re-declaration of an old name
  (`--accent`, `--text`, ...) in a pane. `make check-template-hex` catches hex only; rgba is on review.
- `--p-*` (section 3) still exist and now alias `--ui-*`, for old references only. Do not use them in new CSS.
- The `.pane { --text-mute; --danger; --warn }` block at the top of `css.tmpl` is a compat shim for inline
  `style=` attributes the pane scripts still write. It goes away with those inline styles.
- No `text-shadow`, no blurred `box-shadow`, no `animation` with `infinite`. A one-shot highlight is fine;
  the single reduced-motion block in `css-a11y.tmpl` stops it.
- Text is at least `--ui-fs-xs` (13px). Chakra Petch (`--ui-font-display`) only at 20px and up.

## 2. Themes

- `:root` holds the **dark** theme (default).
- Light applies when the OS prefers light and the page has no `data-theme="dark"`, or when `<html>` has
  `data-theme="light"`. The two light blocks in `tokens.css` must stay identical (the check below verifies it).
- The button cycles dark and light and stores the choice in `localStorage` key `falco-portal-theme`
  (`light` | `dark`). With nothing stored the OS decides. Storage errors are caught; the page still works.
- Only `--ui-*` color tokens change with the theme. Sections 1 to 4 do not, so `templates/index.html`
  (the operator dashboard, which reads only those) stays dark.
- The terminal well (`--ui-surface-sunken`) is black in both themes.

## 3. Role tokens (`tokens.css` section 5)

Color (both themes): `--ui-bg`, `--ui-bg-elev`, `--ui-surface-1`, `--ui-surface-2`, `--ui-surface-sunken`,
`--ui-border`, `--ui-border-strong`, `--ui-text`, `--ui-text-2`, `--ui-text-3`, `--ui-accent`, `--ui-on-accent`,
`--ui-focus`, `--ui-danger`, `--ui-on-danger`.

State: `--ui-state-solved`, `--ui-on-solved`, `--ui-state-current`, `--ui-state-todo`, `--ui-state-locked`,
`--ui-state-tainted`, `--ui-state-unranked`, `--ui-state-caution`.

Type: `--ui-type-trigger`, `--ui-type-evade`, `--ui-type-investigate`, `--ui-type-detect`. Medals:
`--ui-medal-1`, `--ui-medal-2`, `--ui-medal-3`.

12% fills (follow the theme by themselves): `--ui-accent-subtle`, `--ui-solved-subtle`, `--ui-caution-subtle`,
`--ui-danger-subtle`, `--ui-evade-subtle`, `--ui-hover`, `--ui-scrim`, `--ui-scroll-shade`. Pattern: `--ui-hatch`.

Type and space: `--ui-font-body` (with a Japanese fallback), `--ui-font-display`, `--ui-font-mono`,
`--ui-fs-xs|sm|md|lg|xl|2xl` (13 / 14 / 16 / 18 / 22 / 28px), `--ui-lh-body` (1.7), `--ui-lh-tight`,
`--ui-tracking-label`, `--ui-space-1..8` (4px steps), `--ui-radius-sm|md|pill`, `--ui-dur-fast|base`,
`--ui-ease`, `--ui-tap-min` (44px), `--ui-nav-h`, `--ui-col-min`, `--ui-col-narrow`, `--ui-color-scheme`.

## 4. Components (class names for the next stage)

Every state or type is a glyph drawn by CSS (hidden from screen readers) **plus a word the template writes**.
Write the word; never leave a mark empty.

### Mark (state, type, lane)

```html
<span class="mark" data-state="solved">Solved</span>       <!-- solved | current | todo | locked | tainted -->
<span class="mark" data-type="evade">Evade</span>          <!-- trigger | evade | investigate | detect -->
<span class="mark" data-lane="unranked">Free play</span>
```

Glyphs: solved ✓, current ▸, todo ○, locked ■ (dashed frame), tainted ▲, Free play ◇; trigger `!`,
evade `~`, investigate `?`, detect `+`.

### Scenario card

```html
<a class="card-tile" href="#s/<id>" data-state="current" data-lane="ranked">
  <span class="card-chapter"><span class="sr-only">Chapter </span>5</span>   <!-- only when in the Story -->
  <div class="card-head">
    <h3 class="card-title">…</h3>
    <span class="mark" data-type="evade">Evade</span>
    <span class="mark" data-state="current">Current</span>
  </div>
  <p class="card-summary">…</p>
  <div class="card-meta">
    <span class="card-tech">T1027.010</span>
    <span class="card-stars" role="img" aria-label="Difficulty 2 of 3">★★☆</span>
    <span class="card-mins">15 min</span>
  </div>
</a>
```

`data-state` on the card repeats the state on its frame (solved = green frame and fill, current = doubled
accent frame, locked = dashed and lowered, tainted = red bar on the left). `data-lane="unranked"` = dashed
frame; add the `Free play` mark. A list of cards: `<ul class="card-list">`. No layout shift between states.
The accessible name of the link reads in order: Chapter, title, Tactic and Technique, type, state.

### ATT&CK matrix

```html
<section class="matrix" aria-labelledby="…">
  <div class="matrix-bar"> filters …  <ul class="matrix-legend">…marks…</ul></div>
  <div class="matrix-scroll">
    <ul class="matrix-grid">
      <li class="matrix-col" data-coverage="covered">           <!-- covered | none | excluded -->
        <div class="matrix-col-head">
          <button class="matrix-col-toggle" aria-expanded="false" aria-controls="col-TA0002">
            <span class="matrix-col-name">Execution</span>
            <span class="matrix-col-id">TA0002</span>
            <span class="matrix-col-count">1 / 4</span>
          </button>
        </div>
        <div class="matrix-col-body" id="col-TA0002">
          <h4 class="matrix-tech">T1059.004 Unix Shell</h4>
          <ul class="card-list"><li><a class="card-tile" …></a></li></ul>
          <!-- none:     <p class="matrix-empty">No Scenario yet.</p> -->
          <!-- excluded: <p class="matrix-reason">(one sentence from the data)</p> -->
        </div>
      </li>
    </ul>
  </div>
</section>
```

- Wide: covered columns are full width (`--ui-col-min`), always open; `none` / `excluded` are narrow
  (`--ui-col-narrow`) with a vertical name; `excluded` is hatched. The toggle opens a narrow column to 14rem.
- Under 720px: no table; every column is a closed section; the toggle opens it.
- The script only flips `aria-expanded` on `.matrix-col-toggle`; the CSS reads it (`:has()`).
- The page never scrolls sideways; `.matrix-scroll` does, with shaded edges.

### Chapter heading, Chapter track, Act bar, progress

```html
<div class="chapter-head">
  <span class="chapter-num">Chapter 5</span>
  <h2 class="chapter-title">…</h2>
  <div class="chapter-meta"><span class="card-tech">Stealth · T1027.010</span> <span class="mark" data-type="evade">Evade</span></div>
</div>

<ol class="chapter-track">
  <li class="chapter-step" data-state="solved"><span class="chapter-dot">1</span><span class="chapter-step-label">Solved</span></li>
  <li class="chapter-step" data-state="current" aria-current="step"><span class="chapter-dot">2</span><span class="chapter-step-label">Current</span></li>
</ol>

<ol class="story-acts">
  <li class="story-act" aria-current="step"><span class="story-act-name">Act 2</span><span class="story-act-count">0 / 3</span></li>
</ol>

<progress class="story-meter" value="4" max="10">4 / 10</progress>
```

### Shell split and terminal dock (T11)

```html
<div class="shell-split" data-dock="open">                  <!-- open | collapsed -->
  <main class="shell-main">…the Scenario screen…</main>
  <div class="shell-splitter" role="separator" aria-orientation="vertical" tabindex="0" aria-valuenow="42"></div>
  <aside class="shell-dock" aria-label="Terminal">
    <div class="shell-dock-bar">
      <span class="shell-dock-title">Terminal</span>
      <span class="shell-dock-status" data-conn="up">Connected</span>      <!-- up | down -->
      <span class="shell-dock-actions"><button class="p-btn">Pop out</button></span>
    </div>
    <div class="shell-dock-well"><iframe …></iframe></div>
    <div class="shell-dock-ticker">12:01:03 rule name</div>
  </aside>
</div>
```

- One iframe for the whole portal; never move it in the DOM (that reloads it). Collapse with
  `data-dock="collapsed"` (the well keeps its iframe at zero height).
- Dock width: `--shell-dock-width` on `.shell-split` (default `minmax(24rem, 42%)`); a splitter script sets it
  and may keep it in `localStorage`.
- Under 1024px the dock stacks under the main column (70vh). The narrow-screen "Instructions / Terminal /
  Rules" switch of the design draft is the next stage's script.
- The ticker is not a live region. Use `announce()` (core-util) for a real change only.

### Focus

The ring is global (`:focus-visible` in `css-a11y.tmpl`, `--ui-focus`, 3:1 or more in both themes). Do not add
`outline: none`. An element that clips its box gets `outline-offset: -2px` in the list in `css-a11y.tmpl`
(`.matrix-col-toggle` is there).

## 5. Contrast (computed from `tokens.css`, both themes)

Computed with a script outside the repo (WCAG 2.x relative luminance; a 12% fill is composited over each of
the four surfaces and the worst one is shown). Floors: text 4.5:1; border-strong and the ring 3:1. State and
type colors are held to 4.5:1 because they are also used as text.

| token | floor | dark: bg | bg-elev | surface-1 | surface-2 | light: bg | bg-elev | surface-1 | surface-2 |
|---|---|---|---|---|---|---|---|---|---|
| `--ui-text` | 4.5 | 18.02 | 16.93 | 16.37 | 14.74 | 16.14 | 17.06 | 17.67 | 14.82 |
| `--ui-text-2` | 4.5 | 9.13 | 8.57 | 8.29 | 7.46 | 8.05 | 8.51 | 8.81 | 7.39 |
| `--ui-text-3` | 4.5 | 5.72 | 5.37 | 5.19 | 4.68 | 5.72 | 6.05 | 6.27 | 5.25 |
| `--ui-accent` | 4.5 | 10.00 | 9.39 | 9.08 | 8.17 | 5.88 | 6.22 | 6.44 | 5.40 |
| `--ui-danger` | 4.5 | 6.57 | 6.17 | 5.97 | 5.37 | 6.06 | 6.41 | 6.64 | 5.56 |
| `--ui-state-solved` | 4.5 | 10.52 | 9.88 | 9.55 | 8.60 | 5.99 | 6.33 | 6.56 | 5.50 |
| `--ui-state-current` | 4.5 | 10.00 | 9.39 | 9.08 | 8.17 | 5.88 | 6.22 | 6.44 | 5.40 |
| `--ui-state-todo` | 4.5 | 9.13 | 8.57 | 8.29 | 7.46 | 8.05 | 8.51 | 8.81 | 7.39 |
| `--ui-state-locked` | 4.5 | 5.72 | 5.37 | 5.19 | 4.68 | 5.72 | 6.05 | 6.27 | 5.25 |
| `--ui-state-tainted` | 4.5 | 6.57 | 6.17 | 5.97 | 5.37 | 6.06 | 6.41 | 6.64 | 5.56 |
| `--ui-state-unranked` | 4.5 | 9.13 | 8.57 | 8.29 | 7.46 | 8.05 | 8.51 | 8.81 | 7.39 |
| `--ui-state-caution` | 4.5 | 10.79 | 10.14 | 9.80 | 8.82 | 6.05 | 6.39 | 6.62 | 5.55 |
| `--ui-type-trigger` | 4.5 | 10.79 | 10.14 | 9.80 | 8.82 | 6.05 | 6.39 | 6.62 | 5.55 |
| `--ui-type-evade` | 4.5 | 7.71 | 7.25 | 7.01 | 6.31 | 6.73 | 7.11 | 7.37 | 6.18 |
| `--ui-type-investigate` | 4.5 | 14.54 | 13.66 | 13.21 | 11.89 | 6.73 | 7.11 | 7.37 | 6.18 |
| `--ui-type-detect` | 4.5 | 8.66 | 8.13 | 7.86 | 7.08 | 6.62 | 7.00 | 7.25 | 6.08 |
| `--ui-medal-1` | 4.5 | 13.69 | 12.86 | 12.43 | 11.19 | 6.18 | 6.53 | 6.76 | 5.67 |
| `--ui-medal-2` | 4.5 | 14.54 | 13.66 | 13.21 | 11.89 | 6.73 | 7.11 | 7.37 | 6.18 |
| `--ui-medal-3` | 4.5 | 7.92 | 7.44 | 7.19 | 6.48 | 6.16 | 6.51 | 6.74 | 5.65 |
| `--ui-border-strong` | 3.0 | 4.36 | 4.09 | 3.96 | 3.56 | 3.74 | 3.96 | 4.10 | 3.44 |
| `--ui-focus` | 3.0 | 10.00 | 9.39 | 9.08 | 8.17 | 5.88 | 6.22 | 6.44 | 5.40 |

| text on its fill | floor | dark (worst surface) | light (worst surface) |
|---|---|---|---|
| `--ui-on-accent` on `--ui-accent` | 4.5 | 10.00 | 6.44 |
| `--ui-on-solved` on `--ui-state-solved` | 4.5 | 10.52 | 6.56 |
| `--ui-on-danger` on `--ui-danger` | 4.5 | 6.57 | 6.64 |
| `--ui-accent` on `--ui-accent-subtle` | 4.5 | 6.50 | 4.55 |
| `--ui-state-solved` on `--ui-solved-subtle` | 4.5 | 6.70 | 4.67 |
| `--ui-state-caution` on `--ui-caution-subtle` | 4.5 | 6.96 | 4.69 |
| `--ui-danger` on `--ui-danger-subtle` | 4.5 | 4.64 | 4.61 |
| `--ui-type-evade` on `--ui-evade-subtle` | 4.5 | 5.16 | 5.14 |
| `--ui-text` on `--ui-accent-subtle` | 4.5 | 11.73 | 12.48 |
| `--ui-text` on `--ui-solved-subtle` | 4.5 | 11.47 | 12.58 |
| `--ui-text` on `--ui-danger-subtle` | 4.5 | 12.74 | 12.27 |
| `--ui-text-2` on `--ui-hover` | 4.5 | 6.49 | 6.73 |
| `--ui-text-2` on `--ui-accent-subtle` | 4.5 | 5.94 | 6.23 |
| `--ui-text-2` on `--ui-solved-subtle` | 4.5 | 5.81 | 6.28 |

Minimums: text 4.68 (dark `--ui-text-3` on `--ui-surface-2`), non-text 3.44 (light `--ui-border-strong` on
`--ui-surface-2`), text on a 12% fill 4.55 (light `--ui-accent` on `--ui-accent-subtle`), text on a solid fill
6.44. The two light blocks were equal when this was computed.

Not covered by this table: `--ui-text-3` on a 12% fill (do not use it there), text over the hatch pattern
(the matrix puts no text on it), and the in-repo test: `TestTokens_TextContrastMeetsWCAGAA` still checks the
dark base palette only. Extending it to the `--ui-*` light pairs is a follow-up (application-engineer).
