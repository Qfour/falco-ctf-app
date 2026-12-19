#!/usr/bin/env python3
"""Design-token single-source gate (app#116, 3-digit extension: review-5x
follow-up on the original PR).

Fails (exit 1) if a raw hex color literal — 6-digit (#RRGGBB) OR 3-digit
shorthand (#RGB) — appears outside a comment in ANY file under
internal/scoreboard/view/templates/ (recursive: index.html and the portal's
templates/portal/*.tmpl partials, P28-0a).
internal/scoreboard/assets/static/tokens.css is the ONE place a hex literal
for the Falco CTF palette is written down (app#116); the two templates only
reference it via `var(--...)`.

Why 3-digit needed its own pass, and why this script parses comments
instead of just widening the regex naively:
  - The original app#116 PR's regex only matched 6-digit hex
    (`#[0-9a-fA-F]{6}`), which happened to never false-positive on this
    file's `app#<issue-number>` / `Issue #<issue-number>` comment
    references purely because GitHub issue numbers here are 3-4 digits —
    never 6. That was luck of the numbers, not a real exclusion mechanism.
  - review-5x found 4 pre-existing LEGITIMATE 3-digit hex literals the
    6-digit-only regex had missed (`#000` — mask-image gradient stops in
    both templates' body/.p-shell ::before rules, the terminal
    .term-frame background, and the terminal iframe's inline style). All
    4 are now `var(--ink-black)` (static/tokens.css).
  - Naively widening the regex to 3-OR-6-digit reintroduces a REAL
    false-positive risk this time: this file's comments reference GitHub
    issues as `app#116`, `#125`, `Issue #167`, etc. — 3-digit, hex-shaped
    (decimal digits are valid hex digits too), and NOT inside a string
    format ("app#" / "Issue #") narrow enough to exclude with a prefix
    allowlist (some references are mid-prose: "before #167).",
    "for #124's persistent", "review-5x of #165)" — no single fixed
    prefix covers all of them).
  - The robust fix is to not treat comment TEXT as scannable in the first
    place: a genuine CSS hex color can only ever appear in actual
    CSS/markup, never inside an HTML `<!-- -->` comment or a JS/CSS
    `//`/`/* */` comment in this file (verified: no template comment
    documents an example hex value in `#RRGGBB`/`#RGB` form — the one
    historical case, app#116's own #pane-me doc, was deliberately
    reworded to "hex BDF78B" without the `#` prefix). Blanking comment
    bodies (replacing non-newline characters with spaces, so line/column
    numbers stay accurate for the FAIL report) before running the hex
    regex closes the false-positive hole structurally, for ANY future
    issue-number mention, not just today's 5 known ones.

Scan scope (P28-0a): the portal template was split from one
templates/portal.html into templates/portal/*.tmpl. The original
non-recursive `glob("*.html")` would have kept passing while scanning only
index.html — a gate that silently shrinks. So this walks the templates
directory recursively and takes every regular file whatever its extension
(a new extension or a deeper directory cannot fall outside the scan), and
fails if a directory in REQUIRED_NONEMPTY contributes no file at all.
A file whose path has a dot-prefixed component (.DS_Store, .idea/...,
editor swap files) is skipped UNLESS its name ends in .tmpl or .html. The
exception matters: view.go's `//go:embed templates/portal/*.tmpl` is a glob,
and that glob does embed a dot-prefixed match such as portal/.zz.tmpl
(observed: the file shows up in the embedded FS), so it can be served and
must be scanned. Any scanned file that is not valid UTF-8 is a
FAIL naming the file, not a skip — an unreadable template is one this gate
could not check.
"""
import re
import sys
import pathlib

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TEMPLATES_DIR = REPO_ROOT / "internal" / "scoreboard" / "view" / "templates"

# Directories (relative to TEMPLATES_DIR) that must each contribute at least
# one scanned file. "." alone would be satisfied by index.html even if every
# portal partial went missing from the scan, so the portal directory is
# listed on its own.
REQUIRED_NONEMPTY = (".", "portal")

# Extensions that are scanned even under a dot-prefixed name — see the
# module doc's dotfile paragraph.
TEMPLATE_SUFFIXES = (".tmpl", ".html")

_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"//[^\n]*")

# Exactly 3 or 6 hex digits, with a trailing word boundary so a longer run
# (e.g. an 8-digit #RRGGBBAA, not used in this codebase today) can't be
# partial-matched as a false 3- or 6-digit hit — see module doc.
HEX_RE = re.compile(r"#(?:[0-9a-fA-F]{3}){1,2}\b")


def _blank(match: "re.Match[str]") -> str:
    """Replace every non-newline character in match with a space, so
    downstream line/column numbers are unaffected by the substitution."""
    return re.sub(r"[^\n]", " ", match.group(0))


def strip_comments(src: str) -> str:
    src = _HTML_COMMENT.sub(_blank, src)
    src = _BLOCK_COMMENT.sub(_blank, src)
    src = _LINE_COMMENT.sub(_blank, src)
    return src


def main() -> int:
    if not TEMPLATES_DIR.is_dir():
        print(f"FAIL: templates dir not found: {TEMPLATES_DIR}", file=sys.stderr)
        return 1

    print("==> scanning templates/** for raw hex color literals (3- and 6-digit, comments excluded)")
    files = sorted(
        p
        for p in TEMPLATES_DIR.rglob("*")
        if p.is_file()
        and (
            p.name.endswith(TEMPLATE_SUFFIXES)
            or not any(part.startswith(".") for part in p.relative_to(TEMPLATES_DIR).parts)
        )
    )
    for required in REQUIRED_NONEMPTY:
        directory = (TEMPLATES_DIR / required).resolve()
        if not any(p.parent.resolve() == directory for p in files):
            print(
                f"FAIL: no template file found directly under {directory.relative_to(REPO_ROOT)}/ — "
                "the scan would silently cover less than the served templates. If the layout "
                "changed on purpose, update REQUIRED_NONEMPTY in this script.",
                file=sys.stderr,
            )
            return 1

    hits: list[str] = []
    unreadable: list[str] = []
    for path in files:
        rel = path.relative_to(REPO_ROOT)
        try:
            original = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as e:
            unreadable.append(f"{rel}: {e}")
            continue
        scannable = strip_comments(original)
        for lineno, line in enumerate(scannable.splitlines(), start=1):
            for m in HEX_RE.finditer(line):
                hits.append(f"{rel}:{lineno}: {m.group(0)}")

    if unreadable:
        print("FAIL: could not read file(s) under internal/scoreboard/view/templates/ as UTF-8 text:", file=sys.stderr)
        for u in unreadable:
            print(f"  {u}", file=sys.stderr)
        print(
            "  → every non-dotfile under templates/ is scanned; a file that cannot be\n"
            "    read cannot be checked. Remove it if it is not a template.",
            file=sys.stderr,
        )
        return 1

    if hits:
        print("FAIL: raw hex color literal(s) found under internal/scoreboard/view/templates/:", file=sys.stderr)
        for h in hits:
            print(f"  {h}", file=sys.stderr)
        print(
            "  → templates must reference design tokens via var(--...); add a new\n"
            "    token to internal/scoreboard/assets/static/tokens.css (single hex\n"
            "    source, app#116) instead of hand-typing a hex literal here.",
            file=sys.stderr,
        )
        return 1

    for path in files:
        print(f"  scanned: {path.relative_to(REPO_ROOT)}")
    print(f"  ok: no raw hex literals in {len(files)} template file(s) (outside comments) — tokens.css is the single source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
