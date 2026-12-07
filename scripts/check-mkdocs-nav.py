"""docs-site: the missions pages in mkdocs.yml's nav are the pages gen-pages.py writes.

docs-site/mkdocs.yml lists every missions/*.md page by hand (`nav:`), and
docs-site/gen-pages.py writes one page per challenges/<NN>-*/ directory (plus
missions/index.md). The two lists drifted once: challenges 13, 50 and 51 were generated
but missing from the nav, and the docs image build stayed green (mkdocs reports a page
outside the nav at INFO, which `--strict` does not fail on).

This check runs gen-pages.py in a scratch directory (both modes) and compares the set of
missions/*.md it wrote with the missions/*.md entries of the nav. It needs no mkdocs and
no docker. The mkdocs-side check is `validation.nav.omitted_files: warn` in mkdocs.yml,
which fails the `--strict` build in images/docs/Dockerfile; this one is the cheap check
in CI (flag-guard), and it also compares against the challenges/ directory count, so a
gen-pages.py that silently writes fewer pages is red too.

Usage:
  python3 -I scripts/check-mkdocs-nav.py [--repo DIR] [--mkdocs FILE]
  python3 -I scripts/check-mkdocs-nav.py --selftest

`--selftest` plants one defect at a time (a page missing from the nav, a nav entry with no
page, a duplicate entry, a new challenge directory, no nav at all, no challenges) and
requires each to be refused; the real tree must pass, with a count of pages seen > 0.

Exit status: 0 iff every check held.
"""
import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REPO = SCRIPT_DIR.parent
GEN_PAGES = DEFAULT_REPO / "docs-site" / "gen-pages.py"
MODES = ("participant", "admin")
CHALLENGE_DIR = re.compile(r"^\d\d-")
# `  - title: path.md` or `  - path.md`; a trailing comment is not part of the entry.
NAV_ENTRY = re.compile(r"^\s*-\s+(?:[^#]*?:\s+)?(\S+\.md)\s*(?:#.*)?$")


def generated_pages(repo, mode):
    """missions/*.md as gen-pages.py writes them for `repo` (run in a scratch cwd)."""
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.run(
            [sys.executable, str(GEN_PAGES), str(repo), mode],
            cwd=tmp, capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"gen-pages.py {mode} exited {proc.returncode}: {proc.stderr.strip()[:300]}")
        return {"missions/" + p.name for p in (Path(tmp) / "docs" / "missions").glob("*.md")}


def nav_pages(mkdocs_text):
    """(missions/*.md entries of the nav in order, whether a nav block was found)."""
    out, in_nav, found = [], False, False
    for line in mkdocs_text.splitlines():
        if re.match(r"^nav:\s*$", line):
            in_nav = found = True
            continue
        if in_nav and re.match(r"^\S", line) and not line.startswith("#"):
            in_nav = False
        if in_nav:
            m = NAV_ENTRY.match(line)
            if m and m.group(1).startswith("missions/"):
                out.append(m.group(1))
    return out, found


def check(repo, mkdocs_path):
    """Return (problems, pages_seen)."""
    problems = []
    repo = Path(repo)
    dirs = [d for d in (repo / "challenges").iterdir()
            if CHALLENGE_DIR.match(d.name) and d.is_dir()] if (repo / "challenges").is_dir() else []
    if not dirs:
        problems.append(f"no challenges/<NN>-*/ directory under {repo}: nothing to compare")
    nav, found = nav_pages(Path(mkdocs_path).read_text(encoding="utf-8"))
    if not found:
        problems.append(f"{mkdocs_path}: no top-level `nav:` block")
    dup = sorted({p for p in nav if nav.count(p) > 1})
    if dup:
        problems.append(f"nav lists a page twice: {', '.join(dup)}")
    seen = 0
    for mode in MODES:
        gen = generated_pages(repo, mode)
        seen = max(seen, len(gen))
        if len(gen) != len(dirs) + 1 or "missions/index.md" not in gen:
            problems.append(
                f"[{mode}] gen-pages.py wrote {len(gen)} pages for {len(dirs)} challenge "
                "directories (expected one per directory + missions/index.md)")
        for p in sorted(gen - set(nav)):
            problems.append(f"[{mode}] {p} is generated but not in the nav")
        for p in sorted(set(nav) - gen):
            problems.append(f"[{mode}] {p} is in the nav but gen-pages.py does not write it")
    if seen == 0:
        problems.append("no generated page was seen: the check compared nothing")
    return problems, seen


def run(repo, mkdocs_path):
    problems, seen = check(repo, mkdocs_path)
    for p in problems:
        print("FAIL:", p)
    if problems:
        return 1
    print(f"ok: the nav lists all {seen} missions pages gen-pages.py writes (both modes)")
    return 0


def selftest():
    real_repo, real_nav = DEFAULT_REPO, DEFAULT_REPO / "docs-site" / "mkdocs.yml"
    failures = []

    def expect(name, got_ok, want_ok, problems, seen):
        if got_ok != want_ok or (want_ok and seen <= 0):
            failures.append(f"{name}: ok={got_ok} (want {want_ok}), seen={seen}, problems={problems}")
        else:
            print(f"selftest ok: {name} ({'accepted' if got_ok else 'refused'}, seen={seen})")

    # the real tree must pass, and must see pages
    problems, seen = check(real_repo, real_nav)
    expect("real tree", not problems, True, problems, seen)

    real_text = real_nav.read_text(encoding="utf-8")
    entries, _ = nav_pages(real_text)
    if len(entries) < 2:
        failures.append(f"the real nav parsed to {len(entries)} missions entries: the parser sees nothing")

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)

        def write_nav(name, text):
            p = tmp / name
            p.write_text(text, encoding="utf-8")
            return p

        # the real tree, one defect in the nav at a time
        victim = next((e for e in entries if e != "missions/index.md"), None)
        if victim is None:
            failures.append("no missions entry to remove in the real nav")
        else:
            lines = [ln for ln in real_text.splitlines() if victim not in ln]
            problems, seen = check(real_repo, write_nav("missing.yml", "\n".join(lines) + "\n"))
            expect("real nav minus one page", not problems, False, problems, seen)
            if not any(victim in p and "not in the nav" in p for p in problems):
                failures.append(f"the refusal does not name {victim}: {problems}")
            dup = real_text.replace(f"      - {victim}\n", f"      - {victim}\n      - {victim}\n", 1)
            problems, seen = check(real_repo, write_nav("dup.yml", dup))
            expect("real nav with a duplicate entry", not problems, False, problems, seen)
        extra = real_text.replace("      - missions/index.md\n",
                                  "      - missions/index.md\n      - missions/99-nothing.md\n", 1)
        problems, seen = check(real_repo, write_nav("extra.yml", extra))
        expect("real nav plus a page nothing writes", not problems, False, problems, seen)
        problems, seen = check(real_repo, write_nav("nonav.yml", "site_name: x\n"))
        expect("no nav block", not problems, False, problems, seen)

        # a fixture repo: two challenges, a nav that lists both
        fx = tmp / "fx"
        for d in ("00-a", "01-b"):
            (fx / "challenges" / d).mkdir(parents=True)
        good = ("site_name: x\nnav:\n  - Home: index.md\n  - Scenario:\n"
                "      - missions/index.md\n      - missions/00-a.md\n      - missions/01-b.md\n"
                "theme:\n  name: material\n")
        problems, seen = check(fx, write_nav("fx-good.yml", good))
        expect("fixture, nav complete", not problems, True, problems, seen)
        problems, seen = check(fx, write_nav("fx-short.yml", good.replace("      - missions/01-b.md\n", "")))
        expect("fixture, one page missing", not problems, False, problems, seen)
        (fx / "challenges" / "02-c").mkdir()
        problems, seen = check(fx, write_nav("fx-good2.yml", good))
        expect("fixture, a new challenge directory the nav lacks", not problems, False, problems, seen)
        empty = tmp / "empty"
        (empty / "challenges").mkdir(parents=True)
        problems, seen = check(empty, write_nav("fx-good3.yml", good))
        expect("fixture, no challenges", not problems, False, problems, seen)

    for f in failures:
        print("SELFTEST FAIL:", f)
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", default=str(DEFAULT_REPO))
    ap.add_argument("--mkdocs", default=None, help="default: <repo>/docs-site/mkdocs.yml")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    return run(a.repo, a.mkdocs or str(Path(a.repo) / "docs-site" / "mkdocs.yml"))


if __name__ == "__main__":
    sys.exit(main())
