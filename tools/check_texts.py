"""Check the text catalogs of vigie/i18n, and fix French typography with --fix.

    python tools/check_texts.py          # report problems, exit 1 if any
    python tools/check_texts.py --fix    # put the French spaces in place, then check
    python tools/check_texts.py tour app # only these catalogs

A catalog is right when English and French have the same keys, the same {placeholders}
and the same kind of value (text or plural with "one" and "other"), when an _html value
holds only the tags the pages allow, and when French uses its spaces: a no-break space
before ":" and inside « », a narrow no-break space before ";", "!" and "?".
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

CATALOGS = Path(__file__).resolve().parent.parent / "src" / "vigie" / "i18n"
PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
TAGS = re.compile(r"</?([a-z]+)[^>]*>")
ALLOWED_TAGS = {"b", "i", "em", "strong", "code", "kbd", "br", "span"}
NBSP, NNBSP = "\u00a0", "\u202f"


def french_spaces(text: str) -> str:
    text = re.sub(r"[ \u00a0\u202f]*:(?=\s|$)", NBSP + ":", text)
    text = re.sub(r"(?<=\S)[ \u00a0\u202f]*([;!?])(?=\s|$|[»)\"])", NNBSP + r"\1", text)
    text = re.sub(r"«[ \u00a0\u202f]*", "«" + NBSP, text)
    text = re.sub(r"[ \u00a0\u202f]*»", NBSP + "»", text)
    return text


def values(value: object) -> list[str]:
    if isinstance(value, dict):
        return [str(v) for v in value.values()]
    return [str(value)]


def check(path: Path, fix: bool) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    problems: list[str] = []
    en, fr = data.get("en", {}), data.get("fr", {})
    if fix:
        for key, value in fr.items():
            if isinstance(value, dict):
                fr[key] = {k: french_spaces(v) for k, v in value.items()}
            else:
                fr[key] = french_spaces(value)
        fixed = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        if fixed != path.read_text(encoding="utf-8"):
            path.write_text(fixed, encoding="utf-8")
    for key in sorted(set(en) ^ set(fr)):
        problems.append(f"{path.name}: {key} only in {'en' if key in en else 'fr'}")
    for key in sorted(set(en) & set(fr)):
        a, b = en[key], fr[key]
        if isinstance(a, dict) != isinstance(b, dict):
            problems.append(f"{path.name}: {key} is a plural in one language only")
            continue
        for value in (a, b):
            if isinstance(value, dict) and not {"one", "other"} <= set(value):
                problems.append(f"{path.name}: {key} plural lacks one/other")
        names_a = {n for v in values(a) for n in PLACEHOLDER.findall(v)}
        names_b = {n for v in values(b) for n in PLACEHOLDER.findall(v)}
        if names_a != names_b:
            problems.append(f"{path.name}: {key} placeholders differ: {names_a} / {names_b}")
        for value in values(a) + values(b):
            tags = set(TAGS.findall(value))
            if tags and not key.endswith("_html"):
                problems.append(f"{path.name}: {key} has markup but no _html suffix")
            if tags - ALLOWED_TAGS:
                problems.append(f"{path.name}: {key} uses tags {sorted(tags - ALLOWED_TAGS)}")
        for value in values(b):
            if french_spaces(value) != value:
                problems.append(f"{path.name}: {key} French spaces (run --fix)")
    return problems


def main(argv: list[str]) -> int:
    fix = "--fix" in argv
    only = {
        name if name.endswith(".json") else name + ".json"
        for name in argv
        if not name.startswith("-")
    }
    problems: list[str] = []
    for path in sorted(CATALOGS.glob("*.json")):
        if not only or path.name in only:
            problems += check(path, fix)
    for line in problems:
        print(line)
    print(f"{len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
