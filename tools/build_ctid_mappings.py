"""Build Vigie's extract of the CTID Mappings Explorer data (security controls -> ATT&CK).

The Center for Threat-Informed Defense (CTID) publishes, in its Mappings Explorer
repository, the official mappings of several security control frameworks to
MITRE ATT&CK. ``vigie assess`` uses them to propose the ATT&CK techniques a
questionnaire control relates to when the control cites a framework control
("NIST SP 800-53 AC-2", "CRI Profile PR.AA-01.01", "CIS Safeguard 5.1",
"CCM IAM-02").

Four frameworks are kept, the control frameworks of the repository (the other
projects map products, vulnerabilities or incident records, not controls):

* NIST SP 800-53 rev 5;
* the CRI Profile (Cyber Risk Institute, financial sector);
* the CIS Critical Security Controls;
* the CSA Cloud Controls Matrix (CCM).

For each, the newest ATT&CK release the repository maps it to is read (Enterprise
domain only, the domain of Vigie's ATT&CK data). For each framework control the
script keeps its normalized id, its name and its ATT&CK techniques with the
mapping type (sub-techniques are kept as such); free-text comments and
references are left out. Technique ids are brought to the ATT&CK release
bundled with Vigie (``src/vigie/attack/data/enterprise_attack.json``): a revoked
id is replaced by the technique that replaces it, and an id that this release
does not know (deprecated, or from another domain) is dropped and counted.

The output is deterministic: the same clone and the same ATT&CK data give the
same bytes.

Usage::

    git clone --depth 1 https://github.com/center-for-threat-informed-defense/mappings-explorer
    python tools/build_ctid_mappings.py mappings-explorer

Only the standard library is used, so the script runs without installing Vigie.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ATTACK_DATA = ROOT / "src" / "vigie" / "attack" / "data" / "enterprise_attack.json"
OUTPUT = ROOT / "src" / "vigie" / "assess" / "data" / "ctid_mappings.json"
REPOSITORY = "https://github.com/center-for-threat-informed-defense/mappings-explorer"
NOTICE = "© 2024 MITRE. Approved for public release. Document number(s) CT0104."
DOMAIN = "enterprise"


@dataclass(frozen=True)
class Framework:
    key: str  # the project id of Mappings Explorer
    label: str  # "NIST SP 800-53"
    folder: str  # under mappings/
    release: str  # regular expression of the framework release folder ("rev5", "v2.1"...)
    control: str  # regular expression of a control id in the source files
    group: str  # regular expression of a control group id ("AC", "PR.AA", "CIS-5", "IAM")


FRAMEWORKS = (
    Framework(
        key="nist_800_53",
        label="NIST SP 800-53",
        folder="nist_800_53",
        release=r"rev5",
        control=r"([A-Z]{2})-(\d{1,2})(?:\((\d{1,2})\))?",
        group=r"([A-Z]{2})",
    ),
    Framework(
        key="cri_profile",
        label="CRI Profile",
        folder="cri_profile",
        release=r"v\d+(?:\.\d+)*",
        control=r"([A-Z]{2})\.([A-Z]{2})-(\d{1,2})(?:\.(\d{1,2}))?",
        group=r"([A-Z]{2})\.([A-Z]{2})",
    ),
    Framework(
        key="cis",
        label="CIS Controls",
        folder="cis",
        release=r"\d+(?:\.\d+)*",
        control=r"CIS-(\d{1,2})(?:\.(\d{1,2}))?",
        group=r"CIS-(\d{1,2})",
    ),
    Framework(
        key="csa_ccm",
        label="CSA CCM",
        folder="csa_ccm",
        release=r"\d+(?:\.\d+)*",
        control=r"([A-Z&]{3})-(\d{1,2})",
        group=r"([A-Z&]{3})",
    ),
)


class BuildError(Exception):
    """The source does not look like what this script expects."""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", type=Path, help="local clone of the Mappings Explorer repository")
    parser.add_argument(
        "--attack",
        type=Path,
        default=ATTACK_DATA,
        help="Vigie's ATT&CK extract, whose release the technique ids are brought to",
    )
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument(
        "--commit",
        help="commit of the source, when it is not a git checkout (read with git otherwise)",
    )
    args = parser.parse_args(argv)

    try:
        commit = args.commit or source_commit(args.source)
        attack = json.loads(args.attack.read_text(encoding="utf-8"))
        data = build(args.source, attack, commit)
    except (BuildError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(dump(data), encoding="utf-8")
    for key, summary in data["header"]["frameworks"].items():
        stats = summary["stats"]
        print(
            f"{key}: {stats['controls']} controls, {stats['links']} technique links "
            f"(ATT&CK {summary['attack_version']} -> {data['header']['attack_version']}: "
            f"{stats['upgraded_ids']} ids upgraded, {stats['dropped_ids']} dropped)",
            file=sys.stderr,
        )
    print(f"-> {args.output}", file=sys.stderr)
    return 0


def source_commit(source: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(source), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise BuildError(
            f"{source} is not a git checkout; give its commit with --commit"
        ) from error
    return result.stdout.strip()


def build(source: Path, attack: dict[str, Any], commit: str) -> dict[str, Any]:
    """The extract: a header (provenance, versions, counts) and the frameworks' controls."""
    techniques = set(attack["techniques"])
    revoked: dict[str, str] = attack["revoked"]
    summaries: dict[str, Any] = {}
    frameworks: dict[str, Any] = {}
    for framework in FRAMEWORKS:
        path = newest_file(source, framework)
        mapping = json.loads(path.read_text(encoding="utf-8"))
        summary, content = extract(framework, mapping, techniques, revoked)
        summary["file"] = path.relative_to(source).as_posix()
        summaries[framework.key] = summary
        frameworks[framework.key] = content
    header = {
        "source": {
            "name": "Center for Threat-Informed Defense, Mappings Explorer",
            "repository": REPOSITORY,
            "commit": commit,
            "license": "Apache-2.0",
            "license_file": "LICENSE-CTID.txt",
            "notice": NOTICE,
        },
        "attack_version": str(attack["attack_version"]),
        "attack_domain": DOMAIN,
        "builder": "tools/build_ctid_mappings.py",
        "frameworks": summaries,
    }
    return {"header": header, "frameworks": frameworks}


def newest_file(source: Path, framework: Framework) -> Path:
    """The Enterprise mapping file of the newest ATT&CK and framework releases."""
    root = source / "mappings" / framework.folder
    if not root.is_dir():
        raise BuildError(f"{root} not found: is {source} a Mappings Explorer clone?")
    release = re.compile(rf"{re.escape(framework.folder)}-({framework.release})")
    candidates = []
    for attack_dir in root.iterdir():
        found = re.fullmatch(r"attack-(\d+(?:\.\d+)*)", attack_dir.name)
        if not found or not attack_dir.is_dir():
            continue
        for release_dir in attack_dir.iterdir():
            matched = release.fullmatch(release_dir.name)
            if not matched:
                continue
            name = f"{release_dir.name}_{attack_dir.name}-{DOMAIN}.json"
            path = release_dir / DOMAIN / name
            if path.is_file():
                candidates.append((version_key(found[1]), version_key(matched[1]), path))
    if not candidates:
        raise BuildError(f"no {DOMAIN} mapping file of {framework.label} under {root}")
    return max(candidates)[2]


def version_key(text: str) -> tuple[int, ...]:
    """``(16, 1)`` for ``16.1``, ``(5,)`` for ``rev5``, ``(2, 1)`` for ``v2.1``."""
    return tuple(int(number) for number in re.findall(r"\d+", text))


def extract(
    framework: Framework,
    mapping: dict[str, Any],
    techniques: set[str],
    revoked: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    metadata = mapping["metadata"]
    if metadata.get("technology_domain") != DOMAIN:
        raise BuildError(f"{framework.label}: not an {DOMAIN} mapping")
    groups = {
        normalize_group(framework, group_id): name.strip()
        for group_id, name in metadata.get("capability_groups", {}).items()
    }
    names: dict[str, str] = {}
    non_mappable: set[str] = set()
    direct: dict[str, set[tuple[str, str]]] = {}  # control -> (technique, type) as mapped
    upgraded: dict[str, dict[tuple[str, str], set[str]]] = {}  # control -> link -> old ids
    stats = {"source_links": 0, "upgraded_links": 0, "dropped_links": 0}
    upgrades: dict[str, str] = {}
    dropped: set[str] = set()
    for row in mapping["mapping_objects"]:
        raw_id = row.get("capability_id")
        if not raw_id:
            continue  # an ATT&CK technique no control mitigates (NIST "non_mappable" rows)
        control = normalize_control(framework, raw_id)
        name = (row.get("capability_description") or "").strip()
        if names.setdefault(control, name) != name:
            raise BuildError(
                f"{framework.label} {control}: two names, {names[control]!r}, {name!r}"
            )
        mapping_type = row.get("mapping_type")
        technique = row.get("attack_object_id")
        if mapping_type in (None, "non_mappable") or row.get("status") != "complete":
            if not technique:
                non_mappable.add(control)  # a control CTID found out of the scope of ATT&CK
            continue
        if not technique:
            raise BuildError(
                f"{framework.label} {control}: a {mapping_type!r} row without technique"
            )
        stats["source_links"] += 1
        technique = technique.strip().upper()
        if technique in techniques:
            direct.setdefault(control, set()).add((technique, mapping_type))
        elif technique in revoked:
            replacement = revoked[technique]
            upgrades[technique] = replacement
            stats["upgraded_links"] += 1
            link = (replacement, mapping_type)
            upgraded.setdefault(control, {}).setdefault(link, set()).add(technique)
        else:
            dropped.add(technique)
            stats["dropped_links"] += 1

    controls: dict[str, Any] = {}
    links = 0
    distinct: set[str] = set()
    for control in names:
        own = direct.get(control, set())
        extra = upgraded.get(control, {})
        entries = [[technique, kind] for technique, kind in own]
        # A replacement the control also maps directly needs no trace of the old id.
        entries += [
            [t, kind, sorted(old)] for (t, kind), old in extra.items() if (t, kind) not in own
        ]
        entries.sort(key=lambda entry: (technique_key(entry[0]), entry[1]))
        entry: dict[str, Any] = {"name": names[control], "techniques": entries}
        if not entries and control in non_mappable:
            entry["non_mappable"] = True
        controls[control] = entry
        links += len(entries)
        distinct.update(entry[0] for entry in entries)
    stats.update(
        controls=len(controls),
        controls_mapped=sum(1 for entry in controls.values() if entry["techniques"]),
        controls_non_mappable=sum(1 for entry in controls.values() if entry.get("non_mappable")),
        links=links,
        techniques=len(distinct),
        merged_links=stats["source_links"] - stats["dropped_links"] - links,
        upgraded_ids=len(upgrades),
        dropped_ids=len(dropped),
    )
    summary = {
        "label": framework.label,
        "version": str(metadata["mapping_framework_version"]),
        "attack_version": str(metadata["attack_version"]),
        "creation_date": metadata.get("creation_date") or "",
        "last_update": metadata.get("last_update") or "",
        "mapping_types": sorted(
            {kind for entry in controls.values() for _, kind, *_ in entry["techniques"]}
        ),
        "upgraded": dict(sorted(upgrades.items(), key=lambda item: technique_key(item[0]))),
        "dropped": sorted(dropped, key=technique_key),
        "stats": stats,
    }
    return summary, {"groups": groups, "controls": controls}


def normalize_control(framework: Framework, raw: str) -> str:
    """The id Vigie uses for a control: ``AC-2``, ``PR.AA-01.01``, ``5.1``, ``IAM-02``."""
    found = re.fullmatch(framework.control, raw.strip())
    if not found:
        raise BuildError(f"{framework.label}: unexpected control id {raw!r}")
    parts = found.groups()
    if framework.key == "nist_800_53":
        family, number, enhancement = parts
        return f"{family}-{int(number)}" + (f"({int(enhancement)})" if enhancement else "")
    if framework.key == "cri_profile":
        function, category, subcategory, statement = parts
        return f"{function}.{category}-{int(subcategory):02d}" + (
            f".{int(statement):02d}" if statement else ""
        )
    if framework.key == "cis":
        control, safeguard = parts
        return f"{int(control)}" + (f".{int(safeguard)}" if safeguard else "")
    domain, number = parts
    return f"{domain}-{int(number):02d}"


def normalize_group(framework: Framework, raw: str) -> str:
    found = re.fullmatch(framework.group, raw.strip())
    if not found:
        raise BuildError(f"{framework.label}: unexpected control group {raw!r}")
    if framework.key == "cri_profile":
        return f"{found[1]}.{found[2]}"
    if framework.key == "cis":
        return str(int(found[1]))
    return found[1]


def technique_key(technique: str) -> tuple[int, int]:
    """Sort T1003 before T1003.001 before T1005."""
    base, _, sub = technique.removeprefix("T").partition(".")
    return int(base), int(sub or -1)


def dump(data: dict[str, Any]) -> str:
    """Indented JSON with sorted keys, each control on one line (diffs stay readable)."""
    placeholders: dict[str, str] = {}
    shell = json.loads(json.dumps(data))
    for key, framework in shell["frameworks"].items():
        for control, entry in framework["controls"].items():
            token = f"@@{key}:{control}@@"
            placeholders[json.dumps(token)] = json.dumps(
                entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            )
            framework["controls"][control] = token
    text = json.dumps(shell, indent=1, sort_keys=True, ensure_ascii=False)
    for token, compact in placeholders.items():
        text = text.replace(token, compact, 1)
    return text + "\n"


if __name__ == "__main__":
    sys.exit(main())
