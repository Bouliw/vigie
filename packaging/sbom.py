"""The SBOM of a standalone app: what PyInstaller put in it, as a CycloneDX JSON document.

    cyclonedx-py environment --pyproject pyproject.toml --sv 1.6 -o env.cdx.json <build python>
    python packaging/sbom.py make env.cdx.json build/vigie/bundle-sources.json -o Vigie.cdx.json
    python packaging/sbom.py check Vigie.cdx.json --expect evtx jinja2 --schema

``make`` runs with the Python the app was built with. The environment SBOM that cyclonedx-py
writes lists every distribution installed there, PyInstaller and pip included; ``make`` keeps the
ones whose files PyInstaller collected (packaging/vigie.spec records them in bundle-sources.json),
keeps PyInstaller for its bootloader, adds the Python runtime the app carries and the bundled pack,
and drops the rest from the components and the dependency graph.

``check`` checks the shape of an SBOM: what actions/attest needs (bomFormat, specVersion,
serialNumber), a root component, components with a name and a version, a dependency graph whose
references exist, the expected components; ``--schema`` also validates it against the CycloneDX
schema, with the cyclonedx-python-lib that cyclonedx-py comes with.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import sys
from collections.abc import Iterable, Mapping
from importlib import metadata
from pathlib import Path

SPEC_VERSIONS = ("1.5", "1.6", "1.7")
SERIAL = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PYTHON_REF = "python-runtime"
PACK_REF = "bundled-pack"
# PyInstaller's bootloader is the app's executable: PyInstaller is in every app.
ALWAYS = ("pyinstaller",)
MAX_SBOM_BYTES = 16 * 2**20  # what actions/attest accepts


class Failed(Exception):
    pass


def normalize(name: str) -> str:
    """A distribution name as packaging compares them (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def owners(distributions: Iterable[metadata.Distribution]) -> dict[str, str]:
    """The normalized name of the distribution that installed each file, by resolved path."""
    found: dict[str, str] = {}
    for distribution in distributions:
        name = normalize(distribution.metadata["Name"] or "")
        for file in distribution.files or []:
            found[os.path.realpath(distribution.locate_file(file))] = name
    return found


def bundled(sources: Iterable[str], files: Mapping[str, str]) -> set[str]:
    """The distributions that installed at least one of the files PyInstaller collected."""
    names = {files[path] for path in map(os.path.realpath, sources) if path in files}
    return names | set(ALWAYS)


def python_component() -> dict:
    version = platform.python_version()
    return {
        "type": "library",
        "bom-ref": PYTHON_REF,
        "name": "python",
        "version": version,
        "description": "The CPython runtime and standard library that PyInstaller bundles",
        "licenses": [{"license": {"id": "PSF-2.0"}}],
        "cpe": f"cpe:2.3:a:python:python:{version}:*:*:*:*:*:*:*",
        "externalReferences": [{"type": "website", "url": "https://www.python.org"}],
    }


def pack_files(path: Path) -> tuple[Path, list[Path]]:
    """The pack directory at ``path`` and the files bundled from it, as packaging/vigie.spec
    chooses them."""
    found = importlib.util.spec_from_file_location(
        "build_support", Path(__file__).with_name("build_support.py")
    )
    support = importlib.util.module_from_spec(found)
    found.loader.exec_module(support)
    return support.pack_files(path)


def pack_component(pack: Path) -> dict:
    root, files = pack_files(pack)
    manifest = json.loads((root / "vigie-pack.json").read_bytes().decode("utf-8-sig"))
    component = {
        "type": "data",
        "bom-ref": PACK_REF,
        "name": str(manifest.get("id") or pack.name),
        "version": str(manifest.get("version") or ""),
        "description": f"Pack bundled as vigie_pack/: {manifest.get('name') or ''}".strip(" :"),
    }
    if not component["version"]:
        # A pack need not have a version, a component must: the SHA-256 of the files bundled, each
        # with its path, stands for it.
        digest = hashlib.sha256()
        for file in files:
            digest.update(file.as_posix().encode("utf-8") + b"\0")
            digest.update(hashlib.sha256((root / file).read_bytes()).digest())
        component["version"] = f"sha256:{digest.hexdigest()[:16]}"
        component["properties"] = [
            {"name": "vigie:version", "value": "the pack has none: SHA-256 of its bundled files"}
        ]
    return component


def make(environment: dict, keep: set[str], pack: Path | None = None) -> dict:
    """The environment SBOM reduced to the components in ``keep``, with the runtime and the pack."""
    bom = json.loads(json.dumps(environment))
    root = bom["metadata"]["component"]
    root_ref = root["bom-ref"]
    kept = [c for c in bom.get("components", []) if normalize(c["name"]) in keep]
    for component in kept:
        if normalize(component["name"]) == "pyinstaller":
            component.setdefault("properties", []).append(
                {"name": "vigie:bundled", "value": "bootloader and runtime hooks only"}
            )
    extra = [python_component()]
    if pack is not None:
        extra.append(pack_component(pack))
    bom["components"] = kept + extra
    refs = {c["bom-ref"] for c in bom["components"]} | {root_ref}
    # The app needs PyInstaller's bootloader, the runtime and the pack besides its dependencies.
    added = {c["bom-ref"] for c in kept if normalize(c["name"]) in ALWAYS}
    added |= {c["bom-ref"] for c in extra}
    entries = [entry for entry in bom.get("dependencies", []) if entry["ref"] in refs]
    if root_ref not in {entry["ref"] for entry in entries}:
        entries.append({"ref": root_ref})
    entries += [{"ref": c["bom-ref"]} for c in extra]
    graph = []
    for entry in entries:
        needs = {ref for ref in entry.get("dependsOn", []) if ref in refs}
        if entry["ref"] == root_ref:
            needs |= added
        graph.append({"ref": entry["ref"], **({"dependsOn": sorted(needs)} if needs else {})})
    bom["dependencies"] = graph
    return bom


def problems(bom: object, expect: Iterable[str] = ()) -> list[str]:
    """What is wrong with the shape of an SBOM; empty when nothing is."""
    if not isinstance(bom, dict):
        return ["the SBOM is not a JSON object"]
    found = []
    if bom.get("bomFormat") != "CycloneDX":
        found.append("bomFormat is not CycloneDX")
    if bom.get("specVersion") not in SPEC_VERSIONS:
        found.append(f"specVersion is not one of {', '.join(SPEC_VERSIONS)}")
    if not SERIAL.match(str(bom.get("serialNumber", ""))):
        found.append("no serialNumber urn:uuid (actions/attest needs one)")
    root = (bom.get("metadata") or {}).get("component") or {}
    if not root.get("name") or not root.get("bom-ref"):
        found.append("no root component (metadata.component) with a name and a bom-ref")
    components = bom.get("components")
    if not isinstance(components, list) or not components:
        return [*found, "no components"]
    refs = {root.get("bom-ref")}
    for component in components:
        name = component.get("name") if isinstance(component, dict) else None
        if not name or not component.get("version") or not component.get("bom-ref"):
            found.append(f"a component has no name, version or bom-ref: {component!r:.120}")
            continue
        if component["bom-ref"] in refs:
            found.append(f"bom-ref {component['bom-ref']} is used twice")
        refs.add(component["bom-ref"])
    for entry in bom.get("dependencies") or []:
        for ref in [entry.get("ref"), *entry.get("dependsOn", [])]:
            if ref not in refs:
                found.append(f"the dependency graph names an unknown component: {ref}")
    names = {normalize(c["name"]) for c in components if isinstance(c, dict) and c.get("name")}
    missing = sorted({normalize(name) for name in expect} - names)
    if missing:
        found.append(f"missing components: {', '.join(missing)}")
    return found


def schema_problems(text: str, spec_version: str) -> list[str]:
    """Errors of the CycloneDX JSON schema (needs cyclonedx-python-lib[validation])."""
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    error = JsonStrictValidator(SchemaVersion.from_version(spec_version)).validate_str(text)
    if error is None:
        return []
    return [f"CycloneDX {spec_version} schema: {str(error).splitlines()[0]}"]


def read(path: Path) -> tuple[str, object]:
    if path.stat().st_size > MAX_SBOM_BYTES:
        raise Failed(f"{path} is larger than {MAX_SBOM_BYTES // 2**20} MB")
    text = path.read_text(encoding="utf-8")
    try:
        return text, json.loads(text)
    except json.JSONDecodeError as exc:
        raise Failed(f"{path} is not JSON: {exc}") from exc


def note(title: str, message: str) -> None:
    """A line of the log, and an annotation of the workflow run on GitHub."""
    print(f"{title}: {message}", flush=True)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::notice title={title}::{message}", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    making = commands.add_parser("make", help="reduce an environment SBOM to the app's contents")
    making.add_argument("environment", type=Path, help="cyclonedx-py environment output")
    making.add_argument("sources", type=Path, help="bundle-sources.json of the build")
    making.add_argument("--pack", type=Path, help="the pack bundled in the app")
    making.add_argument("-o", "--output", type=Path, required=True)
    checking = commands.add_parser("check", help="check the shape of an SBOM")
    checking.add_argument("sbom", type=Path)
    checking.add_argument("--expect", nargs="*", default=[], metavar="NAME")
    checking.add_argument("--schema", action="store_true", help="validate against the schema")
    args = parser.parse_args(argv)
    try:
        if args.command == "make":
            _, environment = read(args.environment)
            sources = json.loads(args.sources.read_text(encoding="utf-8"))
            keep = bundled(sources, owners(metadata.distributions()))
            bom = make(environment, keep, args.pack)
            args.output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
            names = ", ".join(f"{c['name']} {c['version']}" for c in bom["components"])
            note(args.output.name, f"{len(bom['components'])} components: {names}")
        else:
            text, bom = read(args.sbom)
            found = problems(bom, args.expect)
            if args.schema and not found:
                found = schema_problems(text, bom["specVersion"])
            if found:
                raise Failed("; ".join(found))
            count = len(bom["components"])
            note(args.sbom.name, f"CycloneDX {bom['specVersion']}, {count} components")
    except Failed as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
