"""Check the wheel and the sdist as pip builds them: complete, one version, the license files.

    python -m pip wheel --no-deps --no-build-isolation -w dist .
    python -c "from setuptools import build_meta; build_meta.build_sdist('dist')"
    python packaging/check_dist.py dist

The tests import Vigie from src/, so a data file that no package-data glob of
pyproject.toml matches would pass them and still be missing from the wheel.
Here the wheel must hold exactly the files git tracks under src/vigie, and the
sdist must hold them too. Both must carry the version of vigie.__version__
and the license expression and files of pyproject.toml.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tarfile
import zipfile
from email.parser import Parser
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

ROOT = Path(__file__).resolve().parent.parent


def source_files(root: Path = ROOT) -> set[str]:
    """The files of the package, relative to src/ (``vigie/...``), as git tracks them."""
    try:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "src/vigie"],
            capture_output=True,
            check=True,
        ).stdout.decode()
        files = {name.removeprefix("src/") for name in listed.split("\0") if name}
    except (OSError, subprocess.CalledProcessError):
        files = set()
    if not files:  # not a git checkout: every file but the caches
        src = root / "src"
        files = {
            path.relative_to(src).as_posix()
            for path in (src / "vigie").rglob("*")
            if path.is_file() and "__pycache__" not in path.parts
        }
    return files


def version(root: Path = ROOT) -> str:
    text = (root / "src" / "vigie" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', text, flags=re.MULTILINE)
    if match is None:
        raise SystemExit("no __version__ in src/vigie/__init__.py")
    return match[1]


def check_wheel(path: Path, expected: set[str], project: dict, wanted: str) -> list[str]:
    problems = []
    with zipfile.ZipFile(path) as wheel:
        names = set(wheel.namelist())
        info = f"vigie-{wanted}.dist-info"
        payload = {name for name in names if not name.startswith(f"{info}/")}
        problems += [f"{path.name}: missing {name}" for name in sorted(expected - payload)]
        problems += [f"{path.name}: unexpected {name}" for name in sorted(payload - expected)]
        if f"{info}/METADATA" not in names:
            return [*problems, f"{path.name}: no {info}/METADATA (version {wanted}?)"]
        metadata = Parser().parsestr(wheel.read(f"{info}/METADATA").decode("utf-8"))
        problems += check_metadata(path.name, metadata, project, wanted)
        for license_file in project["license-files"]:
            if f"{info}/licenses/{license_file}" not in names:
                problems.append(f"{path.name}: license file {license_file} not included")
    return problems


def check_sdist(path: Path, expected: set[str], project: dict, wanted: str) -> list[str]:
    problems = []
    top = f"vigie-{wanted}"
    with tarfile.open(path) as sdist:
        names = set(sdist.getnames())
        for name in sorted(expected):
            if f"{top}/src/{name}" not in names:
                problems.append(f"{path.name}: missing src/{name}")
        for license_file in project["license-files"]:
            if f"{top}/{license_file}" not in names:
                problems.append(f"{path.name}: license file {license_file} not included")
        member = sdist.extractfile(f"{top}/PKG-INFO") if f"{top}/PKG-INFO" in names else None
        if member is None:
            return [*problems, f"{path.name}: no {top}/PKG-INFO (version {wanted}?)"]
        metadata = Parser().parsestr(member.read().decode("utf-8"))
    return problems + check_metadata(path.name, metadata, project, wanted)


def check_metadata(label: str, metadata, project: dict, wanted: str) -> list[str]:
    problems = []
    if metadata["Version"] != wanted:
        problems.append(f"{label}: version {metadata['Version']}, vigie says {wanted}")
    if metadata["License-Expression"] != project["license"]:
        problems.append(f"{label}: License-Expression {metadata['License-Expression']!r}")
    if sorted(metadata.get_all("License-File") or []) != sorted(project["license-files"]):
        problems.append(f"{label}: License-File {metadata.get_all('License-File')}")
    return problems


def check(dist: Path, root: Path = ROOT) -> list[str]:
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    wanted = version(root)
    expected = source_files(root)
    wheels, sdists = sorted(dist.glob("vigie-*.whl")), sorted(dist.glob("vigie-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        return [f"{dist}: expected one wheel and one sdist, found {len(wheels)} and {len(sdists)}"]
    return check_wheel(wheels[0], expected, project, wanted) + check_sdist(
        sdists[0], expected, project, wanted
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dist", type=Path, help="folder holding the built wheel and sdist")
    args = parser.parse_args(argv)
    problems = check(args.dist)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if not problems:
        print(f"{args.dist}: wheel and sdist of vigie {version()} complete")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
