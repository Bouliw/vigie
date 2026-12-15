"""The package metadata: one version, the license files, every data file packaged."""

import importlib.metadata
import re
import sys
from pathlib import Path

import pytest
from packaging.licenses import canonicalize_license_expression
from packaging.requirements import Requirement

import vigie

if sys.version_info >= (3, 11):
    import tomllib
else:  # pytest depends on tomli before 3.11
    import tomli as tomllib

ROOT = Path(__file__).parent.parent
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
PROJECT = PYPROJECT["project"]
LOCKS = ROOT / ".github" / "requirements"


def test_package_exposes_version():
    assert re.fullmatch(r"\d+\.\d+\.\d+", vigie.__version__)


def test_the_version_is_written_once():
    # pyproject.toml reads it from vigie.__version__: the wheel, `vigie --version` and the
    # update check cannot disagree.
    assert "version" not in PROJECT
    assert PROJECT["dynamic"] == ["version"]
    dynamic = PYPROJECT["tool"]["setuptools"]["dynamic"]
    assert dynamic["version"] == {"attr": "vigie.__version__"}
    assert importlib.metadata.version("vigie") == vigie.__version__


def test_license_is_an_spdx_expression_with_its_files():
    # The TOML table form is deprecated by setuptools (removal announced for 2027).
    license_expression = PROJECT["license"]
    assert isinstance(license_expression, str)
    assert canonicalize_license_expression(license_expression) == license_expression
    for name in PROJECT["license-files"]:
        assert (ROOT / name).is_file(), name
    assert not [c for c in PROJECT["classifiers"] if c.startswith("License ::")]


def test_the_build_backend_is_bounded():
    (requirement,) = PYPROJECT["build-system"]["requires"]
    assert re.fullmatch(r"setuptools>=[\d.]+,<\d+", requirement)


@pytest.mark.skipif(not LOCKS.is_dir(), reason="needs the repository, not an sdist")
def test_the_locks_pin_the_build_backend_of_pyproject():
    """CI builds with --no-build-isolation, with the setuptools of the hash-pinned locks:
    they must stay within the bound pyproject.toml gives (Dependabot bumps the locks)."""
    (requirement,) = PYPROJECT["build-system"]["requires"]
    build_in = (LOCKS / "build.in").read_text(encoding="utf-8").splitlines()
    assert [line for line in build_in if line and not line.startswith("#")] == [requirement]
    specifier = Requirement(requirement).specifier
    for lock in ("dev.txt", "apps.txt"):
        text = (LOCKS / lock).read_text(encoding="utf-8")
        pins = re.findall(r"^setuptools==(\S+) ", text, flags=re.MULTILINE)
        assert len(pins) == 1 and pins[0] in specifier, (lock, pins, requirement)
        assert "build.in" in text.splitlines()[1], f"{lock}: regenerate it with build.in"


def test_every_data_file_is_packaged():
    """A data file under src/vigie that no package-data glob matches would be missing
    from the wheel, though the tests, which import from src/, would still pass."""
    source = ROOT / "src"
    packaged = set()
    for package, patterns in PYPROJECT["tool"]["setuptools"]["package-data"].items():
        folder = source.joinpath(*package.split("."))
        for pattern in patterns:
            packaged.update(path for path in folder.glob(pattern) if path.is_file())
    data = {
        path
        for path in (source / "vigie").rglob("*")
        if path.is_file()
        and path.suffix not in (".py", ".pyc")
        and "__pycache__" not in path.parts
        and not path.name.startswith(".")
    }
    assert data, "no data file found under src/vigie"
    assert sorted(str(p.relative_to(source)) for p in data - packaged) == []
