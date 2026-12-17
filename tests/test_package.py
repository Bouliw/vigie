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
    for lock in ("dev.txt", "apps.txt", "agent-floor.txt"):
        text = (LOCKS / lock).read_text(encoding="utf-8")
        pins = re.findall(r"^setuptools==(\S+) ", text, flags=re.MULTILINE)
        assert len(pins) == 1 and pins[0] in specifier, (lock, pins, requirement)
        (command,) = (line for line in text.splitlines() if line.startswith("# Regenerate with:"))
        assert "build.in" in command, f"{lock}: regenerate it with build.in"


@pytest.mark.skipif(not LOCKS.is_dir(), reason="needs the repository, not an sdist")
def test_the_installer_lock_pins_with_hashes_what_ci_tests():
    """The installers install installer/requirements.txt with --require-hashes: every
    dependency of pyproject.toml and the build backend, at the versions of dev.txt."""
    text = (ROOT / "installer" / "requirements.txt").read_text(encoding="utf-8")
    pins = dict(re.findall(r"^([a-z0-9_.-]+)==(\S+)", text, flags=re.MULTILINE))
    wanted = {Requirement(r).name.lower() for r in PROJECT["dependencies"]}
    wanted |= {"setuptools", "markupsafe"}  # the build backend, and what Jinja2 needs
    assert set(pins) == wanted
    tested = dict(
        re.findall(
            r"^([a-z0-9_.-]+)==(\S+)",
            (LOCKS / "dev.txt").read_text(encoding="utf-8"),
            flags=re.MULTILINE,
        )
    )
    assert {name: tested[name] for name in pins} == pins, "regenerate installer/requirements.txt"
    (requirement,) = PYPROJECT["build-system"]["requires"]
    assert pins["setuptools"] in Requirement(requirement).specifier
    for block in re.split(r"\n(?=[a-z])", text.split("\n", 3)[3]):
        assert "--hash=sha256:" in block, block
    (command,) = (line for line in text.splitlines() if line.startswith("# Regenerate with:"))
    assert "--generate-hashes" in command and "-c .github/requirements/dev.txt" in command


@pytest.mark.skipif(not LOCKS.is_dir(), reason="needs the repository, not an sdist")
def test_ci_tests_the_anthropic_floor_of_the_agent_extra():
    (requirement,) = (Requirement(r) for r in PROJECT["optional-dependencies"]["agent"])
    (floor,) = (spec.version for spec in requirement.specifier if spec.operator == ">=")
    pinned = (LOCKS / "agent-floor.in").read_text(encoding="utf-8").splitlines()
    assert [line for line in pinned if line and not line.startswith("#")] == [f"anthropic=={floor}"]
    lock = (LOCKS / "agent-floor.txt").read_text(encoding="utf-8")
    assert re.findall(r"^anthropic==(\S+) ", lock, flags=re.MULTILINE) == [floor]


def test_the_mcp_tests_skip_an_sdk_older_than_the_extra():
    """With an older MCP SDK installed, the MCP tests are skipped: imported, they would stop
    the collection of the whole suite."""
    (requirement,) = (Requirement(r) for r in PROJECT["optional-dependencies"]["mcp"])
    (floor,) = (spec.version for spec in requirement.specifier if spec.operator == ">=")
    tests = Path(__file__).with_name("test_mcp_server.py").read_text(encoding="utf-8")
    assert f'MCP_FLOOR = "{floor}"' in tests
    assert "< Version(MCP_FLOOR):" in tests and "allow_module_level=True" in tests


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
