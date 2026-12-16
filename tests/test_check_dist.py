"""packaging/check_dist.py, the check CI runs on the built wheel and sdist."""

import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent


def load_check_dist():
    path = ROOT / "packaging" / "check_dist.py"
    spec = importlib.util.spec_from_file_location("check_dist", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_dist = load_check_dist()
PROJECT = check_dist.tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
VERSION = check_dist.version()


def metadata(version=VERSION, license_files=None):
    lines = [
        "Metadata-Version: 2.4",
        "Name: vigie",
        f"Version: {version}",
        f"License-Expression: {PROJECT['license']}",
        *(f"License-File: {name}" for name in license_files or PROJECT["license-files"]),
    ]
    return "\n".join(lines) + "\n\n"


def build(dist, *, drop=None, extra=None, version=VERSION, wheel_licenses=True):
    """A wheel and an sdist shaped like the real ones, from the files git tracks."""
    files = sorted(check_dist.source_files() - {drop} | ({extra} if extra else set()))
    info = f"vigie-{VERSION}.dist-info"
    with zipfile.ZipFile(dist / f"vigie-{VERSION}-py3-none-any.whl", "w") as wheel:
        for name in files:
            wheel.writestr(name, "x")
        wheel.writestr(f"{info}/METADATA", metadata(version))
        if wheel_licenses:
            for name in PROJECT["license-files"]:
                wheel.writestr(f"{info}/licenses/{name}", "x")
    top = f"vigie-{VERSION}"
    with tarfile.open(dist / f"vigie-{VERSION}.tar.gz", "w:gz") as sdist:
        members = {f"{top}/PKG-INFO": metadata(version)}
        members.update({f"{top}/src/{name}": "x" for name in files})
        members.update({f"{top}/{name}": "x" for name in PROJECT["license-files"]})
        for name, text in members.items():
            data = text.encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            sdist.addfile(member, io.BytesIO(data))


def test_a_complete_build_passes(tmp_path):
    build(tmp_path)
    assert check_dist.check(tmp_path) == []
    assert check_dist.main([str(tmp_path)]) == 0


def test_a_data_file_left_out_of_the_wheel_is_reported(tmp_path):
    missing = "vigie/rules/linux/lnx_ssh_bruteforce.yml"
    assert missing in check_dist.source_files()
    build(tmp_path, drop=missing)
    problems = check_dist.check(tmp_path)
    assert f"vigie-{VERSION}-py3-none-any.whl: missing {missing}" in problems
    assert f"vigie-{VERSION}.tar.gz: missing src/{missing}" in problems


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"extra": "vigie/stray.txt"}, "unexpected vigie/stray.txt"),
        ({"version": "0.0.1"}, f"version 0.0.1, vigie says {VERSION}"),
        ({"wheel_licenses": False}, "license file LICENSE not included"),
    ],
)
def test_other_problems_are_reported(tmp_path, capsys, options, expected):
    build(tmp_path, **options)
    assert any(expected in problem for problem in check_dist.check(tmp_path))
    assert check_dist.main([str(tmp_path)]) == 1
    assert expected in capsys.readouterr().err


def test_an_empty_folder_is_reported(tmp_path):
    assert check_dist.check(tmp_path) == [
        f"{tmp_path}: expected one wheel and one sdist, found 0 and 0"
    ]
