"""The build of the standalone apps: the pack and signing settings of packaging/vigie.spec, the
SBOM of an app, the pack check of the smoke test, and the pinning rules of the apps workflow."""

import importlib.util
import io
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import zipfile
from pathlib import Path, PurePosixPath

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "packaging" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


support = load("build_support")
sbom = load("sbom")
smoke = load("smoke_test")


GENERIC = {"id": "generic", "title": "Generic", "file": "questionnaires/generic.csv"}
QUESTIONNAIRE = b"id,control,maturity\nC1,MFA on remote access,2\n"


def make_pack(folder: Path, manifest: object = None, files: dict[str, bytes] | None = None) -> Path:
    folder.mkdir(parents=True)
    if manifest is None:
        manifest = {
            "pack_format": 1,
            "id": "acme",
            "name": "Acme",
            "version": "1.2.0",
            "questionnaires": [GENERIC],
        }
    (folder / "vigie-pack.json").write_text(json.dumps(manifest), encoding="utf-8")
    files = {"questionnaires/generic.csv": QUESTIONNAIRE, **(files or {})}
    for name, data in files.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
    return folder


def with_download(name: str) -> dict:
    return {
        "pack_format": 1,
        "id": "acme",
        "name": "Acme",
        "downloads": [{"title": "File", "file": name}],
    }


def png(width: int = 4, height: int = 2) -> bytes:
    """The start of a PNG: as much of it as Vigie reads."""
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I4sII", 13, b"IHDR", width, height) + bytes(5)


def template() -> bytes:
    """A PowerPoint package with nothing in it to refuse."""
    buffer = io.BytesIO()
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "_rels/.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{office}" Target="ppt/presentation.xml"/>'
            "</Relationships>",
        )
        archive.writestr("ppt/presentation.xml", "<p:presentation/>")
    return buffer.getvalue()


def bundle(pack: Path, target: Path) -> Path:
    """The pack as the app holds it: the files the spec bundles, under vigie_pack/."""
    for source, folder in support.pack_datas(pack):
        destination = target / folder
        destination.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination / Path(source).name)
    return target / support.BUNDLED_PACK


class TestPack:
    def test_datas_copy_every_file_under_vigie_pack(self, tmp_path):
        pack = make_pack(tmp_path / "pack")
        datas = support.pack_datas(pack)
        assert sorted((Path(src).relative_to(pack).as_posix(), dest) for src, dest in datas) == [
            ("questionnaires/generic.csv", str(Path("vigie_pack", "questionnaires"))),
            ("vigie-pack.json", "vigie_pack"),
        ]

    def test_only_the_files_vigie_reads(self, tmp_path):
        extra = {"tools/helper.dll": b"MZ\x90\x00", "notes.txt": b"draft", ".git/config": b"x"}
        pack = make_pack(tmp_path / "pack", files=extra)
        root, files = support.pack_files(pack)
        assert root == pack
        assert [file.as_posix() for file in files] == [
            "questionnaires/generic.csv",
            "vigie-pack.json",
        ]

    def test_every_entry_that_names_a_file(self, tmp_path):
        theme = {
            "logo": {"file": "theme/logo.png", "box": [0, 0, 10, 10]},
            "logo_dark": "theme/logo-white.svg",
            "pptx": {"template": "theme/template.potx"},
        }
        files = {
            "locales/fr.json": b"{}",
            "theme/theme.json": json.dumps(theme).encode(),
            "theme/logo.png": png(),
            "theme/logo-white.svg": b"<svg/>",
            "theme/template.potx": template(),
            "mappings/library.csv": b"control,target\nMFA on remote access,M1032\n",
            "mappings/keywords.json": b"{}",
            "downloads/guide.pdf": b"%PDF-1.7\n",
            "downloads/unused.pdf": b"%PDF-1.7\n",
        }
        manifest = {
            "pack_format": 1,
            "id": "acme",
            "name": "Acme",
            "locales": {"fr": "locales/fr.json"},
            "theme": "theme/theme.json",
            "questionnaires": [GENERIC],
            "mappings": ["mappings/library.csv"],
            "keywords": "mappings/keywords.json",
            "downloads": [{"title": "Guide", "file": "downloads/guide.pdf"}],
        }
        pack = make_pack(tmp_path / "pack", manifest, files)
        _, found = support.pack_files(pack)
        named = set(files) - {"downloads/unused.pdf"}
        assert {file.as_posix() for file in found} == named | {
            "vigie-pack.json",
            "questionnaires/generic.csv",
        }
        manifest["mappings"] = "mappings/library.csv"  # one file, without a list
        (pack / "vigie-pack.json").write_text(json.dumps(manifest), encoding="utf-8")
        assert Path("mappings", "library.csv") in support.pack_files(pack)[1]

    @pytest.mark.parametrize(
        "logos",
        [
            {"logo": "theme/logo.svg", "logo_dark": "theme/logo-white.svg"},
            {"logo": "theme/logo.jpg", "logo_dark": "theme/logo-white.jpeg"},
            {"logo": {"file": "theme/logo.png", "box": [0, 0, 10, 10]}, "logo_dark": "theme/d.png"},
        ],
    )
    @pytest.mark.parametrize("inline", [False, True])
    def test_the_theme_as_the_guide_writes_it(self, tmp_path, logos, inline):
        """The theme in the manifest or in a file, a logo given by its name or as an object,
        and the dark logo: the app carries what Vigie reads, and its pack loads."""
        from vigie.packs import load_pack

        theme = {"name": "Acme", "light": {"accent": "#0b5fff"}, **logos}
        names = [logo if isinstance(logo, str) else logo["file"] for logo in logos.values()]
        files = {name: png() if name.endswith(".png") else b"<svg/>" for name in names}
        manifest = {"pack_format": 1, "id": "acme", "name": "Acme", "default_locale": "fr"}
        if inline:
            manifest["theme"] = theme
        else:
            manifest["theme"] = "theme/theme.json"
            files["theme/theme.json"] = json.dumps(theme).encode()
        pack = make_pack(tmp_path / "pack", manifest, files)
        _, found = support.pack_files(pack)
        assert {file.as_posix() for file in found} == {*files, "vigie-pack.json"}
        bundled = load_pack(bundle(pack, tmp_path / "app"))
        assert bundled.theme["page"]["logo"] and bundled.theme["page"]["logo_dark"]
        assert bundled.theme == load_pack(pack).theme

    def test_a_pack_vigie_refuses_is_not_built(self, tmp_path):
        manifest = with_download("downloads/guide.pdf")
        pack = make_pack(tmp_path / "pack", manifest, {"downloads/guide.pdf": b"%PDF-1.7\n/JS (x)"})
        with pytest.raises(support.BuildError, match=r"cannot be used: .*holds /JS"):
            support.pack_datas(pack)

    def test_the_example_pack(self):
        from vigie.packs import load_pack

        example = ROOT / "examples" / "pack"
        load_pack(example)
        _, files = support.pack_files(example)
        assert {file.as_posix() for file in files} == {
            path.relative_to(example).as_posix() for path in example.rglob("*") if path.is_file()
        }

    def test_the_types_are_those_vigie_reads(self):
        from vigie.assess.questionnaire import SUFFIXES
        from vigie.packs import DOWNLOAD_TYPES
        from vigie.packs.theme import LOGO_TYPES

        # Questionnaires, downloads, JSON (manifest, locales, keywords, theme), the logos, the
        # template; mappings are CSV, JSON or Excel.
        read = {*SUFFIXES, *DOWNLOAD_TYPES, ".json", *LOGO_TYPES, ".pptx", ".potx"}
        assert read == support.DATA_SUFFIXES

    @pytest.mark.parametrize(
        ("name", "data"),
        [
            ("downloads/guide.txt", b"\xcf\xfa\xed\xfe" + bytes(28)),  # Mach-O
            ("downloads/guide.md", b"\xca\xfe\xba\xbe" + bytes(28)),  # universal Mach-O
            ("downloads/guide.csv", b"MZ\x90\x00" + bytes(60)),  # Windows
            ("downloads/guide.txt", b"\x7fELF" + bytes(12)),  # Linux
        ],
    )
    def test_a_program_is_refused_whatever_its_name(self, tmp_path, name, data):
        pack = make_pack(tmp_path / "pack", with_download(name), {name: data})
        with pytest.raises(support.BuildError, match="a program"):
            support.pack_datas(pack)

    @pytest.mark.parametrize("name", ["tools/helper.dll", "run.command", "guide.docm", "README"])
    def test_data_types_only(self, tmp_path, name):
        # Vigie reads a locale whatever its name: the build takes data files only.
        manifest = {"pack_format": 1, "id": "acme", "name": "Acme", "locales": {"fr": name}}
        pack = make_pack(tmp_path / "pack", manifest, {name: b"{}"})
        with pytest.raises(support.BuildError, match="data only"):
            support.pack_datas(pack)

    @pytest.mark.parametrize(
        "name",
        [
            "../secret.csv",
            "/etc/passwd.csv",
            "C:/secret.csv",
            "a/H:/secret.csv",
            "a\\b.csv",
            ".",
            "",
            7,
        ],
    )
    def test_paths_stay_inside_the_pack(self, tmp_path, name):
        pack = make_pack(tmp_path / "pack", with_download(name))
        with pytest.raises(
            support.BuildError, match=r"inside the pack|relative path|use / between folders"
        ):
            support.pack_datas(pack)

    def test_a_named_file_that_is_missing(self, tmp_path):
        pack = make_pack(tmp_path / "pack", with_download("downloads/guide.pdf"))
        with pytest.raises(support.BuildError, match=r"downloads/guide\.pdf: no such file"):
            support.pack_datas(pack)

    @pytest.mark.parametrize(
        ("entry", "theme"),
        [
            ({"downloads": "guide.pdf"}, None),
            ({"questionnaires": ["questionnaires/generic.csv"]}, None),
            ({"locales": ["fr.json"]}, None),
            ({"theme": "theme.json"}, ["not an object"]),
            ({"theme": "theme.json"}, {"logo": ["logo.png"]}),
            ({"theme": "theme.json"}, {"pptx": "template.pptx"}),
        ],
    )
    def test_entries_of_the_wrong_shape(self, tmp_path, entry, theme):
        files = {"theme.json": json.dumps(theme).encode()}
        manifest = {"pack_format": 1, "id": "acme", "name": "Acme", **entry}
        pack = make_pack(tmp_path / "pack", manifest, files)
        with pytest.raises(support.BuildError, match=r"must (be|map)|expected"):
            support.pack_datas(pack)

    def test_the_folder_that_holds_the_pack_is_accepted(self, tmp_path):
        pack = make_pack(tmp_path / "artifact" / "acme")
        assert support.find_pack(tmp_path / "artifact") == pack

    def test_no_manifest(self, tmp_path):
        (tmp_path / "empty").mkdir()
        with pytest.raises(support.BuildError, match=r"no vigie-pack\.json"):
            support.pack_datas(tmp_path / "empty")

    @pytest.mark.parametrize("manifest", ["not json {", "[1]", '{"id": "x"}'])
    def test_a_manifest_that_is_not_a_pack(self, tmp_path, manifest):
        pack = make_pack(tmp_path / "pack")
        (pack / "vigie-pack.json").write_text(manifest, encoding="utf-8")
        with pytest.raises(support.BuildError, match=r"vigie-pack\.json"):
            support.pack_datas(pack)

    @pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need a privilege")
    @pytest.mark.parametrize("link", ["downloads/link.csv", "downloads"])
    def test_a_symbolic_link_is_refused(self, tmp_path, link):
        pack = make_pack(tmp_path / "pack", with_download("downloads/link.csv"))
        secret = tmp_path / "secret"
        secret.mkdir()
        (secret / "link.csv").write_text("key", encoding="utf-8")
        (pack / "downloads").mkdir()
        if link == "downloads":
            (pack / "downloads").rmdir()
            (pack / "downloads").symlink_to(secret)  # a folder on the way
        else:
            (pack / link).symlink_to(secret / "link.csv")
        with pytest.raises(support.BuildError, match="links are not allowed"):
            support.pack_datas(pack)
        # And the build's own check of what it copies, should Vigie read it anyway.
        with pytest.raises(support.BuildError, match="symbolic link"):
            support._entry(pack, PurePosixPath("downloads/link.csv"))

    def test_a_junction_is_refused(self, tmp_path, monkeypatch):
        pack = make_pack(tmp_path / "pack")
        original = Path.lstat
        junction = pack / "questionnaires"

        def lstat(self):
            if self == junction:
                return type(
                    "Junction", (), {"st_mode": stat.S_IFDIR, "st_reparse_tag": 0xA0000003}
                )()
            return original(self)

        monkeypatch.setattr(Path, "lstat", lstat)
        with pytest.raises(support.BuildError, match="junction"):
            support._entry(pack, PurePosixPath("questionnaires/generic.csv"))

    @pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need a privilege")
    def test_a_pack_that_is_a_link_is_refused(self, tmp_path):
        pack = make_pack(tmp_path / "pack")
        (tmp_path / "link").symlink_to(pack)
        with pytest.raises(support.BuildError, match="not a directory"):
            support.pack_datas(tmp_path / "link")

    def test_size_limits(self, tmp_path, monkeypatch):
        pack = make_pack(tmp_path / "pack")
        monkeypatch.setattr(support, "MAX_PACK_FILES", 1)
        with pytest.raises(support.BuildError, match="larger than"):
            support.pack_datas(pack)
        monkeypatch.setattr(support, "MAX_PACK_FILES", 2)
        monkeypatch.setattr(support, "MAX_PACK_BYTES", 10)
        with pytest.raises(support.BuildError, match="larger than"):
            support.pack_datas(pack)

    def test_environment(self, tmp_path):
        assert support.bundle_pack({}) is None
        assert support.bundle_pack({"VIGIE_BUNDLE_PACK": " "}) is None
        assert support.bundle_pack({"VIGIE_BUNDLE_PACK": str(tmp_path)}) == tmp_path.resolve()


class TestSigning:
    def test_ad_hoc_without_identity(self, tmp_path):
        options = support.signing_options({}, "darwin", tmp_path / "missing.plist")
        assert options == {"codesign_identity": None, "entitlements_file": None}

    def test_identity_with_the_default_entitlements(self):
        default = ROOT / "packaging" / "entitlements.plist"
        env = {"VIGIE_CODESIGN_IDENTITY": "Developer ID Application: Org (TEAM123456)"}
        assert support.signing_options(env, "darwin", default) == {
            "codesign_identity": "Developer ID Application: Org (TEAM123456)",
            "entitlements_file": str(default),
        }

    def test_other_entitlements(self, tmp_path):
        other = tmp_path / "test.plist"
        other.write_text("<plist/>", encoding="utf-8")
        env = {"VIGIE_CODESIGN_IDENTITY": "ABC", "VIGIE_ENTITLEMENTS_FILE": str(other)}
        options = support.signing_options(env, "darwin", tmp_path / "default.plist")
        assert options["entitlements_file"] == str(other.resolve())

    def test_missing_entitlements_file(self, tmp_path):
        env = {"VIGIE_CODESIGN_IDENTITY": "ABC", "VIGIE_ENTITLEMENTS_FILE": str(tmp_path / "x")}
        with pytest.raises(support.BuildError, match="does not exist"):
            support.signing_options(env, "darwin", tmp_path)

    def test_entitlements_without_identity(self, tmp_path):
        with pytest.raises(support.BuildError, match="needs VIGIE_CODESIGN_IDENTITY"):
            support.signing_options({"VIGIE_ENTITLEMENTS_FILE": "x"}, "darwin", tmp_path)

    def test_windows_is_signed_after_the_build(self, tmp_path):
        env = {"VIGIE_CODESIGN_IDENTITY": "ABC"}
        options = support.signing_options(env, "win32", tmp_path)
        assert options == {"codesign_identity": None, "entitlements_file": None}

    def test_entitlements_grant_no_exception(self):
        import plistlib

        with (ROOT / "packaging" / "entitlements.plist").open("rb") as handle:
            assert plistlib.load(handle) == {}

    def test_the_spec_reads_these_settings(self):
        spec = (ROOT / "packaging" / "vigie.spec").read_text(encoding="utf-8")
        assert "support.pack_datas(pack)" in spec
        assert "**signing," in spec
        assert "codesign_identity=None" not in spec


ENVIRONMENT = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "version": 1,
    "metadata": {"component": {"bom-ref": "root-component", "name": "vigie", "type": "application",
                               "version": "0.8.1"}},
    "components": [
        {"bom-ref": f"{name}=={version}", "name": name, "version": version, "type": "library",
         "purl": f"pkg:pypi/{name.lower()}@{version}"}
        for name, version in [("Jinja2", "3.1.6"), ("MarkupSafe", "3.0.4"), ("pip", "26.2.2"),
                              ("pyinstaller", "6.22.3"), ("altgraph", "0.17.5")]
    ],
    "dependencies": [
        {"ref": "Jinja2==3.1.6", "dependsOn": ["MarkupSafe==3.0.4"]},
        {"ref": "MarkupSafe==3.0.4"},
        {"ref": "pip==26.2.2"},
        {"ref": "pyinstaller==6.22.3", "dependsOn": ["altgraph==0.17.5"]},
        {"ref": "altgraph==0.17.5"},
        {"ref": "root-component", "dependsOn": ["Jinja2==3.1.6"]},
    ],
}  # fmt: skip


class TestSbom:
    def test_only_what_the_app_holds(self, tmp_path):
        pack = make_pack(tmp_path / "pack")
        bom = sbom.make(ENVIRONMENT, {"jinja2", "markupsafe", "pyinstaller"}, pack)
        names = [c["name"] for c in bom["components"]]
        assert names == ["Jinja2", "MarkupSafe", "pyinstaller", "python", "acme"]
        python = bom["components"][3]
        assert python["cpe"].startswith("cpe:2.3:a:python:python:")
        assert bom["components"][4] == {
            "type": "data",
            "bom-ref": "bundled-pack",
            "name": "acme",
            "version": "1.2.0",
            "description": "Pack bundled as vigie_pack/: Acme",
        }
        graph = {entry["ref"]: entry.get("dependsOn", []) for entry in bom["dependencies"]}
        assert graph["root-component"] == [
            "Jinja2==3.1.6", "bundled-pack", "pyinstaller==6.22.3", "python-runtime"
        ]  # fmt: skip
        assert graph["pyinstaller==6.22.3"] == []  # altgraph only builds the app
        assert "pip==26.2.2" not in graph
        assert sbom.problems(bom, ["jinja2", "python", "acme"]) == []
        assert ENVIRONMENT["components"][3].get("properties") is None  # the input is untouched

    def test_a_pack_without_a_version(self, tmp_path):
        manifest = {"pack_format": 1, "id": "acme", "name": "Acme", "questionnaires": [GENERIC]}
        pack = make_pack(tmp_path / "pack", manifest)
        component = sbom.pack_component(pack)
        assert re.fullmatch(r"sha256:[0-9a-f]{16}", component["version"])
        assert sbom.problems(sbom.make(ENVIRONMENT, {"jinja2"}, pack), ["acme"]) == []
        (pack / "notes.txt").write_text("not bundled", encoding="utf-8")
        assert sbom.pack_component(pack) == component  # the same files: the same version
        (pack / "questionnaires" / "generic.csv").write_text("id,control\nC1,x\n", encoding="utf-8")
        assert sbom.pack_component(pack)["version"] != component["version"]

    def test_bundled_distributions_from_the_collected_files(self, tmp_path):
        collected = tmp_path / "site" / "jinja2" / "__init__.py"
        files = {os.path.realpath(collected): "jinja2", "/elsewhere/pip.py": "pip"}
        assert sbom.bundled([str(collected), "/usr/lib/python3.13/os.py"], files) == {
            "jinja2",
            "pyinstaller",
        }

    def test_owners_of_the_installed_files(self):
        from importlib import metadata

        owners = sbom.owners(metadata.distributions())
        assert owners[os.path.realpath(yaml.__file__)] == "pyyaml"

    @pytest.mark.parametrize(
        ("change", "problem"),
        [
            ({"bomFormat": "SPDX"}, "bomFormat"),
            ({"specVersion": "1.2"}, "specVersion"),
            ({"serialNumber": None}, "serialNumber"),
            ({"metadata": {}}, "root component"),
            ({"components": []}, "no components"),
            ({"components": [{"name": "x", "bom-ref": "x"}]}, "no name, version"),
            ({"dependencies": [{"ref": "ghost"}]}, "unknown component: ghost"),
        ],
    )
    def test_problems(self, change, problem):
        bom = {**ENVIRONMENT, **change}
        assert any(problem in found for found in sbom.problems(bom))

    def test_missing_expected_component(self):
        assert sbom.problems(ENVIRONMENT, ["PyYAML"]) == ["missing components: pyyaml"]

    def test_check_command(self, tmp_path, capsys):
        good = tmp_path / "good.cdx.json"
        good.write_text(json.dumps(ENVIRONMENT), encoding="utf-8")
        assert sbom.main(["check", str(good), "--expect", "jinja2"]) == 0
        bad = tmp_path / "bad.cdx.json"
        bad.write_text("{", encoding="utf-8")
        assert sbom.main(["check", str(bad)]) == 1
        assert "not JSON" in capsys.readouterr().err

    def test_schema_validation(self, tmp_path):
        pytest.importorskip("cyclonedx.validation.json")
        bom = sbom.make(ENVIRONMENT, {"jinja2"})
        assert sbom.schema_problems(json.dumps(bom), "1.6") == []
        bom["components"][0]["type"] = "spaceship"
        assert sbom.schema_problems(json.dumps(bom), "1.6")


class TestSmokePack:
    def test_the_bundled_pack_matches(self, tmp_path):
        pack = make_pack(tmp_path / "artifact" / "acme")
        program = tmp_path / "dist" / "Vigie" / "Vigie.exe"
        bundled = make_pack(program.parent / "_internal" / "vigie_pack")
        smoke.check_pack(program, tmp_path / "artifact")
        (bundled / "questionnaires" / "generic.csv").write_text("changed", encoding="utf-8")
        with pytest.raises(smoke.Failed, match=r"differs.*generic.csv"):
            smoke.check_pack(program, pack)

    def test_macos_layout(self, tmp_path):
        pack = make_pack(tmp_path / "acme")
        program = tmp_path / "Vigie.app" / "Contents" / "MacOS" / "Vigie"
        make_pack(tmp_path / "Vigie.app" / "Contents" / "Resources" / "vigie_pack")
        smoke.check_pack(program, pack)

    def test_no_pack_in_the_app(self, tmp_path):
        pack = make_pack(tmp_path / "acme")
        with pytest.raises(smoke.Failed, match="no vigie_pack"):
            smoke.check_pack(tmp_path / "Vigie" / "Vigie.exe", pack)

    def test_only_the_files_the_manifest_names(self, tmp_path):
        pack = make_pack(tmp_path / "acme", files={"extra/left-out.dll": b"not a library"})
        program = tmp_path / "dist" / "Vigie" / "Vigie.exe"
        bundled = make_pack(program.parent / "_internal" / "vigie_pack")
        smoke.check_pack(program, pack)  # the file named by nothing is not expected
        (bundled / "extra").mkdir()
        (bundled / "extra" / "left-out.dll").write_bytes(b"not a library")
        with pytest.raises(smoke.Failed, match=r"differs.*left-out\.dll"):
            smoke.check_pack(program, pack)


@pytest.fixture(scope="module")
def workflows():
    folder = ROOT / ".github" / "workflows"
    return {path.name: path.read_text(encoding="utf-8") for path in folder.glob("*.yml")}


class TestWorkflows:
    """What OpenSSF Scorecard checks (Pinned-Dependencies, Token-Permissions), kept as is."""

    def test_actions_are_pinned_to_a_commit(self, workflows):
        for name, text in workflows.items():
            for line in re.findall(r"^\s*(?:- )?uses:\s*(\S.*)", text, flags=re.M):
                if line.startswith("./"):
                    continue
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}\s+#\s*v\d[\w.]*", line), (
                    name,
                    line,
                )

    def test_apps_jobs_have_permissions_and_timeouts(self, workflows):
        apps = yaml.safe_load(workflows["apps.yml"])
        assert apps["permissions"] == {"contents": "read"}
        for job_id, job in apps["jobs"].items():
            assert "permissions" in job, job_id
            if "uses" not in job:
                assert job["timeout-minutes"] <= 60, job_id

    def test_reusable_interface(self, workflows):
        apps = yaml.safe_load(workflows["apps.yml"])
        call = apps[True]["workflow_call"]  # PyYAML reads the key "on" as True
        assert set(call["inputs"]) == {
            "core-ref", "pack-artifact", "release", "test-signing", "windows-timestamp-url",
            "environment",
        }  # fmt: skip
        # The two jobs that sign run in the caller's environment, when it names one.
        for job_id in ("windows", "macos"):
            assert apps["jobs"][job_id]["environment"] == "${{ inputs.environment }}"
        assert all(not secret["required"] for secret in call["secrets"].values())
        assert "test-signing" in apps[True]["workflow_dispatch"]["inputs"]

    def test_nothing_of_the_pack_is_signed(self, workflows):
        # Windows signs what it lists, macOS what PyInstaller takes for a library: the pack holds
        # no program (packaging/build_support.py), and the jobs check it again.
        windows = step(workflows["apps.yml"], "windows", "List the files to sign")["run"]
        assert "vigie_pack" in windows
        assert ".StartsWith(" in windows
        macos = step(workflows["apps.yml"], "macos", "Check the bundle and its signature")["run"]
        assert "-path '*/vigie_pack/*'" in macos
        assert "Mach-O" in macos

    @pytest.mark.parametrize(
        ("job", "checked", "removed"),
        [
            ("windows", "Check the signatures", "Remove the signing key"),
            ("macos", "Check the bundle and its signature", "Remove the signing keychain"),
        ],
    )
    def test_the_signing_key_is_gone_before_the_app_runs(self, workflows, job, checked, removed):
        steps = yaml.safe_load(workflows["apps.yml"])["jobs"][job]["steps"]
        names = [s.get("name") for s in steps]
        position = names.index(removed)
        assert names[position - 1] == checked
        assert steps[position]["if"] == "always()"
        keys = re.compile(r"Import-PfxCertificate|security import")
        assert any(keys.search(s.get("run", "")) for s in steps[:position])
        assert not any(keys.search(s.get("run", "")) for s in steps[position + 1 :])
        # And again at the end, whatever happened.
        assert steps[-1]["if"] == "always()"
        assert steps[-1]["name"].startswith("Remove the signing")

    def test_no_quiet_grep_reads_a_pipe(self, workflows):
        # Under pipefail, grep -q can stop reading before the writer is done, and the writer's
        # broken pipe then fails the test it was for (shellcheck SC2337).
        for name, text in workflows.items():
            assert not re.search(r"\|\s*grep\s+-[A-Za-z]*[qmL]", text), name

    def test_the_macos_private_key_cannot_be_exported(self, workflows):
        script = step(workflows["apps.yml"], "macos", "Import the signing identity")["run"]
        imports = shell_commands(script, "security import")
        assert len(imports) == 1
        assert "-x" in imports[0] and option(imports[0], "-T") == "/usr/bin/codesign"

    def test_pages_publish_only_the_page_and_robots_txt(self, workflows, tmp_path):
        from vigie.web import build

        # GitHub Pages cannot send the headers of the header files: they would only be published.
        steps = yaml.safe_load(workflows["pages.yml"])["jobs"]["build"]["steps"]
        upload = next(s for s in steps if "upload-pages-artifact" in s.get("uses", ""))
        folder = upload["with"]["path"]
        script = step(workflows["pages.yml"], "build", "Build the page")["run"]
        copied = re.findall(rf"^cp (.+) {re.escape(folder)}/$", script, flags=re.M)
        names = {Path(source).name for line in copied for source in line.split()}
        assert names == {"index.html", "robots.txt"}
        assert names <= {path.name for path in build(tmp_path / "site").files}

    def test_signing_secrets_never_reach_a_shell_command_line(self, workflows):
        for line in workflows["apps.yml"].splitlines():
            if "secrets." in line:
                assert re.match(r"\s+[\w-]+: \$\{\{", line), line

    def test_requirements_are_hashed(self):
        for name in ("apps.txt", "sbom.txt"):
            lines = (ROOT / ".github" / "requirements" / name).read_text(encoding="utf-8")
            lines = lines.splitlines()
            pins = [n for n, line in enumerate(lines) if re.match(r"[a-z0-9][\w.-]*==", line)]
            assert pins, name
            for n in pins:
                assert lines[n + 1].strip().startswith("--hash=sha256:"), (name, lines[n])


# The macOS and Linux shells run the workflow scripts below; on Windows, "bash" is often the WSL
# launcher with no Linux inside.
needs_bash = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="the workflow scripts need bash on macOS or Linux",
)


def step(workflow: str, job: str, name: str) -> dict:
    found = yaml.safe_load(workflow)["jobs"][job]["steps"]
    return next(s for s in found if s.get("name") == name)


def run_step(
    script: str, env: dict[str, str], tmp_path: Path, cwd: Path | None = None, *, full=False
):
    """Run a step's script as the runner does (bash -eo pipefail), with its outputs: the exit
    code and the outputs, or with ``full`` the completed process and the outputs."""
    output = tmp_path / "github-output"
    output.write_text("", encoding="utf-8")
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        capture_output=True,
        text=True,
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output), **env},
        cwd=cwd,
        timeout=60,
        check=False,
    )
    lines = output.read_text(encoding="utf-8").splitlines()
    outputs = dict(line.split("=", 1) for line in lines if "=" in line)
    return (result if full else result.returncode), outputs


PLAN = {
    "GITHUB_SHA": "a" * 40,
    "GITHUB_EVENT_NAME": "push",
    "GITHUB_REF": "refs/tags/v1.0.0",
    "GITHUB_REF_TYPE": "tag",
    "GITHUB_REF_NAME": "v1.0.0",
    "JOB_WORKFLOW_SHA": "b" * 40,
    "CORE_REF": "",
    "PACK_ARTIFACT": "",
    "RELEASE": "false",
    "TEST_PACK": "false",
}


@needs_bash
class TestWhatToBuild:
    """The plan job of the apps workflow: its commit in this repository, Bouliw/vigie otherwise."""

    @pytest.fixture
    def plan(self, workflows, tmp_path):
        name = "Choose the source, the pack and whether to release"
        script = step(workflows["apps.yml"], "plan", name)["run"]
        return lambda **env: run_step(script, {**PLAN, **env}, tmp_path)

    def test_a_version_tag_of_this_repository(self, plan):
        code, out = plan(GITHUB_REPOSITORY="Bouliw/vigie", JOB_WORKFLOW_REPOSITORY="Bouliw/vigie")
        assert code == 0
        assert out["repository"] == "Bouliw/vigie"
        assert out["ref"] == "a" * 40
        assert (out["own-release"], out["release"]) == ("true", "true")

    def test_a_caller_whose_workflow_is_also_named_apps_yml(self, plan):
        code, out = plan(
            GITHUB_REPOSITORY="org/apps",
            GITHUB_WORKFLOW_REF="org/apps/.github/workflows/apps.yml@refs/tags/v1.0.0",
            WORKFLOW_REF="org/apps/.github/workflows/apps.yml@refs/tags/v1.0.0",
            JOB_WORKFLOW_REPOSITORY="Bouliw/vigie",
            RELEASE="true",
        )
        assert code == 0
        assert out["repository"] == "Bouliw/vigie"
        assert out["ref"] == "b" * 40  # the commit in the caller's uses:, not the caller's
        assert (out["own-release"], out["release"]) == ("false", "true")

    @pytest.mark.parametrize("trial", ["TEST_SIGNING", "TEST_PACK"])
    def test_a_release_is_never_a_trial_run(self, plan, trial):
        """A tag would attest and publish apps signed with a throwaway certificate, or built
        with the test pack."""
        code, out = plan(
            GITHUB_REPOSITORY="org/apps",
            JOB_WORKFLOW_REPOSITORY="Bouliw/vigie",
            RELEASE="true",
            **{trial: "true"},
        )
        assert (code, out) == (1, {})
        code, out = plan(
            GITHUB_REPOSITORY="org/apps", JOB_WORKFLOW_REPOSITORY="Bouliw/vigie", **{trial: "true"}
        )
        assert (code, out["release"]) == (0, "false")

    def test_core_ref(self, plan):
        code, out = plan(
            GITHUB_REPOSITORY="org/apps", JOB_WORKFLOW_REPOSITORY="Bouliw/vigie", CORE_REF="v0.9.0"
        )
        assert (code, out["ref"]) == (0, "v0.9.0")

    def test_no_job_context(self, plan):
        code, out = plan(GITHUB_REPOSITORY="Bouliw/vigie", JOB_WORKFLOW_REPOSITORY="")
        assert code == 1
        assert out == {}

    @pytest.mark.parametrize(
        ("ref", "accepted"),
        [
            ("refs/pull/7/head", False),
            ("refs/pull/7/merge", False),
            ("refs/remotes/origin/main", False),
            ("refs/heads/main", True),
            ("refs/tags/v0.9.0", True),
            ("main", True),
        ],
    )
    def test_a_pull_request_ref_is_refused(self, plan, ref, accepted):
        code, out = plan(
            GITHUB_REPOSITORY="org/apps", JOB_WORKFLOW_REPOSITORY="Bouliw/vigie", CORE_REF=ref
        )
        assert (code == 0) is accepted
        assert out.get("ref") == (ref if accepted else None)


needs_git = pytest.mark.skipif(
    sys.platform == "win32" or not all(shutil.which(t) for t in ("bash", "git")),
    reason="the workflow script needs bash and git on macOS or Linux",
)
REVIEWED = "Check that the code is reviewed code of Bouliw/vigie"


def git(folder: Path, *args: str) -> str:
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(folder.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    result = subprocess.run(
        ["git", "-C", str(folder), *args],
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
        check=True,
    )
    return result.stdout.strip()


@needs_git
class TestReviewedCode:
    """The check of the build jobs, after the checkout of Bouliw/vigie in a run that another
    repository calls: the code and the workflow file come from main or a version tag."""

    def test_both_build_jobs_check_before_anything_runs(self, workflows):
        apps = yaml.safe_load(workflows["apps.yml"])
        scripts = []
        for job in ("windows", "macos"):
            steps = apps["jobs"][job]["steps"]
            checkout = steps[0]
            assert checkout["uses"].startswith("actions/checkout@")
            assert checkout["with"]["fetch-depth"] == 0
            assert checkout["with"]["persist-credentials"] is False
            check = steps[1]
            assert check["name"] == REVIEWED
            assert check["if"] == "needs.plan.outputs.own-release != 'true'"
            assert check["shell"] == "bash"
            assert check["env"] == {"JOB_WORKFLOW_SHA": "${{ job.workflow_sha }}"}
            scripts.append(check["run"])
        assert scripts[0] == scripts[1]

    @pytest.fixture
    def repo(self, tmp_path):
        """Bouliw/vigie as the check sees it: main, a branch, a release tag off main, a tag
        that is no version, and a pull request's head that no branch holds."""
        origin = tmp_path / "origin"
        work = tmp_path / "work"
        git(tmp_path, "init", "-q", "-b", "main", str(work))
        commit = lambda name: (  # noqa: E731
            git(work, "commit", "-q", "--allow-empty", "-m", name),
            git(work, "rev-parse", "HEAD"),
        )[1]
        shas = {"m1": commit("m1"), "m2": commit("m2")}
        git(work, "checkout", "-q", "-b", "feature", shas["m1"])
        shas["f1"] = commit("f1")
        git(work, "tag", "latest")
        git(work, "checkout", "-q", "-b", "release", shas["m1"])
        shas["t1"] = commit("t1")
        git(work, "tag", "-a", "v0.9.0", "-m", "v0.9.0")
        git(work, "checkout", "-q", "--detach", shas["m2"])
        shas["p1"] = commit("p1")
        git(work, "update-ref", "refs/pull/1/head", shas["p1"])
        git(work, "branch", "-q", "-D", "release")
        git(tmp_path, "clone", "-q", "--bare", str(work), str(origin))
        git(work, "push", "-q", str(origin), "refs/pull/1/head:refs/pull/1/head")
        clone = tmp_path / "clone"
        git(tmp_path, "clone", "-q", "--no-tags", str(origin), str(clone))
        git(clone, "fetch", "-q", "origin", "refs/pull/1/head")
        return clone, shas

    @pytest.fixture
    def check(self, workflows, repo, tmp_path):
        clone, shas = repo
        script = step(workflows["apps.yml"], "windows", REVIEWED)["run"]

        def run(head: str, workflow: str):
            git(clone, "checkout", "-q", "--detach", shas.get(head, head))
            env = {"HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
            env["JOB_WORKFLOW_SHA"] = shas.get(workflow, workflow)
            return run_step(script, env, tmp_path, clone, full=True)[0]

        return run

    @pytest.mark.parametrize("head", ["m1", "m2", "t1"])
    def test_a_commit_of_main_or_a_version_tag(self, check, head):
        result = check(head, "m2")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "::notice title=Reviewed code::" in result.stdout

    @pytest.mark.parametrize("head", ["f1", "p1"])
    def test_a_branch_a_pull_request_or_a_tag_that_is_no_version(self, check, head):
        result = check(head, "m2")
        assert result.returncode == 1
        assert "is not on main and has no version tag: core-ref" in result.stdout

    @pytest.mark.parametrize("workflow", ["f1", "p1", "0" * 40, "", "main"])
    def test_a_workflow_file_from_anywhere_else(self, check, workflow):
        result = check("m2", workflow)
        assert result.returncode == 1
        assert "This workflow file comes from" in result.stdout

    def test_the_document_says_so(self):
        text = (ROOT / "docs" / "building-signed-apps.md").read_text(encoding="utf-8")
        section = text.split("## Reviewed code only", 1)[1].split("\n## ", 1)[0]
        for words in ("main", "v1.2.3", "refs/pull/", "fork", "uses:", "--is-ancestor"):
            assert words in section, words


APP_FILES = ("zip", "cdx.json")
PROVENANCE_FILES = (
    "zip.intoto.jsonl", "zip.sbom.intoto.jsonl", "zip.sigstore.json", "cdx.json.sigstore.json",
)  # fmt: skip


class TestTheFilesOfARelease:
    """The provenance and release jobs take the build jobs' uploads by their IDs, and check
    each file against the SHA-256 of the job that made it, before attesting or releasing."""

    def test_the_build_jobs_hand_over_their_upload_and_its_hashes(self, workflows):
        apps = yaml.safe_load(workflows["apps.yml"])
        scripts = set()
        for job, app in (("windows", "Vigie-windows"), ("macos", "Vigie-macos")):
            assert apps["jobs"][job]["outputs"] == {
                "artifact-id": "${{ steps.upload.outputs.artifact-id }}",
                "zip-sha256": "${{ steps.hashes.outputs.zip }}",
                "sbom-sha256": "${{ steps.hashes.outputs.sbom }}",
            }
            steps = apps["jobs"][job]["steps"]
            upload = next(n for n, s in enumerate(steps) if s.get("id") == "upload")
            hashes = steps[upload - 1]
            assert hashes["id"] == "hashes" and hashes["env"] == {"APP": app}
            assert steps[upload]["with"]["name"] == app
            assert steps[upload]["with"]["path"].split() == [f"{app}.{x}" for x in APP_FILES]
            scripts.add(hashes["run"])
        assert len(scripts) == 1

    @pytest.mark.parametrize(
        ("job", "ids"),
        [
            ("provenance", ["windows", "macos"]),
            ("release", ["windows", "macos", "provenance"]),
        ],
    )
    def test_the_downloads_are_by_id_and_checked_first(self, workflows, job, ids):
        steps = yaml.safe_load(workflows["apps.yml"])["jobs"][job]["steps"]
        downloads = [s for s in steps if "download-artifact" in s.get("uses", "")]
        assert len(downloads) == 1 and steps[0] is downloads[0]
        options = downloads[0]["with"]
        assert "name" not in options and options["merge-multiple"] is True
        assert options["artifact-ids"] == ",".join(
            f"${{{{ needs.{n}.outputs.artifact-id }}}}" for n in ids
        )
        assert steps[1]["name"] == "Check the apps against the hashes of the jobs that built them"
        if job == "release":
            assert steps[2]["name"].startswith("Check the attestations and the signatures")
        # Nothing is attested, signed or published before the checks.
        for later in steps[: 3 if job == "release" else 2]:
            assert "attest" not in later.get("uses", ""), later
            assert not re.search(r"\b(cosign|gh) ", later.get("run", "")), later
        apps = yaml.safe_load(workflows["apps.yml"])["jobs"]
        assert steps[1] == next(
            s for s in apps["provenance"]["steps"] if s.get("name") == steps[1]["name"]
        )


needs_sha256sum = pytest.mark.skipif(
    sys.platform == "win32" or not all(shutil.which(t) for t in ("bash", "sha256sum")),
    reason="the workflow scripts need bash and sha256sum",
)


@needs_sha256sum
class TestTheChecksOfARelease:
    @pytest.fixture
    def apps(self, tmp_path):
        folder = tmp_path / "apps"
        folder.mkdir()
        for app in ("Vigie-windows", "Vigie-macos"):
            for suffix in APP_FILES + PROVENANCE_FILES:
                (folder / f"{app}.{suffix}").write_bytes(f"{app}.{suffix}".encode() * 7)
        return folder

    def sha256(self, path: Path) -> str:
        import hashlib

        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_the_build_jobs_hash_what_they_upload(self, workflows, tmp_path, apps):
        script = step(workflows["apps.yml"], "macos", "Hash the zip and the SBOM")["run"]
        python = Path(sys.executable).parent
        env = {"APP": "Vigie-macos", "PATH": f"{python}{os.pathsep}{os.environ['PATH']}"}
        if not shutil.which("python", path=env["PATH"]):
            pytest.skip("no python command")
        code, out = run_step(script, env, tmp_path, apps)
        assert code == 0
        assert out == {
            "zip": self.sha256(apps / "Vigie-macos.zip"),
            "sbom": self.sha256(apps / "Vigie-macos.cdx.json"),
        }

    @pytest.fixture
    def check_apps(self, workflows, tmp_path, apps):
        name = "Check the apps against the hashes of the jobs that built them"
        script = step(workflows["apps.yml"], "provenance", name)["run"]
        hashes = {
            f"{system.upper()}_{kind}": self.sha256(apps / f"Vigie-{system}.{suffix}")
            for system in ("windows", "macos")
            for kind, suffix in (("ZIP", "zip"), ("SBOM", "cdx.json"))
        }
        return lambda **env: run_step(script, {**hashes, **env}, tmp_path, tmp_path, full=True)

    def test_the_files_the_build_jobs_uploaded(self, check_apps):
        result, _ = check_apps()
        assert result.returncode == 0, result.stdout + result.stderr

    def test_a_file_another_job_uploaded_over_them(self, check_apps, apps):
        (apps / "Vigie-macos.zip").write_bytes(b"other bytes")
        result, _ = check_apps()
        assert result.returncode == 1
        assert "::error::apps/Vigie-macos.zip is not the file its build job uploaded" in (
            result.stdout
        )

    @pytest.mark.parametrize("value", ["", "0" * 63, "G" * 64])
    def test_no_hash_from_the_build_job(self, check_apps, value):
        result, _ = check_apps(WINDOWS_SBOM=value)
        assert result.returncode == 1
        assert "::error::no SHA-256 of Vigie-windows.cdx.json" in result.stdout

    def test_a_missing_file(self, check_apps, apps):
        (apps / "Vigie-windows.cdx.json").unlink()
        assert check_apps()[0].returncode == 1

    def test_the_attestations_and_signatures_the_provenance_job_uploaded(
        self, workflows, tmp_path, apps
    ):
        made = step(workflows["apps.yml"], "provenance", "Hash the attestations and the signatures")
        env = {"RUNNER_TEMP": str(tmp_path)}
        code, out = run_step(made["run"], env, tmp_path, tmp_path)
        assert code == 0 and re.fullmatch(r"[0-9a-f]{64}", out["sha256"])
        name = "Check the attestations and the signatures against the hashes of the provenance job"
        script = step(workflows["apps.yml"], "release", name)["run"]
        assert run_step(script, {**env, "PROVENANCE": out["sha256"]}, tmp_path, tmp_path)[0] == 0
        assert run_step(script, {**env, "PROVENANCE": ""}, tmp_path, tmp_path)[0] == 1
        (apps / "Vigie-windows.zip.sigstore.json").write_bytes(b"another bundle")
        result = run_step(
            script, {**env, "PROVENANCE": out["sha256"]}, tmp_path, tmp_path, full=True
        )
        assert result[0].returncode == 1
        assert "are not the files the provenance job uploaded" in result[0].stdout
        (apps / "Vigie-windows.zip.sigstore.json").unlink()
        assert run_step(script, {**env, "PROVENANCE": out["sha256"]}, tmp_path, tmp_path)[0] == 1


def shell_commands(text: str, program: str) -> list[list[str]]:
    """The ``program`` commands of a document or a workflow's comments, continuations joined."""
    lines = [re.sub(r"^\s*#\s?", "", line) for line in text.splitlines()]
    joined = re.sub(r"\\\n\s*", " ", "\n".join(lines))
    return [shlex.split(line) for line in joined.splitlines() if line.strip().startswith(program)]


def option(command: list[str], name: str) -> str | None:
    return command[command.index(name) + 1] if name in command else None


DOCUMENTS = [
    "README.md",
    "docs/building-signed-apps.md",
    ".github/workflows/apps.yml",
    ".github/workflows/sign-releases.yml",
]
APPS = "https://github.com/Bouliw/vigie/.github/workflows/apps.yml@"
SIGNER = "https://github.com/Bouliw/vigie/.github/workflows/sign-releases.yml@"


class TestCheckingADownload:
    """The documented checks of a download: the workflow that signed it and the repository that ran
    it, since a repository that calls the workflow gets a certificate with the same workflow."""

    @pytest.mark.parametrize("document", DOCUMENTS)
    def test_cosign_checks_the_workflow_and_the_repository(self, document):
        text = (ROOT / document).read_text(encoding="utf-8")
        if document.endswith(".yml"):  # the header that documents the check, not the scripts
            text = "\n".join(line for line in text.splitlines() if line.startswith("#"))
        commands = shell_commands(text, "cosign verify-blob")
        assert commands
        caller = "building" in document
        for command in commands:
            exact = option(command, "--certificate-identity")
            if exact is not None:
                # The zips and SBOMs: apps.yml at the tag (or, for a caller, the commit it pins).
                wanted = "<commit-sha>" if caller else "refs/tags/vX.Y.Z"
                assert exact == APPS + wanted
            else:
                # Files signed after their upload: sign-releases.yml, on main or the release tag.
                identity = re.compile(option(command, "--certificate-identity-regexp"))
                assert identity.pattern.startswith(r"^https://github\.com/Bouliw/vigie/\.github/")
                for ref in ("refs/heads/main", "refs/tags/vX.Y.Z"):
                    assert identity.search(SIGNER + ref), ref
                for ref in ("refs/heads/main2", "refs/heads/dev", "refs/tags/latest"):
                    assert not identity.search(SIGNER + ref), ref
                assert not identity.search(APPS + "refs/tags/vX.Y.Z")
            repository = option(command, "--certificate-github-workflow-repository")
            assert repository == ("<org>/<repo>" if caller else "Bouliw/vigie")
            issuer = option(command, "--certificate-oidc-issuer")
            assert issuer == "https://token.actions.githubusercontent.com"

    def test_the_workflows_check_their_signatures_as_the_documents_say(self, workflows):
        """The provenance job checks each signature with the exact identity and the repository;
        sign-releases.yml checks a bundle already there with the repository too."""
        script = step(
            workflows["apps.yml"],
            "provenance",
            "Sign the zips and the SBOMs and keep the bundles next to them",
        )
        assert script["env"]["IDENTITY"] == "https://github.com/${{ job.workflow_ref }}"
        assert '--certificate-identity "$IDENTITY"' in script["run"]
        assert '--certificate-github-workflow-repository "$GITHUB_REPOSITORY"' in script["run"]
        sign = step(workflows["sign-releases.yml"], "sign", "Sign the release files")["run"]
        assert '--certificate-github-workflow-repository "$GH_REPO"' in sign

    @pytest.mark.parametrize("document", DOCUMENTS[:3])
    def test_attestations_name_the_workflow_that_built_the_zip(self, document):
        text = (ROOT / document).read_text(encoding="utf-8")
        if document.endswith(".yml"):
            text = "\n".join(line for line in text.splitlines() if line.startswith("#"))
        commands = shell_commands(text, "gh attestation verify")
        assert commands
        for command in commands:
            assert option(command, "--repo") in ("Bouliw/vigie", "<org>/<repo>")
            assert option(command, "--signer-workflow") == "Bouliw/vigie/.github/workflows/apps.yml"
