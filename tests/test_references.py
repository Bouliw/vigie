"""Citations of framework controls and the CTID mappings to ATT&CK (vigie.assess.references)."""

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

from vigie.assess.references import (
    CtidMappings,
    Reference,
    data_info,
    default_mappings,
    find_references,
    framework_key,
    resolve,
    techniques_for,
)
from vigie.attack import default_attack_data

ROOT = Path(__file__).parent.parent
DATA = ROOT / "src" / "vigie" / "assess" / "data"
SHIPPED = DATA / "ctid_mappings.json"
SHIPPED_COMMIT = "69c2e8e00661c965a757d59428b7cf2de5a74523"


def load_build_script():
    spec = importlib.util.spec_from_file_location(
        "build_ctid_mappings", ROOT / "tools" / "build_ctid_mappings.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up
    spec.loader.exec_module(module)
    return module


def cited(text, assume=None):
    return [(r.framework, r.control_id) for r in find_references(text, assume)]


# --- Finding citations ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("NIST 800-53 AC-2", [("nist_800_53", "AC-2")]),
        ("NIST SP 800-53 AC-2", [("nist_800_53", "AC-2")]),
        ("SP 800-53 Rev. 5 AC-2(1)", [("nist_800_53", "AC-2(1)")]),
        ("SP 800-53 Rev. 5 AC-2 (1)", [("nist_800_53", "AC-2(1)")]),
        ("800-53 rev5 SI-4", [("nist_800_53", "SI-4")]),
        ("NIST SP800-53r4 AC-02(01)", [("nist_800_53", "AC-2(1)")]),
        ("NIST ac-2.1 (OSCAL) is AC-2.1", [("nist_800_53", "AC-2(1)")]),
        ("Per NIST: AC\u20112 and SC\u20137", [("nist_800_53", "AC-2"), ("nist_800_53", "SC-7")]),
        ("contrôle AC-2 du NIST", [("nist_800_53", "AC-2")]),
        ("Référentiel NIST SP 800-53 révision 5, mesure IA-2(1)", [("nist_800_53", "IA-2(1)")]),
        (
            "SP 800-53: AC-2, AC-3/AC-6 and AC-2 again",
            [("nist_800_53", "AC-2"), ("nist_800_53", "AC-3"), ("nist_800_53", "AC-6")],
        ),
        ("CRI Profile PR.AA-01.01", [("cri_profile", "PR.AA-01.01")]),
        (
            "Profil CRI PR.AA-01.01 et DE.CM-01",
            [("cri_profile", "PR.AA-01.01"), ("cri_profile", "DE.CM-01")],
        ),
        ("Cyber Risk Institute profile, PR.AA-1.1", [("cri_profile", "PR.AA-01.01")]),
        ("FS Profile ID.AM-1", [("cri_profile", "ID.AM-01")]),
        ("PR.AA-01.01", [("cri_profile", "PR.AA-01.01")]),  # a full CRI statement id
        ("CIS Control 5.1", [("cis", "5.1")]),
        ("CIS-13.7", [("cis", "13.7")]),
        ("CIS Controls v8 Safeguard 13.7", [("cis", "13.7")]),
        ("CIS v8.1 4.1", [("cis", "4.1")]),
        ("CIS Control 5", [("cis", "5")]),
        ("CIS 5.1, 5.2 and 6.3", [("cis", "5.1"), ("cis", "5.2"), ("cis", "6.3")]),
        ("mesures CIS 5.1 et 5.2", [("cis", "5.1"), ("cis", "5.2")]),
        ("Safeguard 4.1 of the CIS Controls", [("cis", "4.1")]),
        ("CCM IAM-02", [("csa_ccm", "IAM-02")]),
        (
            "CSA Cloud Controls Matrix: A&A-01, I&S-3",
            [("csa_ccm", "A&A-01"), ("csa_ccm", "I&S-03")],
        ),
        (
            "NIST AC-2; CIS 5.1; CRI PR.AA-01.01; CCM IAM-02",
            [
                ("nist_800_53", "AC-2"),
                ("cis", "5.1"),
                ("cri_profile", "PR.AA-01.01"),
                ("csa_ccm", "IAM-02"),
            ],
        ),
    ],
)
def test_citations_found(text, expected):
    assert cited(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "AC-2",  # no framework named
        "AC-2 (1)",
        "SC-7 is reviewed yearly",
        "Ticket AC-2 closed",
        "NIST CSF PR.AC-1",  # a CSF id, not 800-53 AC-1, not a CRI statement
        "NIST CSF 2.0 PR.AA-01",
        "PR.AA-1.1",  # a CRI-like id not written in full, and no CRI named
        "un cri d'alarme, PR.AA-1",  # "cri" in French
        "NIST SP 800-171 3.1.1",
        "ISO 27001 A.9.2.1",
        "PCI DSS 8.3.1",
        "IAM-02",  # no CCM named
        "LOG-01 and IAM-02 of our internal catalog",
        "the 18 CIS Controls",
        "CIS 18 controls",
        "CIS Benchmark 1.1.1",
        "CIS Microsoft Windows Server Benchmark 18.9.4",
        "CIS 2023 review",
        "CIS v8.1",
        "Safeguard 4.1 of the plan",  # no CIS named
        "AC-2(1) and IA-2 in the access policy",
    ],
)
def test_no_false_positive(text):
    assert find_references(text) == []


def test_reference_text_and_position():
    text = "Accounts follow NIST SP 800-53 Rev. 5 AC-2 (1), and CIS Controls v8 Safeguard 5.3."
    nist, cis = find_references(text)
    assert nist == Reference("nist_800_53", "AC-2(1)", "AC-2 (1)", 38, 46, "rev5")
    assert cis.text == "CIS Controls v8 Safeguard 5.3"
    assert cis.cited_version == "v8"
    for reference in (nist, cis):
        assert text[reference.start : reference.end] == reference.text


@pytest.mark.parametrize(
    ("text", "version"),
    [
        ("NIST 800-53 AC-2", ""),
        ("NIST SP 800-53 Rev. 4 AC-2", "rev4"),
        ("NIST SP 800-53r5 AC-2", "rev5"),
        ("NIST SP 800-53 Révision 5 AC-2", "rev5"),
        ("FS Profile PR.DS-1.1", "fs-profile"),
        ("CRI Profile v1.2 PR.DS-1.1", "v1.2"),
        ("CRI Profile v2.1 PR.AA-01.01", "v2.1"),
        ("CIS Controls v7.1 4.1", "v7.1"),
        ("CSA CCM v3.0.1 IAM-02", "v3.0.1"),
        ("CCM 4.0 IAM-02", "v4.0"),
    ],
)
def test_cited_version(text, version):
    (reference,) = find_references(text)
    assert reference.cited_version == version


@pytest.mark.parametrize(
    ("text", "assume", "expected"),
    [
        ("ac-2, ac-3(4)", "nist", [("nist_800_53", "AC-2"), ("nist_800_53", "AC-3(4)")]),
        ("AC 2", "NIST SP 800-53 rev 5", [("nist_800_53", "AC-2")]),
        ("Reviewed at 5 pm", "nist_800_53", []),  # "at 5": lower case needs a dash
        ("5.1; 6.3, 13", "CIS Controls", [("cis", "5.1"), ("cis", "6.3"), ("cis", "13")]),
        ("CIS-5.1", "cis", [("cis", "5.1")]),
        ("v8.1, 2023", "cis", []),
        (
            "pr.aa-01.01, PR.AA-05",
            "CRI Profile",
            [("cri_profile", "PR.AA-01.01"), ("cri_profile", "PR.AA-05")],
        ),
        ("iam-02", "CSA CCM", [("csa_ccm", "IAM-02")]),
        ("IAM-02", "nist", []),  # another framework still needs its name
    ],
)
def test_assumed_framework(text, assume, expected):
    assert cited(text, assume) == expected


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("nist_800_53", "nist_800_53"),
        ("NIST SP 800-53 rev 5", "nist_800_53"),
        ("800-53", "nist_800_53"),
        ("CRI Profile", "cri_profile"),
        ("FS Profile", "cri_profile"),
        ("CIS Controls v8", "cis"),
        ("CSA CCM", "csa_ccm"),
        ("Cloud Controls Matrix", "csa_ccm"),
    ],
)
def test_framework_key(name, key):
    assert framework_key(name) == key


@pytest.mark.parametrize("name", ["ISO 27001", "NIST CSF", "NIST Cybersecurity Framework", "x"])
def test_framework_key_rejects_unknown(name):
    with pytest.raises(ValueError):
        framework_key(name)
    with pytest.raises(ValueError):
        find_references("AC-2", assume_framework=name)


# --- What the mappings say -----------------------------------------------------------------


def first(text):
    return find_references(text)[0]


def test_mapped_control():
    reference = first("CSA CCM IAM-02")
    resolution = resolve(reference)
    assert resolution.status == "mapped"
    assert resolution.control_name == "Strong Password Policy and Procedures"
    techniques = techniques_for(reference)
    assert techniques and {t.control_id for t in techniques} == {"IAM-02"}
    assert {t.mapping_type for t in techniques} == {"mitigates"}
    assert {t.framework for t in techniques} == {"csa_ccm"}
    assert (
        techniques[0].source
        == "CTID Mappings Explorer, CSA CCM v4.1 → ATT&CK v17.1, upgraded to 19.2"
    )
    assert techniques[0].note == ""


def test_sub_techniques_are_kept():
    ids = {t.technique_id for t in techniques_for(first("NIST SP 800-53 AC-2"))}
    assert {"T1078", "T1078.004", "T1003.001"} <= ids


def test_enhancement_falls_back_to_base_control():
    reference = first("SP 800-53 Rev. 5 AC-2(1)")
    resolution = resolve(reference)
    assert resolution.status == "base_control"
    assert resolution.control_id == "AC-2"
    assert resolution.control_name == "Account Management"
    assert "does not map AC-2(1)" in resolution.note
    techniques = techniques_for(reference)
    base = techniques_for(first("NIST AC-2"))
    assert [t.technique_id for t in techniques] == [t.technique_id for t in base]
    assert {t.control_id for t in techniques} == {"AC-2"}
    assert all("base control AC-2" in t.note for t in techniques)
    assert techniques[0].source == (
        "CTID Mappings Explorer, NIST SP 800-53 rev 5 → ATT&CK v16.1, upgraded to 19.2"
    )


def test_revoked_ids_of_the_source_are_upgraded():
    # ATT&CK v19 revoked Impair Defenses (T1562) and its sub-techniques; the NIST
    # mapping, made on ATT&CK 16.1, lists them for SI-4 System Monitoring.
    techniques = techniques_for(first("NIST SI-4"))
    by_id = {t.technique_id: t for t in techniques}
    assert "T1562.001" not in by_id
    assert "T1562.001" in by_id["T1685"].upgraded_from
    assert default_attack_data().technique("T1562.001").id == "T1685"


def test_rev4_citation_is_looked_up_in_rev5():
    resolution = resolve(first("NIST SP 800-53 Rev. 4 SC-7"))
    assert resolution.status == "mapped"
    assert "rev 4" in resolution.note
    assert all(t.note == resolution.note for t in resolution.techniques)


def test_cis_control_gathers_its_safeguards():
    resolution = resolve(first("CIS Control 5"))
    assert resolution.status == "aggregated"
    assert resolution.control_name == "Account Management"
    assert "Control 5" in resolution.note
    mapped = {t.control_id for t in resolution.techniques}
    assert mapped and all(c.startswith("5.") for c in mapped)
    assert "5.1" not in mapped  # Safeguard 5.1 is out of the scope of ATT&CK


def test_cri_subcategory_gathers_its_statements():
    resolution = resolve(first("CRI Profile PR.AA-01"))
    assert resolution.status == "aggregated"
    assert {t.control_id for t in resolution.techniques} == {"PR.AA-01.01", "PR.AA-01.02"}


def test_fs_profile_citation_goes_through_the_subcategory():
    resolution = resolve(first("FS Profile PR.DS-1.1"))
    assert resolution.status == "aggregated"
    assert resolution.control_id == "PR.DS-01"
    assert "FS Profile" in resolution.note and "check" in resolution.note


@pytest.mark.parametrize(
    ("text", "status"),
    [
        ("CIS Safeguard 1.1", "non_mappable"),
        ("CIS Control 1", "non_mappable"),
        ("CSA CCM GRC-01", "non_mappable"),
        ("NIST SP 800-53 AU-6", "not_mapped"),
        ("NIST SP 800-53 PE-3(1)", "not_mapped"),
        ("CRI Profile GV.OC-01", "not_mapped"),
        ("CIS Controls v7.1 4.1", "unsupported_version"),
        ("CSA CCM v3.0.1 IAM-02", "unsupported_version"),
    ],
)
def test_controls_without_techniques_say_why(text, status):
    reference = first(text)
    resolution = resolve(reference)
    assert resolution.status == status
    assert resolution.note
    assert resolution.techniques == ()
    assert techniques_for(reference) == []


def test_unknown_framework_key():
    assert resolve(Reference("iso_27001", "A.5.1", "A.5.1")).status == "not_mapped"


# --- The shipped data ----------------------------------------------------------------------


def test_data_is_loaded_once():
    assert default_mappings() is default_mappings()


def test_data_info_traces_the_source():
    info = data_info()
    assert info["source"]["repository"].endswith(
        "center-for-threat-informed-defense/mappings-explorer"
    )
    assert re.fullmatch(r"[0-9a-f]{40}", info["source"]["commit"])
    assert info["source"]["license"] == "Apache-2.0"
    assert info["attack_version"] == default_attack_data().version == "19.2"
    assert set(info["frameworks"]) == {"nist_800_53", "cri_profile", "cis", "csa_ccm"}
    versions = {key: (f["version"], f["attack_version"]) for key, f in info["frameworks"].items()}
    assert versions == {
        "nist_800_53": ("rev5", "16.1"),
        "cri_profile": ("v2.1", "16.1"),
        "cis": ("8.1.2", "19.1"),
        "csa_ccm": ("4.1", "17.1"),
    }
    for framework in info["frameworks"].values():
        assert framework["file"].startswith("mappings/") and framework["file"].endswith(
            f"_attack-{framework['attack_version']}-enterprise.json"
        )
        assert framework["stats"]["controls"] > 50
        assert framework["stats"]["links"] > 500
    info["source"]["commit"] = "changed"
    assert data_info()["source"]["commit"] != "changed"  # a copy


def test_every_technique_exists_in_the_bundled_attack_release():
    attack = default_attack_data()
    raw = json.loads(SHIPPED.read_text(encoding="utf-8"))
    revoked = json.loads(
        (ROOT / "src" / "vigie" / "attack" / "data" / "enterprise_attack.json").read_text(
            encoding="utf-8"
        )
    )["revoked"]
    count = 0
    for framework in raw["frameworks"].values():
        for control in framework["controls"].values():
            for link in control["techniques"]:
                technique = attack.technique(link[0])
                assert technique is not None and technique.id == link[0], link
                for old in link[2] if len(link) > 2 else ():
                    assert revoked[old] == link[0]
                count += 1
    assert count == sum(f["stats"]["links"] for f in raw["header"]["frameworks"].values())


def test_shipped_data_is_small_and_sorted():
    text = SHIPPED.read_text(encoding="utf-8")
    assert len(text.encode("utf-8")) < 2_000_000
    data = json.loads(text)
    assert load_build_script().dump(data) == text
    for framework in data["frameworks"].values():
        for control in framework["controls"].values():
            ids = [link[0] for link in control["techniques"]]
            assert len(ids) == len(set(ids))


def test_license_and_provenance_files_agree():
    commit = data_info()["source"]["commit"]
    assert commit == SHIPPED_COMMIT
    license_text = (DATA / "LICENSE-CTID.txt").read_text(encoding="utf-8")
    assert "Apache License" in license_text and "Version 2.0, January 2004" in license_text
    assert "© 2024 MITRE" in license_text
    for path in (
        DATA / "LICENSE-CTID.txt",
        DATA / "README-ctid.md",
        ROOT / "THIRD_PARTY_NOTICES.md",
    ):
        assert commit in path.read_text(encoding="utf-8"), path


# --- The build script ----------------------------------------------------------------------


TINY_ATTACK = {
    "attack_version": "99.0",
    "techniques": {"T0001": {}, "T0001.001": {}, "T0003": {}},
    "revoked": {"T0002": "T0001.001", "T0004": "T0001.001"},
}


def row(control, name, technique, kind="mitigates", status="complete"):
    return {
        "capability_id": control,
        "capability_description": name,
        "capability_group": None,
        "mapping_type": kind,
        "attack_object_id": technique,
        "attack_object_name": "x",
        "comments": "free text that is left out",
        "references": ["https://example.org"],
        "status": status,
    }


def write_mapping(root, folder, release, attack_version, rows, groups):
    name = f"{folder}-{release}"
    path = root / "mappings" / folder / f"attack-{attack_version}" / name / "enterprise"
    path.mkdir(parents=True)
    data = {
        "metadata": {
            "technology_domain": "enterprise",
            "attack_version": attack_version,
            "mapping_framework": folder,
            "mapping_framework_version": release,
            "creation_date": "01/01/2030",
            "last_update": "02/01/2030",
            "capability_groups": groups,
        },
        "mapping_objects": rows,
    }
    (path / f"{name}_attack-{attack_version}-enterprise.json").write_text(json.dumps(data))


@pytest.fixture
def tiny_clone(tmp_path):
    root = tmp_path / "mappings-explorer"
    account = "Account Management"
    write_mapping(
        root,
        "nist_800_53",
        "rev5",
        "16.1",
        [
            row("AC-02", account, "T0001"),
            row("AC-02", account, "T0001"),  # a duplicate row
            row("AC-02", account, "T0002"),  # revoked
            row("AC-02", account, "T0004"),  # revoked, same replacement
            row("SI-04", "System Monitoring", "T0003"),
            row("SI-04", "System Monitoring", "T0002"),  # revoked to an id SI-4 maps itself
            row("SI-04", "System Monitoring", "T0001.001"),
            row("SC-12", "Key Management", "T9999"),  # unknown: dropped
            row(None, None, "T0003", kind=None, status="non_mappable"),
        ],
        {"AC": "Access Control", "SI": "System and Information Integrity"},
    )
    # Older ATT&CK release and older framework release: not read.
    write_mapping(root, "nist_800_53", "rev5", "14.1", [row("AC-02", account, "T0003")], {})
    write_mapping(root, "nist_800_53", "rev4", "16.1", [row("AC-02", account, "T0003")], {})
    write_mapping(
        root,
        "cri_profile",
        "v2.1",
        "16.1",
        [row("PR.AA-01.01", "Identity", "T0001"), row("PR.AA-01.02", "Access", "T0003")],
        {"PR.AA": "Protect: Identity"},
    )
    write_mapping(
        root,
        "cis",
        "8.1.2",
        "19.1",
        [
            row(
                "CIS-5.1", "Inventory of Accounts", None, kind="non_mappable", status="non_mappable"
            ),
            row("CIS-5.2", "Use Unique Passwords", "T0001"),
        ],
        {"CIS-5": "Account Management"},
    )
    write_mapping(
        root,
        "csa_ccm",
        "4.1",
        "17.1",
        [
            row("IAM-02", "Strong Password Policy", "T0003"),
            row("GRC-01", "Governance", None, kind="non_mappable", status="non_mappable"),
        ],
        {"IAM": "Identity and Access Management"},
    )
    attack = tmp_path / "attack.json"
    attack.write_text(json.dumps(TINY_ATTACK))
    return root, attack


def build_tiny(tiny_clone, output, *extra):
    script = load_build_script()
    root, attack = tiny_clone
    args = [str(root), "--attack", str(attack), "--output", str(output), *extra]
    return script.main(args)


def test_build_script_upgrades_merges_and_drops(tiny_clone, tmp_path):
    output = tmp_path / "out" / "ctid.json"
    assert build_tiny(tiny_clone, output, "--commit", "abc123") == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    header, frameworks = data["header"], data["frameworks"]
    assert header["source"]["commit"] == "abc123"
    assert header["attack_version"] == "99.0"

    nist = frameworks["nist_800_53"]
    assert nist["groups"] == {"AC": "Access Control", "SI": "System and Information Integrity"}
    assert nist["controls"] == {
        "AC-2": {
            "name": "Account Management",
            "techniques": [["T0001", "mitigates"], ["T0001.001", "mitigates", ["T0002", "T0004"]]],
        },
        "SI-4": {
            "name": "System Monitoring",
            "techniques": [["T0001.001", "mitigates"], ["T0003", "mitigates"]],
        },
        "SC-12": {"name": "Key Management", "techniques": []},
    }
    summary = header["frameworks"]["nist_800_53"]
    assert summary["file"] == (
        "mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/"
        "nist_800_53-rev5_attack-16.1-enterprise.json"
    )
    assert (summary["version"], summary["attack_version"]) == ("rev5", "16.1")
    assert summary["upgraded"] == {"T0002": "T0001.001", "T0004": "T0001.001"}
    assert summary["dropped"] == ["T9999"]
    assert summary["stats"] == {
        "source_links": 8,
        "upgraded_links": 3,
        "dropped_links": 1,
        "merged_links": 3,
        "links": 4,
        "techniques": 3,
        "controls": 3,
        "controls_mapped": 2,
        "controls_non_mappable": 0,
        "upgraded_ids": 2,
        "dropped_ids": 1,
    }
    assert "free text" not in output.read_text(encoding="utf-8")

    assert frameworks["cri_profile"]["groups"] == {"PR.AA": "Protect: Identity"}
    assert set(frameworks["cri_profile"]["controls"]) == {"PR.AA-01.01", "PR.AA-01.02"}
    assert frameworks["cis"]["groups"] == {"5": "Account Management"}
    assert frameworks["cis"]["controls"]["5.1"] == {
        "name": "Inventory of Accounts",
        "non_mappable": True,
        "techniques": [],
    }
    assert frameworks["csa_ccm"]["controls"]["GRC-01"]["non_mappable"] is True

    # The runtime reads the result as it reads the shipped extract.
    mappings = CtidMappings.load(output)
    reference = find_references("NIST AC-2(3)")[0]
    resolution = mappings.resolve(reference)
    assert resolution.status == "base_control"
    upgraded = [t for t in resolution.techniques if t.upgraded_from]
    assert [(t.technique_id, t.upgraded_from) for t in upgraded] == [
        ("T0001.001", ("T0002", "T0004"))
    ]
    assert upgraded[0].source == (
        "CTID Mappings Explorer, NIST SP 800-53 rev 5 → ATT&CK v16.1, upgraded to 99.0"
    )
    # A control whose only technique was dropped has nothing left, and is not called out of scope.
    assert mappings.resolve(find_references("NIST SC-12")[0]).status == "not_mapped"
    assert mappings.resolve(find_references("CIS 5")[0]).status == "aggregated"
    assert mappings.info()["frameworks"]["cis"]["stats"]["controls_non_mappable"] == 1


def test_build_script_is_deterministic(tiny_clone, tmp_path):
    first_output, second_output = tmp_path / "a.json", tmp_path / "b.json"
    assert build_tiny(tiny_clone, first_output, "--commit", "abc") == 0
    assert build_tiny(tiny_clone, second_output, "--commit", "abc") == 0
    assert first_output.read_bytes() == second_output.read_bytes()


def test_build_script_needs_a_commit(tiny_clone, tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    output = tmp_path / "out.json"
    assert build_tiny(tiny_clone, output) == 1  # not a git checkout, no --commit
    assert not output.exists()


def test_build_script_rejects_an_unexpected_control_id(tiny_clone, tmp_path):
    root, _ = tiny_clone
    path = next((root / "mappings" / "csa_ccm").rglob("*.json"))
    data = json.loads(path.read_text())
    data["mapping_objects"].append(row("Identity 2", "x", "T0001"))
    path.write_text(json.dumps(data))
    assert build_tiny(tiny_clone, tmp_path / "out.json", "--commit", "abc") == 1


def ctid_clone():
    candidates = (
        [os.environ.get("VIGIE_CTID_SOURCE")] if os.environ.get("VIGIE_CTID_SOURCE") else []
    )
    candidates += [
        ROOT.parent / "mappings-explorer",
        ROOT.parent / "ctid-src" / "mappings-explorer",
    ]
    for candidate in candidates:
        if (Path(candidate) / "mappings" / "nist_800_53").is_dir():
            return Path(candidate)
    return None


@pytest.mark.skipif(
    ctid_clone() is None,
    reason="needs a clone of the Mappings Explorer repository (set VIGIE_CTID_SOURCE)",
)
def test_build_from_the_real_source_is_deterministic(tmp_path):
    script = load_build_script()
    clone = ctid_clone()
    outputs = [tmp_path / "first.json", tmp_path / "second.json"]
    for output in outputs:
        assert script.main([str(clone), "--output", str(output), "--commit", "pinned"]) == 0
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    try:
        commit = script.source_commit(clone)
    except script.BuildError:
        return
    if commit == SHIPPED_COMMIT:  # the shipped extract is what the script makes of this commit
        rebuilt = json.loads(outputs[0].read_text(encoding="utf-8"))
        rebuilt["header"]["source"]["commit"] = commit
        assert script.dump(rebuilt) == SHIPPED.read_text(encoding="utf-8")
