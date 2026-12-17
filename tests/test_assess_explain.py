"""Explanations, statuses, links and their review, convictions and the trace of `vigie assess`."""

import json
import shutil
import subprocess
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from vigie.assess import questionnaire as q
from vigie.assess.convictions import ConvictionError, default, parse
from vigie.assess.convictions import apply as apply_convictions
from vigie.assess.engine import assess, compare, status_of
from vigie.assess.explain import explain, explain_stage
from vigie.assess.knowledge import ProfileError, default_knowledge
from vigie.assess.links import (
    LinkRecord,
    LinksError,
    accuracy,
    add_automatic,
    apply,
    library,
    library_csv,
    read_links,
    reference_links,
    resolve_named,
    settle,
)
from vigie.assess.offense import ai_offense
from vigie.assess.questionnaire import Control, Link, Questionnaire
from vigie.assess.render import render_html, render_json, render_markdown, to_dict, trace_of
from vigie.assess.suggest import map_questionnaire
from vigie.cli import main

KB = default_knowledge()


def _q(*controls: Control, scale: int = 5) -> Questionnaire:
    return Questionnaire(list(controls), scale=scale, title="test")


def _t(result, technique_id, framework="attack"):
    for fw in result.frameworks:
        if fw.framework.key != framework:
            continue
        for stage in fw.stages:
            for t in stage.techniques:
                if t.technique.id == technique_id:
                    return t
    raise KeyError(technique_id)


def _fw(result, key="attack"):
    return next(f for f in result.frameworks if f.framework.key == key)


# --- Statuses: no prevention possible, no control in place, not assessed -----------------


def test_the_three_cases_without_a_level_are_told_apart():
    result = assess(_q(Control("mfa", "MFA", mitigations=("M1032",), maturity=None)))
    assert _t(result, "T1078").status == "unassessed"  # its control is not rated
    assert _t(result, "T1566").status == "uncovered"  # no control implements its mitigations
    assert _t(result, "T1589").status == "unpreventable"  # MITRE lists no preventive one
    assert status_of(None, 5, mapped=False) == "uncovered"
    assert status_of(None, 5) == "unassessed"


def test_a_path_is_never_blocked_past_a_technique_without_control():
    result = assess(_q(Control("mfa", "MFA", mitigations=("M1032",), maturity=5)))
    attack = _fw(result)
    assert attack.blocked_at is None
    initial = next(s for s in attack.path if s.stage.shortname == "initial-access")
    assert initial.step.status in ("uncovered", "unassessed")


def test_a_stage_says_what_the_controls_hinder_there():
    result = assess(_q(Control("sen", "Awareness", mitigations=("M1017",), maturity=4)))
    recon = next(s for s in _fw(result).path if s.stage.shortname == "reconnaissance")
    assert recon.step.status == "unpreventable"
    assert "T1598" in [t.technique.id for t in recon.countered]


# --- The chain behind a status -----------------------------------------------------------


def test_the_explanation_walks_from_the_questionnaire_to_the_status():
    awareness = Control(
        "AWR.01",
        "Awareness plan",
        question="Is there an awareness plan?",
        rating="Managed",
        maturity=4,
        comments=(("Findings", "Yearly plan, approved"),),
        location="Consolidated, row 12",
        links=(Link("M1017", "wording", "proposed", 0.6, "likely from the words: awareness"),),
    )
    both = next(
        t.id
        for t in KB.frameworks[0].techniques
        if "M1017" in t.mitigations and "M1032" in t.mitigations
    )
    mfa = Control("PRO.07", "MFA", maturity=2, mitigations=("M1032",))
    result = assess(_q(awareness, mfa), rule="weakest")
    why = explain(result, _t(result, "T1598"))
    assert why["status"] == "hindered" and why["rule"] == "weakest"
    m1017 = next(m for m in why["mitigations"] if m["id"] == "M1017")
    assert m1017["level"] == 4 and m1017["url"].startswith("https://attack.mitre.org/")
    control = m1017["controls"][0]
    assert control["question"] == "Is there an awareness plan?"
    assert control["rating"] == "Managed" and control["comments"] == [
        ["Findings", "Yearly plan, approved"]
    ]
    assert control["link"]["source"] == "wording" and control["link"]["status"] == "proposed"
    assert why["computation"].startswith("min(4) = 4 on 0-5")
    shared = explain(result, _t(result, both))
    assert shared["computation"].startswith("min(4, 2) = 2")


def test_an_unpreventable_step_explains_that_only_detection_counts():
    result = assess(_q(Control("sen", "Awareness", mitigations=("M1017",), maturity=4)))
    recon = next(s for s in _fw(result).path if s.stage.shortname == "reconnaissance")
    why = explain_stage(result, recon)
    assert why["step"]["status"] == "unpreventable"
    assert "only detection counts" in why["step"]["computation"]
    assert any(t["id"] == "T1598" for t in why["countered"])
    data = to_dict(result)
    assert (
        data["frameworks"][0]["path"][0]["why"]["step"]["technique"]["id"]
        == recon.step.technique.id
    )


# --- Links: who made them, their review ---------------------------------------------------


def test_a_control_built_from_ids_gets_links_and_rejected_links_do_not_count():
    control = Control("a", "MFA", mitigations=("M1032",), techniques=("T1078",))
    assert [link.target for link in control.links] == ["M1032", "T1078"]
    assert control.links[0].source == "questionnaire" and control.links[0].status == "validated"
    rejected = control.with_links([Link("M1032", status="rejected"), Link("M1017")])
    assert rejected.mitigations == ("M1017",) and rejected.techniques == ()


def test_people_come_first_and_automatic_links_stand_aside():
    expert = Control("a", "Awareness and MFA training", mitigations=("M1017",), maturity=3)
    plain = Control("b", "Multi-factor authentication everywhere", maturity=2)
    mapped, _ = map_questionnaire(_q(expert, plain), set(KB.mitigations))
    a, b = mapped.controls
    assert all(link.source != "wording" for link in a.links)
    assert a.mitigations == ("M1017",)
    assert any(link.source == "wording" for link in b.links)
    assert "M1032" in b.mitigations


def test_links_files_add_expert_links_and_review_proposals(tmp_path):
    proposed = Link("M1032", "wording", "proposed", 0.6, "likely from the words: mfa")
    control = Control("C1", "Strong authentication", maturity=4, links=(proposed,))
    other = Control("C2", "Backups", maturity=2)
    table = tmp_path / "review.csv"
    table.write_text(
        "Contrôle;Intitulé;Mesure MITRE;Décision;Commentaire\n"
        "C1;Strong authentication;M1032;Rejeté;wrong family\n"
        ";Backups;Data Backup;Validé;\n"
        "C9;;M1017;;\n"
        "C1;;T9999;;\n",
        encoding="utf-8",
    )
    records = read_links(table)
    assert [r.status for r in records][:2] == ["rejected", "validated"]
    applied_q, report = apply(_q(control, other), records, KB)
    c1, c2 = applied_q.controls
    assert c1.mitigations == () and c1.link("M1032").status == "rejected"
    assert "wrong family" in c1.link("M1032").basis
    assert c2.mitigations == ("M1053",) and c2.link("M1053").source == "expert"
    assert report.unmatched == ["C9"] and report.unknown == ["T9999"]


def test_a_library_round_trips(tmp_path):
    control = Control(
        "C1",
        "MFA",
        maturity=4,
        links=(
            Link("M1032", "wording", "validated", 0.6, "likely"),
            Link("M1017", "wording", "rejected", 0.35, "possible"),
        ),
    )
    lib = library(_q(control), generated_by="Vigie test")
    path = tmp_path / "library.json"
    path.write_text(json.dumps(lib), encoding="utf-8")
    fresh = Control(
        "C1",
        "MFA",
        maturity=4,
        links=(
            Link("M1032", "wording", "proposed", 0.6),
            Link("M1017", "wording", "proposed", 0.35),
        ),
    )
    reviewed, _ = apply(_q(fresh), read_links(path), KB)
    assert reviewed.controls[0].mitigations == ("M1032",)
    assert reviewed.controls[0].link("M1032").status == "validated"
    assert library_csv(_q(control)).splitlines()[0].startswith("control,title,target,status")


def test_a_review_workbook_is_read_from_its_own_header_row(tmp_path):
    rows = [
        ["Liens proposés"],
        ["un lien par ligne"],
        [],
        [],
        [],
        ["Contrôle", "Mesure MITRE", "Décision", "Autre mesure MITRE à ajouter", "Commentaire"],
        ["C1", "M1032", "Validé", "", ""],
        ["C2", "M1017", "Rejeté", "M1053; Data Backup", "backups, not training"],
    ]
    path = tmp_path / "review.xlsx"
    _workbook(path, [("Lisez-moi", [["Read me"]]), ("1 - Liens", rows)])
    records = read_links(path)
    pairs = [(r.control, r.target, r.status) for r in records]
    assert ("C1", "M1032", "validated") in pairs
    assert ("C2", "M1017", "rejected") in pairs
    assert ("C2", "M1053", "validated") in pairs and ("C2", "Data Backup", "validated") in pairs


def test_a_links_file_needs_a_control_and_a_target(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("foo,bar\n1,2\n", encoding="utf-8")
    with pytest.raises(LinksError):
        read_links(bad)


def test_csv_cells_that_a_spreadsheet_would_run_are_neutralized():
    control = Control("=HYPERLINK(1)", "+cmd", maturity=1, mitigations=("M1032",))
    lines = library_csv(_q(control)).splitlines()
    assert lines[1].startswith("'=HYPERLINK(1),'+cmd")


def test_techniques_named_in_words_are_resolved():
    control = Control(
        "C1", "Training", maturity=3, named=("Phishing for Information", "No Such Thing")
    )
    resolved = resolve_named(_q(control), KB)
    assert resolved.controls[0].techniques == ("T1598",)
    assert any("No Such Thing" in w for w in resolved.warnings)


def test_accuracy_counts_the_review_and_the_agreement_with_people():
    reviewed = Control(
        "C1",
        "MFA",
        maturity=4,
        links=(
            Link("M1032", "wording", "validated", 0.6),
            Link("M1017", "wording", "rejected", 0.35),
            Link("M1026", "wording", "proposed", 0.35),
        ),
    )
    expert = Control(
        "C2",
        "Accounts",
        maturity=4,
        links=(Link("T1078", "expert", "validated", 0.95),),
        standby=(Link("M1032", "wording", "proposed", 0.6),),
    )
    result = accuracy(_q(reviewed, expert), KB)
    wording = next(s for s in result.sources if s.source == "wording")
    assert (wording.proposed, wording.reviewed, wording.kept) == (4, 2, 1)
    assert wording.precision == 0.5
    assert result.agreement.controls == 1 and result.agreement.recall == 1.0


def test_controls_citing_a_framework_control_get_its_official_mapping():
    cites = Control("C1", "Accounts are reviewed (NIST SP 800-53 AC-2)", maturity=4)
    mapped = add_automatic(_q(cites), reference_links(_q(cites)))
    links = mapped.controls[0].links
    assert links and all(link.source == "reference" and link.status == "proposed" for link in links)
    assert "official mapping" in links[0].basis and "CTID" in links[0].ref
    expert = Control("C2", "Accounts (NIST SP 800-53 AC-2)", maturity=4, mitigations=("M1026",))
    settled = settle(add_automatic(_q(expert), reference_links(_q(expert))))
    assert settled.controls[0].mitigations == ("M1026",) and settled.controls[0].techniques == ()
    assert settled.controls[0].standby


# --- Expert convictions -------------------------------------------------------------------


def test_the_shipped_convictions_mark_what_mitre_does_not_say():
    convictions = default()
    assert convictions.items and convictions.version
    knowledge = apply_convictions(KB, convictions)
    identity = knowledge.technique("T1589")
    assert identity.extra == ("M1017",) and identity.preventable
    awareness = _q(Control("sen", "Awareness", mitigations=("M1017",), maturity=4))
    without = assess(awareness)
    with_convictions = assess(awareness, knowledge, convictions=convictions)
    assert _t(without, "T1589").status == "unpreventable"
    assert _t(with_convictions, "T1589").status == "hindered"
    why = explain(with_convictions, _t(with_convictions, "T1589"))
    assert why["mitigations"][0]["source"] == "conviction"
    assert why["mitigations"][0]["conviction"]["id"] == "VC-001"
    assert why["mitre_preventable"] is False


def test_bad_convictions_are_refused():
    with pytest.raises(ConvictionError):
        parse(b'{"convictions": [{"id": "X", "mitigation": "M1017", "techniques": ["T1589"]}]}')
    unknown = parse(
        b'{"convictions": [{"id": "X", "mitigation": "M9999", "techniques": ["T1589"],'
        b' "rationale": "because"}]}'
    )
    with pytest.raises(ConvictionError):
        apply_convictions(KB, unknown)
    off = parse(
        b'{"convictions": [{"id": "X", "mitigation": "M1017", "techniques": ["T1589"],'
        b' "rationale": "because", "enabled": false}]}'
    )
    assert apply_convictions(KB, off).technique("T1589").extra == ()


# --- Trace and reproducibility ------------------------------------------------------------


def test_the_same_inputs_give_the_same_fingerprint():
    def run(level):
        return trace_of(assess(_q(Control("a", "MFA", mitigations=("M1032",), maturity=level))))

    assert run(3)["fingerprint"] == run(3)["fingerprint"]
    assert run(3)["fingerprint"] != run(4)["fingerprint"]


def test_reports_are_byte_identical_with_source_date_epoch(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1765800000")
    answers = tmp_path / "answers.csv"
    answers.write_text("id,control,mitre,maturity\nC1,MFA,M1032,3\nC2,Backups,M1053,2\n", "utf-8")
    outputs = []
    for name in ("one", "two"):
        out = tmp_path / name
        args = ["assess", str(answers), "-o", str(out), "--no-open", "--format", "html,md,json"]
        assert main(args) == 0
        outputs.append({p.name: p.read_bytes() for p in out.iterdir()})
    assert outputs[0] == outputs[1]
    md = outputs[0]["assessment.md"].decode("utf-8")
    assert "## Trace" in md and "answers.csv, SHA-256" in md and "Results fingerprint" in md
    assert "2025-12-15" in md


def test_the_cli_applies_links_and_convictions_and_traces_them(tmp_path):
    answers = tmp_path / "answers.csv"
    answers.write_text(
        "id,control,maturity\n"
        "C1,Programme de sensibilisation des collaborateurs,4\nC2,Pare-feu,2\n",
        "utf-8",
    )
    links = tmp_path / "expert.csv"
    links.write_text("control,target,status\nC2,M1037,validated\n", "utf-8")
    out = tmp_path / "out"
    args = [
        "assess",
        str(answers),
        "--map",
        "--links",
        str(links),
        "--convictions",
        "default",
        "-o",
        str(out),
        "--no-open",
        "--format",
        "json",
    ]
    assert main(args) == 0
    data = json.loads((out / "assessment.json").read_text("utf-8"))
    roles = [item["role"] for item in data["trace"]["inputs"]]
    assert roles == ["questionnaire", "links"]
    assert data["trace"]["convictions"]["version"] == default().version
    assert data["convictions"]["items"][0]["id"] == "VC-001"
    lib = json.loads((out / "mapping-library.json").read_text("utf-8"))
    sources = {(row["control"], row["source"]) for row in lib["links"]}
    assert ("C2", "expert") in sources and ("C1", "wording") in sources


# --- Fixes from the audit -----------------------------------------------------------------


def test_the_auditor_notes_column_is_not_taken_for_the_maturity():
    rows = [
        [
            "Réf",
            "Point de contrôle",
            "Mesures MITRE",
            "Note de l'auditeur",
            "Maturité actuelle (0-5)",
        ],
        ["C1", "MFA", "M1032", "seen in the audit", "4"],
    ]
    control = q.from_rows(rows).controls[0]
    assert control.maturity == 4 and control.notes == "seen in the audit"


def test_technique_ids_are_read_from_any_mitre_column():
    rows = [["Control", "MITRE ATT&CK", "Maturity"], ["MFA", "T1078, T1110 and M1032", "4"]]
    control = q.from_rows(rows).controls[0]
    assert control.techniques == ("T1078", "T1110") and control.mitigations == ("M1032",)


def test_fractions_are_read_on_their_own_scale():
    rows = [
        ["Control", "Mitigations", "Maturity"],
        ["MFA", "M1032", "4/10"],
        ["EDR", "M1049", "8/10"],
    ]
    questionnaire = q.from_rows(rows)
    assert [c.maturity for c in questionnaire.controls] == [2, 4]


def test_ratings_in_words_reach_the_hindered_band_on_any_scale():
    rows = [["Control", "Mitigations", "Maturity"], ["MFA", "M1032", "Maîtrisée"]]
    questionnaire = q.from_rows(rows, scale=3)
    assert _t(assess(questionnaire), "T1078").status == "hindered"


def test_an_unrated_control_does_not_make_an_unpreventable_technique_assessable():
    result = assess(_q(Control("x", "OSINT watch", techniques=("T1589",), maturity=None)))
    assert _t(result, "T1589").status == "unpreventable"


def test_a_sub_technique_mitigation_does_not_hinder_the_whole_technique():
    result = assess(_q(Control("patch", "Patching", mitigations=("M1051",), maturity=5)))
    assert _t(result, "T1110").status != "hindered"


def test_threat_intelligence_is_not_a_counter_measure():
    assert all("M1019" not in t.mitigations for f in KB.frameworks for t in f.techniques)
    assert all("AML.M0042" not in t.mitigations for f in KB.frameworks for t in f.techniques)


def test_real_atlas_ids_are_not_unknown_with_the_ai_offense_profile():
    control = Control("x", "Prompt filtering", techniques=("AML.T0051",), maturity=3)
    assert assess(_q(control), ai_offense(KB)).unknown_ids == []


def test_the_comparison_reports_techniques_that_gained_or_lost_a_level():
    before = assess(_q(Control("mfa", "MFA", mitigations=("M1032",), maturity=4)))
    after = assess(_q(Control("mfa", "MFA", mitigations=("M1032",), maturity=None)))
    change = compare(_fw(before), _fw(after))
    assert "T1078" in change.no_longer_assessed and not change.worsened
    assert "T1078" in compare(_fw(after), _fw(before)).newly_assessed


def test_an_empty_sector_is_refused():
    with pytest.raises(ProfileError):
        KB.profile("   ")


def test_questionnaire_text_is_escaped_in_markdown():
    control = Control(
        "C1", "MFA | VPN <img src=x onerror=alert(1)>", mitigations=("M1032",), maturity=1
    )
    text = render_markdown(assess(_q(control)))
    assert "MFA \\| VPN \\<img" in text and " <img" not in text


def test_the_json_carries_statuses_trace_and_accuracy():
    data = json.loads(
        render_json(assess(_q(Control("a", "MFA", mitigations=("M1032",), maturity=3))))
    )
    assert set(data["statuses"]) == {
        "facilitated",
        "unpreventable",
        "partial",
        "hindered",
        "uncovered",
        "unassessed",
    }
    assert data["trace"]["attack"] and len(data["trace"]["fingerprint"]) == 64
    assert data["accuracy"]["sources"][0]["source"] == "reference"


# --- The page computes the same thing -----------------------------------------------------

NODE = shutil.which("node")
HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const extra = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const script = html.split(/<script id="vigie-page">\\r?\\n/).pop().split("</script>")[0];
const window = { __vigieAssessTest: function (api) {
  const r = api.compute(api.state.controls);
  const out = { frameworks: r.frameworks.map(f => ({
    key: f.fw.key,
    countered: f.stages.map(s => s.countered.map(e => e.t.id)),
    why: f.path.map(s => {
      if (!s.step) { return null; }
      const x = api.explain(s.step, api.state.controls);
      const ms = x.mitigations.map(m => [m.id, m.level, m.controls.map(c => c.control.id)]);
      return { status: s.step.status, mitigations: ms };
    })
  })) };
  const rows = api.fromRows(extra.rows);
  out.rows = rows.controls.map(c => ({ id: c.id, maturity: c.maturity, mitigations: c.mitigations,
    techniques: c.techniques, question: c.question, comments: c.comments, location: c.location }));
  out.context = r.frameworks.map(f => f.evaluated.map(e => {
    const x = api.explain(e, api.state.controls);
    return x.context.length ? [e.t.id, x.context.map(c => c.control.id)] : null;
  }).filter(Boolean));
  out.accuracy = api.accuracyOf(api.state.controls);
  const report = api.applyLibrary(extra.library, api.state.controls);
  out.applied = { report: report, mitigations: api.state.controls.map(c => [c.id, c.mitigations]) };
  process.stdout.write(JSON.stringify(out));
} };
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_the_page_explains_imports_and_reviews_like_python(tmp_path):
    controls = [
        Control(
            "AWR.01",
            "Awareness plan",
            maturity=4,
            links=(Link("M1017", "wording", "validated", 0.6, "likely"),),
            standby=(),
        ),
        Control("PRO.07", "MFA", maturity=2, links=(Link("M1032", "wording", "proposed", 0.6),)),
        Control("NET.01", "Segmentation", maturity=3, mitigations=("M1030",)),
        Control(
            "AWR.02",
            "Phishing drills",
            maturity=4,
            links=(Link("T1598", "expert", "validated", 0.95, role="context"),),
        ),
        Control(
            "WRD.01",
            "Multi-factor authentication and awareness",
            maturity=3,
            links=(
                Link("M1032", "wording", "proposed", 0.6),
                Link("M1017", "wording", "proposed", 0.35),
            ),
        ),
    ]
    result = assess(_q(*controls), rule="weakest")
    page = tmp_path / "page.html"
    page.write_text(render_html(result), encoding="utf-8", newline="\n")
    rows = [
        [
            "Réf",
            "Point de contrôle",
            "Question de contrôle",
            "MITRE ATT&CK",
            "Note de l'auditeur",
            "Maturité actuelle (0-5)",
            "Limites / insuffisances",
        ],
        ["C1", "MFA", "Is MFA enforced?", "T1078 M1032", "seen", "4/10", "admins only"],
    ]
    lib = {
        "links": [
            {"control": "PRO.07", "target": "M1032", "status": "rejected"},
            {"control": "PRO.07", "target": "T1078", "status": "validated", "role": "context"},
            {"control": "WRD.01", "target": "M1017", "status": "validated"},
            {"control": "NET.01", "target": "M1037", "status": "validated"},
            {"control": "ZZZ", "target": "M1017", "status": "validated"},
        ]
    }
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps({"rows": rows, "library": lib}), encoding="utf-8")
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page), str(extra)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    js = json.loads(out.stdout)
    for js_fw, py_fw in zip(js["frameworks"], result.frameworks, strict=True):
        assert js_fw["countered"] == [[t.technique.id for t in s.countered] for s in py_fw.stages]
        for js_why, stage in zip(js_fw["why"], py_fw.path, strict=True):
            if stage.step is None:
                assert js_why is None
                continue
            py_why = explain(result, stage.step)
            assert js_why["status"] == py_why["status"]
            assert js_why["mitigations"] == [
                [m["id"], m["level"], [c["id"] for c in m["controls"]]]
                for m in py_why["mitigations"]
            ]
    py_row = q.from_rows(rows).controls[0]
    js_row = js["rows"][0]
    assert js_row["maturity"] == py_row.maturity == 2
    assert js_row["mitigations"] == list(py_row.mitigations)
    assert js_row["techniques"] == list(py_row.techniques)
    assert js_row["question"] == py_row.question == "Is MFA enforced?"
    assert js_row["comments"] == [list(c) for c in py_row.comments]
    for js_ctx, py_fw in zip(js["context"], result.frameworks, strict=True):
        py_ctx = [
            [t.technique.id, [c["id"] for c in why["context"]]]
            for t in {t.technique.id: t for s in py_fw.stages for t in s.techniques}.values()
            if (why := explain(result, t))["context"]
        ]
        assert sorted(js_ctx) == sorted(py_ctx)
    assert js["context"][0] == [["T1598", ["AWR.02"]]]
    assert js["accuracy"] == accuracy(result.questionnaire, KB).to_dict()
    py_applied, py_report = apply(
        result.questionnaire,
        [
            LinkRecord(
                r["control"], r["target"], r["status"], "library", role=r.get("role", "counter")
            )
            for r in lib["links"]
        ],
        KB,
    )
    # The page settles after every review, as the CLI does after reading links files.
    py_applied = settle(py_applied)
    assert js["applied"]["mitigations"] == [
        [c.id, list(c.mitigations)] for c in py_applied.controls
    ]
    wrd = next(c for c in py_applied.controls if c.id == "WRD.01")
    assert wrd.mitigations == ("M1017",) and [link.target for link in wrd.standby] == ["M1032"]
    assert js["applied"]["report"]["unmatched"] == len(py_report.unmatched) == 1


# --- helpers ------------------------------------------------------------------------------


def _workbook(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    shared: list[str] = []
    parts = []
    for name, rows in sheets:
        xml_rows = []
        for r, row in enumerate(rows, start=1):
            cells = []
            for c, value in enumerate(row):
                ref = f"{chr(65 + c)}{r}"
                shared.append(str(value))
                cells.append(f'<c r="{ref}" t="s"><v>{len(shared) - 1}</v></c>')
            xml_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
        parts.append((name, "".join(xml_rows)))
    escape = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}

    def esc(text: str) -> str:
        return "".join(escape.get(ch, ch) for ch in text)

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns="{main_ns}" xmlns:r="{rel}"><sheets>'
            + "".join(
                f'<sheet name="{esc(name)}" sheetId="{i}" r:id="rId{i}"/>'
                for i, (name, _) in enumerate(parts, start=1)
            )
            + "</sheets></workbook>",
        )
        z.writestr(
            "xl/_rels/workbook.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + "".join(
                f'<Relationship Id="rId{i}" Target="worksheets/sheet{i}.xml" Type="x"/>'
                for i in range(1, len(parts) + 1)
            )
            + "</Relationships>",
        )
        z.writestr(
            "xl/sharedStrings.xml",
            f'<sst xmlns="{main_ns}">'
            + "".join(f"<si><t>{esc(t)}</t></si>" for t in shared)
            + "</sst>",
        )
        for i, (_, body) in enumerate(parts, start=1):
            z.writestr(
                f"xl/worksheets/sheet{i}.xml",
                f'<worksheet xmlns="{main_ns}"><sheetData>{body}</sheetData></worksheet>',
            )


def test_a_template_into_a_missing_folder_is_a_usage_error(tmp_path, capsys):
    assert main(["assess", "--template", str(tmp_path / "nope" / "answers.csv")]) == 2
    assert "does not exist" in capsys.readouterr().err


# --- Threat context from experts, sub-technique names, people's links per knowledge base --


def test_a_threat_context_link_is_shown_but_never_counts(tmp_path):
    context = Link(
        "T1598", "expert", "validated", 0.95, "relates training to phishing", role="context"
    )
    control = Control("AWR.01", "Awareness plan", maturity=5, links=(context,))
    assert control.techniques == () and control.mitigations == ()
    result = assess(_q(control, Control("x", "MFA", mitigations=("M1032",), maturity=1)))
    phishing = _t(result, "T1598")
    assert phishing.status == "uncovered"
    why = explain(result, phishing)
    assert [c["id"] for c in why["context"]] == ["AWR.01"]
    assert why["context"][0]["link"]["role"] == "context"
    row = next(r for r in library(result.questionnaire)["links"] if r["control"] == "AWR.01")
    assert row["role"] == "context" and row["counts"] is False
    path = tmp_path / "library.json"
    path.write_text(json.dumps(library(result.questionnaire)), encoding="utf-8")
    fresh, _ = apply(_q(Control("AWR.01", "Awareness plan", maturity=5)), read_links(path), KB)
    assert fresh.controls[0].links[0].role == "context" and fresh.controls[0].techniques == ()


def test_a_links_file_can_give_threat_context_beside_counter_measures(tmp_path):
    table = tmp_path / "links.csv"
    table.write_text(
        "control,target,role,status\n"
        "C1,Phishing for Information,contexte,validé\n"
        "C1,M1017,parade,validé\n"
        "C1,T1598,,rejeté\n",
        encoding="utf-8",
    )
    records = read_links(table)
    assert [r.role for r in records] == ["context", "counter", "counter"]
    applied, report = apply(_q(Control("C1", "Training", maturity=4)), records, KB)
    c1 = applied.controls[0]
    assert c1.mitigations == ("M1017",) and c1.techniques == ()
    assert c1.link("T1598", "context").status == "validated"
    assert c1.link("T1598").status == "rejected"
    assert report.added == 3


def test_context_from_an_expert_does_not_set_automatic_links_aside():
    context = Link("AML.T0116", "expert", "validated", 0.95, role="context")
    control = Control("C1", "Multi-factor authentication everywhere", maturity=3, links=(context,))
    mapped, _ = map_questionnaire(_q(control), set(KB.mitigations))
    assert "M1032" in mapped.controls[0].mitigations


def test_people_settle_one_knowledge_base_at_a_time():
    atlas = Link("AML.T0052", "expert", "validated", 0.95)
    control = Control("C1", "Multi-factor authentication everywhere", maturity=3, links=(atlas,))
    mapped, _ = map_questionnaire(_q(control), set(KB.mitigations))
    c1 = mapped.controls[0]
    assert "M1032" in c1.mitigations and c1.techniques == ("AML.T0052",)
    attack = Control("C2", "MFA everywhere", maturity=3, mitigations=("M1026",))
    mapped, _ = map_questionnaire(_q(attack), set(KB.mitigations))
    assert mapped.controls[0].mitigations == ("M1026",)


def test_the_agreement_counts_the_threats_experts_relate_to_a_control():
    reviewed = Control(
        "C1",
        "MFA",
        maturity=4,
        links=(
            Link("M1032", "wording", "proposed", 0.6),
            Link("T1078", "expert", "validated", 0.95, role="context"),
        ),
    )
    agreement = accuracy(_q(reviewed), KB).agreement
    assert agreement.controls == 1 and agreement.recall == 1.0


def test_sub_techniques_are_found_by_their_name():
    from vigie.assess.links import names_of, resolve

    names = names_of(KB)
    assert resolve("Password Spraying", names) == "T1110.003"
    assert resolve("Deepfake-Assisted Phishing", names, prefer="atlas") == "AML.T0052.001"
    assert resolve("Local Account", names) is None  # three techniques have one
    assert resolve("Spearphishing Attachment", names) is None  # T1566.001 and T1598.002
    control = Control("C1", "Lockout policy", maturity=4, named=("Password Spraying",))
    resolved = resolve_named(_q(control), KB)
    assert resolved.controls[0].techniques == ("T1110.003",)
    assert _t(assess(resolved), "T1110").status == "hindered"


@pytest.mark.parametrize("scale", range(1, 101))
def test_ratings_land_in_their_band_on_every_scale(scale):
    rows = [["Control", "Mitigations", "Maturity"], ["C1", "M1032", "Maîtrisée"]]
    managed = q.from_rows(rows, scale=scale)
    level = managed.controls[0].maturity
    assert status_of(level, scale) == "hindered"
    assert status_of(0.4 * scale, scale) == "partial"
    assert status_of(0.8 * scale, scale) == "hindered"


def test_deeply_nested_links_and_convictions_are_refused(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000, encoding="utf-8")
    with pytest.raises(LinksError):
        read_links(deep)
    with pytest.raises(ConvictionError):
        parse(deep.read_bytes(), "deep.json")


# --- Fixes from the independent review ------------------------------------------------------


@pytest.mark.parametrize("text", ["nan", "NaN", "inf", "-inf", "1,5", "150", "-3", "abc"])
def test_confidences_that_are_no_number_from_0_to_1_are_dropped(text):
    from vigie.assess.links import _confidence

    assert _confidence(text) is None


def test_a_nan_confidence_leaves_the_page_and_the_markdown_whole(tmp_path):
    table = tmp_path / "links.csv"
    table.write_text("control,target,status,confidence\nC1,M1032,validated,nan\n", "utf-8")
    applied, _ = apply(_q(Control("C1", "MFA", maturity=4)), read_links(table), KB)
    assert applied.controls[0].links[0].confidence == CONFIDENCE_EXPERT
    result = assess(applied)
    page = render_html(result)
    data = page.split('id="vigie-data">')[1].split("</script>")[0]
    assert "NaN" not in data and json.loads(data)
    assert render_markdown(result)


CONFIDENCE_EXPERT = 0.95


def test_a_library_from_another_run_reviews_links_but_does_not_bring_them_back(tmp_path):
    first = _q(
        Control(
            "C1",
            "MFA",
            maturity=4,
            mitigations=("M1032",),
            links=(Link("M1032"), Link("M1017", "wording", "validated", 0.6)),
        )
    )
    lib = tmp_path / "library.json"
    lib.write_text(json.dumps(library(first)), encoding="utf-8")
    second = _q(Control("C1", "MFA", maturity=4, mitigations=("M1036",)))
    applied, report = apply(second, read_links(lib), KB)
    c1 = applied.controls[0]
    assert "M1032" not in c1.mitigations  # the old questionnaire's link stays out
    assert c1.link("M1017").source == "library"  # a person validated it: it stays, as theirs
    assert c1.link("M1036").source == "questionnaire" and report.ignored == 1


def test_no_references_also_drops_them_from_links_files(tmp_path):
    answers = tmp_path / "answers.csv"
    answers.write_text("id,control,mitre,maturity\nC1,MFA,M1032,3\n", "utf-8")
    links = tmp_path / "lib.csv"
    links.write_text("control,target,status,source\nC1,T1078,validated,reference\n", "utf-8")
    out = tmp_path / "out"
    base = ["assess", str(answers), "--links", str(links), "-o", str(out), "--no-open"]

    def targets() -> set[str]:
        lib = json.loads((out / "mapping-library.json").read_text("utf-8"))
        return {row["target"] for row in lib["links"]}

    assert main([*base, "--format", "json", "--no-references"]) == 0
    assert "T1078" not in targets()
    assert main([*base, "--format", "json"]) == 0
    assert "T1078" in targets()


def test_settling_brings_automatic_links_back_when_nobody_decides_any_more():
    from vigie.assess.links import settle_control

    auto = Link("M1032", "wording", "proposed", 0.6)
    person = Link("M1017", "expert", "validated", 0.95)
    settled = settle_control(Control("C1", "MFA", maturity=3, links=(auto, person)))
    assert settled.standby == (auto,) and settled.mitigations == ("M1017",)
    rejected = settled.with_links([replace(person, status="rejected")])
    back = settle_control(rejected)
    assert back.standby == () and "M1032" in back.mitigations


def test_an_expert_context_sets_aside_an_automatic_link_to_the_same_technique():
    from vigie.assess.links import settle_control

    auto = Link("T1078", "reference", "proposed", 0.8)
    context = Link("T1078", "expert", "validated", 0.95, role="context")
    settled = settle_control(Control("C1", "Accounts", maturity=4, links=(auto, context)))
    assert settled.techniques == () and settled.standby == (auto,)


def test_automatic_links_nobody_validated_do_not_make_an_unpreventable_technique_assessable():
    proposed = Link("T1589", "reference", "proposed", 0.8)
    control = Control("C1", "Default accounts (CIS Safeguard 4.7)", maturity=5, links=(proposed,))
    assert _t(assess(_q(control)), "T1589").status == "unpreventable"
    validated = control.with_links([replace(proposed, status="validated")])
    assert _t(assess(_q(validated)), "T1589").status == "hindered"


def test_the_explanation_names_the_band_of_the_status_on_any_scale():
    control = Control("C1", "MFA", maturity=2.4, mitigations=("M1032",))
    result = assess(_q(control, scale=3))
    why = explain(result, _t(result, "T1078"))
    assert why["status"] == "hindered" and "from 80% of the scale" in why["computation"]
    low = assess(_q(replace(control, maturity=1.2), scale=3))
    text = explain(low, _t(low, "T1078"))["computation"]
    assert "between 40% and 80%" in text and "partly hindered" in text


def test_hostile_reference_text_and_repeated_records_stay_fast(tmp_path):
    import time

    from vigie.assess.references import find_references

    started = time.perf_counter()
    for text in ("NIST " + "AC-1 " * 26_000, "CIS " + "# " * 30_000, "CSC " * 20_000):
        find_references(text)
    assert time.perf_counter() - started < 2
    table = tmp_path / "many.csv"
    rows = "".join(f"C1,M1032,validated,note {i}\n" for i in range(20_000))
    table.write_text("control,target,status,comment\n" + rows, "utf-8")
    started = time.perf_counter()
    applied, _ = apply(_q(Control("C1", "MFA", maturity=3)), read_links(table), KB)
    assert time.perf_counter() - started < 5
    assert len(applied.controls[0].links[0].basis) < 15_000


@pytest.mark.parametrize("scale", [1e999, 5.9, "five", True])
def test_scales_that_are_no_whole_number_are_refused(scale):
    with pytest.raises(q.QuestionnaireError):
        q.check_scale(scale)


def test_conviction_flags_and_references_are_read_as_written():
    text = (
        b'{"convictions": [{"id": "X", "mitigation": "M1017", "techniques": ["T1589"],'
        b' "rationale": "because", "enabled": "false", "references": "a note"}]}'
    )
    item = parse(text).items[0]
    assert item.enabled is False and item.references == ("a note",)
    with pytest.raises(ConvictionError):
        parse(text.replace(b'"false"', b'"maybe"'))


def test_names_beside_ids_are_their_labels_not_more_techniques():
    rows = [
        ["Control", "MITRE", "Maturity"],
        ["MFA", "M1032 Multi-factor Authentication, M1026 Privileged Account Management", "4"],
    ]
    questionnaire = resolve_named(q.from_rows(rows), KB)
    assert not [w for w in questionnaire.warnings if "no MITRE technique name" in w]
    assert questionnaire.controls[0].mitigations == ("M1032", "M1026")


def test_threat_context_names_a_technique(tmp_path):
    table = tmp_path / "links.csv"
    table.write_text("control,target,role\nC1,M1032,context\n", "utf-8")
    _, report = apply(_q(Control("C1", "MFA", maturity=3)), read_links(table), KB)
    assert report.added == 0 and "threat context names a technique" in report.unknown[0]


def test_reports_list_observed_techniques_in_id_order():
    from vigie.assess.engine import observed_techniques

    class Mapping:
        def __init__(self, ids):
            self.techniques = [type("T", (), {"id": i})() for i in ids]

    class Alert:
        def __init__(self, ids):
            self.attack, self.atlas = Mapping(ids), Mapping([])

    counts = observed_techniques([Alert(["T1566", "T1078"]), Alert(["T1003"])])
    assert list(counts) == ["T1003", "T1078", "T1566"]


def test_the_baseline_title_is_escaped_in_markdown(tmp_path):
    current = tmp_path / "now.csv"
    current.write_text("id,control,mitre,maturity\nC1,MFA,M1032,3\n", "utf-8")
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            {
                "title": "Q1 <img src=x> | #",
                "controls": [{"id": "C1", "title": "MFA", "mitigations": ["M1032"], "maturity": 1}],
            }
        ),
        "utf-8",
    )
    out = tmp_path / "out"
    assert (
        main(
            [
                "assess",
                str(current),
                "--baseline",
                str(base),
                "-o",
                str(out),
                "--format",
                "md",
                "--no-open",
            ]
        )
        == 0
    )
    text = (out / "assessment.md").read_text("utf-8")
    assert "## Since Q1 \\<img src=x\\> \\| \\#" in text


BASELINE_HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const script = html.split(/<script id="vigie-page">\\r?\\n/).pop().split("</script>")[0];
const window = { __vigieAssessTest: function (api) {
  const base = api.compute(api.state.baseline.controls);
  process.stdout.write(JSON.stringify(base.frameworks.map(f => [f.fw.key, f.index, f.counts])));
} };
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
def test_the_page_compares_with_a_baseline_on_its_own_scale(tmp_path):
    now = _q(Control("C1", "MFA", maturity=4, mitigations=("M1032",)))
    before = Questionnaire(
        [Control("C1", "MFA", maturity=4, mitigations=("M1032",))], scale=10, title="before"
    )
    result = assess(now, baseline=before)
    page = tmp_path / "page.html"
    page.write_text(render_html(result), encoding="utf-8", newline="\n")
    harness = tmp_path / "harness.js"
    harness.write_text(BASELINE_HARNESS, encoding="utf-8")
    out = subprocess.run(
        [NODE, str(harness), str(page)], capture_output=True, text=True, check=True, timeout=60
    )
    js = json.loads(out.stdout)
    py = [[f.framework.key, f.exposure_index, f.counts] for f in result.baseline.frameworks]
    assert js == py
