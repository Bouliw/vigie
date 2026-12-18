"""Ratings in words, workbooks of several sheets, the wording near AI, the weakest link
and the threat profile of attacks augmented by AI."""

import json
import random
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from vigie.assess import questionnaire as q
from vigie.assess.engine import assess
from vigie.assess.knowledge import default_knowledge
from vigie.assess.offense import ai_offense, is_ai_offense, profile_data
from vigie.assess.questionnaire import Control, Questionnaire
from vigie.assess.render import render_html, render_json, render_markdown, to_dict
from vigie.assess.suggest import suggest
from vigie.cli import main

NODE = shutil.which("node")
KNOWLEDGE = default_knowledge()


# --- Ratings in words, column names, sheets ---------------------------------------------


def test_ratings_in_words_become_levels():
    rows = [
        ["ID", "Axe", "Intitulé du contrôle", "Question de contrôle", "Objectif", "Appréciation"],
        ["G1", "Gouvernance", "Risques", "Les risques sont-ils suivis ?", "Suivre", "Maîtrisée"],
        ["G2", "Gouvernance", "Comité", "Un comité existe-t-il ?", "Décider", "À renforcer"],
        [
            "G3",
            "Protection",
            "MFA",
            "Le MFA est-il partout ?",
            "Protéger",
            "Insuffisamment maîtrisée",
        ],
        ["G4", "Protection", "Flux", "", "", "Needs improvement"],
        ["G5", "Protection", "Cloud", "", "", "Non applicable"],
        ["G6", "Protection", "Logs", "", "", "peut-être"],
    ]
    loaded = q.from_rows(rows, unmapped_ok=True)
    assert [c.maturity for c in loaded.controls] == [4, 3, 1, 3, None, None]
    assert loaded.ratings == {
        "Maîtrisée": 4,
        "À renforcer": 3,
        "Insuffisamment maîtrisée": 1,
        "Needs improvement": 3,
    }
    first = loaded.controls[0]
    assert first.domain == "Gouvernance" and first.title == "Risques"
    # the question and the objective both describe the control
    assert first.description == "Les risques sont-ils suivis ? Suivre"
    assert first.notes == "Maîtrisée"
    assert any("'peut-être' is neither a number nor a known rating" in w for w in loaded.warnings)
    assert not any("Non applicable" in w for w in loaded.warnings)
    scaled = q.from_rows(rows, scale=10, unmapped_ok=True)
    assert [c.maturity for c in scaled.controls][:3] == [8, 6, 2]


@pytest.mark.parametrize(
    ("text", "share"),
    [
        ("Maîtrisé", 0.8),
        ("maitrisees", 0.8),
        ("Partiellement maîtrisée", 0.6),
        ("À améliorer", 0.6),
        ("Non maîtrisé", 0.2),
        ("Satisfaisant", 0.8),
        ("Insatisfaisante", 0.2),
        ("Effective", 0.8),
        ("Ineffective", 0.2),
        ("To be strengthened", 0.6),
        ("Managed", None),
        ("4", None),
    ],
)
def test_rating(text, share):
    assert q.rating(text) == share


def test_title_falls_back_to_the_description():
    loaded = q.from_rows(
        [["ID", "Question de contrôle", "Maturity"], ["Q1", "MFA ?", "2"]], unmapped_ok=True
    )
    assert loaded.controls[0].title == "MFA ?"


def _workbook(path: Path, sheets: list[tuple[str, list[list[object]]]]) -> None:
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    shared: list[str] = []
    parts = []
    for name, rows in sheets:
        xml_rows = []
        for r, row in enumerate(rows, start=1):
            cells = []
            for c, value in enumerate(row):
                ref = f"{chr(65 + c)}{r}"
                if isinstance(value, (int, float)):
                    cells.append(f'<c r="{ref}"><v>{value}</v></c>')
                else:
                    shared.append(str(value))
                    cells.append(f'<c r="{ref}" t="s"><v>{len(shared) - 1}</v></c>')
            xml_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
        parts.append((name, "".join(xml_rows)))
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns="{main}" xmlns:r="{rel}"><sheets>'
            + "".join(
                f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>'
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
            f'<sst xmlns="{main}">' + "".join(f"<si><t>{s}</t></si>" for s in shared) + "</sst>",
        )
        for i, (_, rows_xml) in enumerate(parts, start=1):
            z.writestr(
                f"xl/worksheets/sheet{i}.xml",
                f'<worksheet xmlns="{main}"><sheetData>{rows_xml}</sheetData></worksheet>',
            )


WORKBOOK = [
    ("Read me", [["How to fill in this workbook"], ["Rate each control"]]),
    ("Old template", [["ID", "Control", "Maturity"], ["X1", "Old", "3/5, documented"]]),
    (
        "Consolidated",
        [
            ["ID", "Intitulé du contrôle", "Appréciation", "Mitigations"],
            ["C1", "MFA", "Maîtrisée", "M1032"],
            ["C2", "Sauvegardes", "À renforcer", "M1053"],
            ["C3", "Formation", "Insuffisamment maîtrisée", "M1017"],
        ],
    ),
    ("Workshop", [["ID", "Intitulé du contrôle", "Appréciation"], ["C1", "MFA", "Maîtrisée"]]),
]


def test_the_sheet_that_reads_best_is_used(tmp_path):
    path = tmp_path / "audit.xlsx"
    _workbook(path, WORKBOOK)
    loaded = q.load(path)
    assert [(c.id, c.maturity, c.mitigations) for c in loaded.controls] == [
        ("C1", 4, ("M1032",)),
        ("C2", 3, ("M1053",)),
        ("C3", 1, ("M1017",)),
    ]
    assert q.read_xlsx(path.read_bytes())[0] == ["How to fill in this workbook"]


# --- The wording near AI ----------------------------------------------------------------


def _ids(text: str) -> list[str]:
    return [s.mitigation for s in suggest(text)]


def test_the_attackers_ai_is_not_the_organizations():
    assert "AML.M0032" not in _ids(
        "Segmentation réseau entre les zones contre les attaques augmentées par l'IA"
    )
    assert "AML.M0032" in _ids("Segmentation des agents IA et de leurs outils")
    assert "AML.M0018" not in _ids(
        "Les cas d'usage de détection couvrent les scénarios liés à l'usage de l'IA par les "
        "attaquants"
    )
    assert "AML.M0042" not in _ids("Gouvernance de la veille sur les cybermenaces liées à l'IA")


def test_an_ai_word_far_from_the_phrase_does_not_count():
    far = "Isolation des serveurs de fichiers sur un réseau dédié, et plus tard un projet IA"
    assert "AML.M0032" not in _ids(far)
    assert "AML.M0032" in _ids("Isolation du modèle IA en production")


def test_words_that_misled_the_mapping():
    assert "AML.M0006" not in _ids("Pilotage consolidé de l'ensemble des filiales, IA comprise")
    assert "M1051" not in _ids("Mise à jour de l'inventaire des actifs")
    assert _ids("Authentification résistante à l'hameçonnage pour les accès sensibles")[0] == (
        "M1032"
    )
    assert "M1018" in _ids("Gestion du cycle de vie des identités : arrivées, mobilités, départs")
    assert "M1053" not in _ids("Stratégie de résilience face aux cyberattaques majeures")


# --- The weakest link -------------------------------------------------------------------


def _questionnaire(*controls: Control) -> Questionnaire:
    return Questionnaire(controls=list(controls))


def test_the_weakest_link_does_not_let_a_mature_control_hide_an_immature_one():
    training = Control("SEN", "Awareness", mitigations=("M1017",), maturity=5)
    mfa = Control("MFA", "MFA", mitigations=("M1032",), maturity=1)
    questionnaire = _questionnaire(training, mfa)
    strongest = assess(questionnaire)
    weakest = assess(questionnaire, rule="weakest")
    status = {
        r.technique.id: r.status for s in strongest.frameworks[0].stages for r in s.techniques
    }
    weak = {r.technique.id: r.status for s in weakest.frameworks[0].stages for r in s.techniques}
    assert status["T1078"] == "hindered" and weak["T1078"] == "facilitated"
    relieved = {p.control.id: p.relieved for p in weakest.priorities}
    assert "T1078" in relieved["MFA"]
    assert "SEN" not in relieved  # already at the top: raising it changes nothing
    assert to_dict(weakest)["rule"] == "weakest"
    assert "the weakest link" in render_markdown(weakest)
    with pytest.raises(ValueError):
        assess(questionnaire, rule="average")


def test_the_weakest_link_relieves_only_what_one_raise_would_relieve():
    a = Control("A", "A", mitigations=("M1032",), maturity=1)
    b = Control("B", "B", mitigations=("M1026",), maturity=1)
    result = assess(_questionnaire(a, b), rule="weakest")
    for priority in result.priorities:
        # T1078 needs both raised: neither raise alone relieves it.
        assert "T1078" not in priority.relieved


# --- Attacks augmented by AI ------------------------------------------------------------


def test_the_profile_keeps_the_attackers_ai_and_counters_it_through_attack():
    knowledge = ai_offense(KNOWLEDGE)
    atlas = knowledge.framework("atlas")
    data = profile_data()
    assert {t.id for t in atlas.techniques} == set(data["techniques"])
    assert atlas.scope == "AI-augmented attacks" and is_ai_offense(knowledge)
    assert not is_ai_offense(KNOWLEDGE)
    attack = {t.id for t in KNOWLEDGE.framework("attack").techniques}
    for entry in data["techniques"].values():
        assert set(entry["attack"]) <= attack
    by_id = {t.id: t for t in atlas.techniques}
    for technique in atlas.techniques:
        assert not set(technique.mitigations) & set(data["not_counted"])
    assert "M1051" in by_id["AML.T0017"].mitigations  # patching counters an agent's exploit
    assert "AML.M0034" in by_id["AML.T0052"].mitigations  # deepfake detection is kept
    assert not by_id["AML.T0016"].preventable  # obtaining capabilities: pre-compromise
    assert knowledge.framework("attack") == KNOWLEDGE.framework("attack")


def test_the_profile_reaches_the_reports():
    controls = _questionnaire(Control("P", "Patching", mitigations=("M1051",), maturity=1))
    result = assess(controls, ai_offense(KNOWLEDGE))
    data = to_dict(result)
    assert data["ai_offense"] is True
    assert data["frameworks"][1]["scope"] == "AI-augmented attacks"
    assert "attacks augmented by AI" in render_markdown(result)
    assert '"ai_offense": true' in render_html(result)
    assert json.loads(render_json(assess(controls)))["ai_offense"] is False


# --- The page agrees with Python --------------------------------------------------------

HARNESS = """
const fs = require("fs");
const html = fs.readFileSync(process.argv[2], "utf8");
const input = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const data = html.split('id="vigie-data">')[1].split("</script>")[0];
const script = /<script id="vigie-page">\\r?\\n([\\s\\S]*?)<\\/script>/.exec(html)[1];
const window = { __vigieAssessTest: function (api) {
  const r = api.compute(api.DATA.controls);
  const parsed = api.fromRows(input.rows);
  process.stdout.write(JSON.stringify({
    frameworks: r.frameworks.map(f => ({
      key: f.fw.key, index: f.index, counts: f.counts, blocked: f.blockedAt,
      path: f.path.map(s => s.step ? s.step.t.id : null),
      statuses: Object.fromEntries(f.evaluated.map(e => [e.t.id, e.status]))
    })),
    priorities: r.priorities.map(p => [p.control.id, p.relieved]),
    suggestions: input.texts.map(t => api.suggest(t).map(s => [s.mitigation, s.score, s.terms])),
    ratings: input.ratings.map(t => api.ratingOf(t)),
    parsed: parsed.controls.map(c => [c.id, c.title, c.domain, c.description, c.maturity, c.notes]),
    parsedRatings: parsed.ratings,
    sheet: (rows => rows.indexOf(api.bestSheet(rows)))(input.sheets.map(s => s[1]))
  }));
} };
const document = { getElementById: () => ({ textContent: data }) };
new Function("window", "document", script)(window, document);
"""

TEXTS = [
    "Segmentation réseau entre les zones contre les attaques augmentées par l'IA",
    "Segmentation des agents IA et de leurs outils",
    "Les cas d'usage de détection couvrent les scénarios liés à l'usage de l'IA par les attaquants",
    "Isolation des serveurs de fichiers sur un réseau dédié, et plus tard un projet IA",
    "Authentification résistante à l'hameçonnage pour les accès sensibles",
    "Garde-fous sur les prompts du chatbot IA (injection de prompt)",
    "Pilotage consolidé de l'ensemble des filiales, IA comprise",
    "Veille sur les cybermenaces liées à l'IA, threat intelligence",
]
RATINGS = ["Maîtrisée", "À renforcer", "Insuffisamment maîtrisée", "Needs improvement", "n/a", "4"]
ROWS = [
    ["ID", "Axe", "Intitulé du contrôle", "Question de contrôle", "Objectif", "Appréciation"],
    ["G1", "Gouvernance", "Risques", "Les risques sont-ils suivis ?", "Suivre", "Maîtrisée"],
    ["G2", "Gouvernance", "", "Un comité existe-t-il ?", "Décider", "À renforcer"],
    ["G3", "Protection", "MFA", "", "", "Insuffisamment maîtrisée"],
    ["G4", "Protection", "Flux", "", "", "2,5"],
]


@pytest.mark.skipif(NODE is None, reason="needs Node.js")
@pytest.mark.parametrize(
    ("seed", "rule", "offense"),
    [(1, "weakest", False), (2, "weakest", True), (3, "strongest", True)],
)
def test_the_page_and_python_agree(tmp_path, seed, rule, offense):
    rng = random.Random(seed)
    generic = q.generic()
    answers = {c.id: rng.choice([None, 0, 1, 2, 3, 4, 5, 2.5]) for c in generic.controls}
    knowledge = ai_offense(KNOWLEDGE) if offense else KNOWLEDGE
    result = assess(generic.with_answers(answers), knowledge, rule=rule)
    page = tmp_path / "page.html"
    page.write_text(render_html(result), encoding="utf-8", newline="\n")
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")
    sheets = [[name, [[str(cell) for cell in row] for row in rows]] for name, rows in WORKBOOK]
    data = tmp_path / "input.json"
    data.write_text(
        json.dumps({"texts": TEXTS, "ratings": RATINGS, "rows": ROWS, "sheets": sheets}),
        encoding="utf-8",
    )
    out = subprocess.run(
        [NODE, str(harness), str(page), str(data)],
        capture_output=True,
        encoding="utf-8",  # the French text Node writes, on Windows too
        check=True,
        timeout=60,
    )
    js = json.loads(out.stdout)
    py = to_dict(result)
    for js_fw, py_fw in zip(js["frameworks"], py["frameworks"], strict=True):
        assert js_fw["index"] == py_fw["exposure_index"]
        assert js_fw["counts"] == py_fw["counts"]
        assert js_fw["blocked"] == py_fw["blocked_at"]
        assert js_fw["path"] == [step["technique"] for step in py_fw["path"]]
        assert js_fw["statuses"] == {k: v["status"] for k, v in py_fw["techniques"].items()}
    assert js["priorities"] == [[p["control"], p["relieved"]] for p in py["priorities"]]
    assert js["suggestions"] == [
        [[s.mitigation, s.score, list(s.terms)] for s in suggest(t)] for t in TEXTS
    ]
    assert js["ratings"] == [q.rating(t) for t in RATINGS]
    parsed = q.from_rows(ROWS, unmapped_ok=True)
    assert js["parsed"] == [
        [c.id, c.title, c.domain, c.description, c.maturity, c.notes] for c in parsed.controls
    ]
    assert js["parsedRatings"] == parsed.ratings
    assert js["sheet"] == 2  # "Consolidated", as Python picks it


# --- Command line -----------------------------------------------------------------------


def test_cli_ratings_weakest_and_ai_offense(tmp_path, capsys):
    path = tmp_path / "audit.xlsx"
    _workbook(path, WORKBOOK)
    out = tmp_path / "out"
    args = ["assess", str(path), "--rule", "weakest", "--ai-offense", "-o", str(out)]
    assert main([*args, "--no-open", "--format", "json,md", "--plain"]) == 0
    printed = capsys.readouterr().out
    assert "Maîtrisée = 4" in printed and "weakest link" in printed
    assert "attacks augmented by AI" in printed
    data = json.loads((out / "assessment.json").read_text(encoding="utf-8"))
    assert data["rule"] == "weakest" and data["ai_offense"] is True
    assert data["ratings"] == {"Maîtrisée": 4, "À renforcer": 3, "Insuffisamment maîtrisée": 1}
