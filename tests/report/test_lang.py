"""The HTML report in English and in French: catalog, MITRE texts on request, CLI option."""

import io
import json
import re
from pathlib import Path

import pytest

from vigie.analysis import analyze
from vigie.atlas import agent
from vigie.cli import main
from vigie.demo import DEMO_LOGS, DEMO_YEAR
from vigie.i18n import namespace
from vigie.models import LEVELS
from vigie.report.builder import build_report
from vigie.report.render import _environment, render_html, render_markdown
from vigie.rules import RULES_DIR
from vigie.sigma.loader import load_rules
from vigie.watch import FileSource, Watcher

from .conftest import FIXTURES, GENERATED_AT, visible_attributes, visible_text

TEMPLATES = Path(__file__).parents[2] / "src" / "vigie" / "report" / "templates"
PAGE_FILES = ("report.html.j2", "_report.js.j2")
KEY = re.compile(r"""["']@?((?:report|common|glossary)\.[a-z0-9_.]+)["']""")
# Words a French page must not show: English only, so no French text uses them.
ENGLISH = {
    "the", "and", "with", "from", "alerts", "events", "rules", "seen", "show", "copy",
    "level", "fired", "evidence", "files", "warnings", "skipped", "inputs", "timeline",
    "what", "which", "why", "about", "read", "stages", "furthest", "severity", "search",
    "filters", "all", "expand", "this", "these", "generated", "mapped", "times", "first",
    "last", "hosts", "when", "grouped", "means", "false", "positives", "rule", "author",
    "references", "tactic", "tactics", "maturity", "mitigations", "studies", "related",
    "risk", "time", "event", "rejected", "loaded", "analyzed", "followed", "below", "shown",
    "include", "them", "then", "darker", "flag", "marks", "goal", "offline", "written",
    "credited", "authors", "licensed", "switch", "theme", "language", "ask",
}  # fmt: skip
# Not translated on purpose: MITRE and rule texts (shown in English until asked for),
# log content, code, and the parts the page marks as English (product and list names).
DATA_CLASSES = {"ev-text", "event", "idref", "id"}


def demo_report():
    return build_report(analyze(DEMO_LOGS, year=DEMO_YEAR), generated_at=GENERATED_AT)


@pytest.fixture(scope="module")
def demo():
    return demo_report()


@pytest.fixture(scope="module")
def french(demo):
    return render_html(demo, lang="fr")


def page_json(html, element_id):
    match = re.search(rf'<script type="application/json" id="{element_id}">(.*?)</script>', html)
    return json.loads(match.group(1))


def untranslated(tag, attrs):
    classes = set((attrs.get("class") or "").split())
    return (
        tag in ("script", "style", "svg", "code", "kbd")
        or "data-s" in attrs
        or (attrs.get("lang") == "en" and tag != "html")
        or bool(classes & DATA_CLASSES)
        or (tag == "a" and attrs.get("href", "").startswith("http"))
    )


def english_words(texts):
    return {word for text in texts for word in re.findall(r"[^\W\d_]+", text.lower())} & ENGLISH


def test_every_text_the_page_names_is_in_both_languages():
    known = {lang: {} for lang in ("en", "fr")}
    for name in ("common", "glossary", "report"):
        for lang in known:
            known[lang].update({f"{name}.{k}": v for k, v in namespace(name)[lang].items()})
    used = set()
    for name in PAGE_FILES:
        source = (TEMPLATES / name).read_text(encoding="utf-8")
        used |= {key for key in KEY.findall(source) if not key.endswith((".", "_"))}
    # Keys the page builds from a level, a help topic or a maturity.
    used |= {f"common.level.{level}" for level in LEVELS}
    for topic in (*LEVELS, "alerts", "events", "files", "sources", "rules"):
        used |= {f"report.help.{topic}.{part}" for part in ("ask", "title", "body")}
    for value in ("realized", "demonstrated", "feasible"):
        used |= {f"report.maturity.{value}", f"report.maturity.{value}_note"}
    used |= {f"report.duration.{unit}" for unit in ("year", "month", "day", "hour", "minute")}
    used |= {f"report.ask.q_{name}" for name in ("serious", "next", "fix")}
    used |= {f"report.ask.warn.{code}" for code in agent.WARNINGS}
    used |= {f"report.techniques.{key}" for key in ("attack_rest", "atlas", "atlas_rest")}
    used |= {"report.duration.second", "report.ctx.type_exercise", "report.ctx.type_incident"}
    used |= {
        f"report.status.{s}"
        for s in ("stable", "test", "experimental", "deprecated", "unsupported")
    }
    assert len(used) > 200
    for lang in known:
        assert sorted(used - set(known[lang])) == [], lang
    # And the catalog holds no text the page has stopped using.
    unused = {k for k in known["en"] if k.startswith("report.")} - used
    assert sorted(unused) == []


def test_english_is_the_default(demo):
    html = render_html(demo)
    assert html.startswith('<!doctype html>\n<html lang="en"')
    assert '<title data-i18n="report.page_title">Vigie report</title>' in html
    assert page_json(html, "vigie-i18n")["lang"] == "en"


def test_french_page(french):
    assert '<html lang="fr" class="no-js">' in french
    text = visible_text(french)
    assert "23 alertes à examiner, dont 11 de gravité élevée" in text
    assert "Vigie a lu 90 événements provenant de 9 fichiers, avec 53 règles de détection." in text
    assert "Toutes les heures sont en UTC." in text
    assert "Jusqu'où l'attaque est allée, par tactique MITRE ATT&CK" in text
    # French spaces: a no-break space before ":", a narrow one before ";".
    assert "Preuves\u00a0: 11 événements" in text
    assert "d'une attaque\u202f; la plus avancée est" in text
    # The page carries both languages, and the French of the MITRE and rule texts it shows.
    texts = page_json(french, "vigie-i18n")
    assert texts["lang"] == "fr" and texts["en"]["report.alerts.title"] == "Alerts"


def test_french_page_has_no_english_left(french):
    leftover = english_words([visible_text(french, skip=untranslated)])
    assert leftover == set()
    names = visible_attributes(french, skip=untranslated)
    assert "Filtrer les alertes" in names and "Passer au thème sombre" in names
    assert english_words(names) == set()
    # The English page, read the same way, is caught by the check.
    english = render_html(demo_report())
    assert {"alerts", "rules", "the"} <= english_words([visible_text(english, skip=untranslated)])


def test_mitre_and_rule_texts_stay_english_until_asked(demo, french):
    text = visible_text(french)
    assert "SSH Login After Brute Force" in text  # a rule title, as its author wrote it
    assert "Brute Force: Password Guessing" in text
    sources = page_json(french, "vigie-sources")
    alert = next(a for a in demo.alerts if a.rule.title == "SSH Login After Brute Force")
    rule = sources[f"rule:{alert.rule.id}"]
    assert rule["title"] == "Connexion SSH après force brute"
    assert rule["description"] and rule["fp:0"]
    # Sub-techniques are named by their parent and their own name, each translated.
    assert sources["T1110"]["name"] == "Force brute"
    assert sources["T1110.001"]["name"] == "Devinette de mots de passe"
    assert sources["TA0006"]["name"] == "Accès aux identifiants"
    assert '<span data-s="T1110|name" lang="en">Brute Force</span><span class="tsep">: </span>' in (
        french
    )
    # The ATLAS context: description, mitigation notes, case studies, related techniques.
    context = demo.atlas_context[0]
    entry = sources[context.technique.id]
    assert entry["description"] and entry["name"]
    note = f"note:{context.mitigations[0].id}"
    assert note in sources[context.mitigations_from or context.technique.id]
    assert sources[context.case_studies[0].id]["summary"]
    assert 'data-rel="same parent technique" data-rel-fr="même technique parente"' in french


def test_texts_whose_arguments_are_texts(french):
    (spec,) = re.findall(r'<h1 id="verdict"><span data-rt="([^"]+)">', french)
    key, args = json.loads(spec.replace("&#34;", '"').replace("&quot;", '"'))
    assert key == "report.verdict.some"
    assert args == {"n": 23, "top": 11, "level": "@common.level.high"}
    lede = re.search(r'<p class="lede"><span data-rt="([^"]+)">', french).group(1)
    key, args = json.loads(lede.replace("&#34;", '"').replace("&quot;", '"'))
    assert args["events"] == ["report.count.events", {"n": 90}]


def test_numbers_follow_the_language():
    assert _environment(True, "fr").filters["num"](1234567) == "1\u202f234\u202f567"
    assert _environment(True, "en").filters["num"](1234567) == "1,234,567"


def test_markdown_stays_english(demo):
    assert "## Alerts" in render_markdown(demo)


def test_cli_writes_the_report_in_the_chosen_language(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--no-open", "-o", str(out), "--lang", "fr", "--plain"]) == 0
    html = (out / "report.html").read_text(encoding="utf-8")
    assert '<html lang="fr"' in html and "Rapport Vigie" in html
    folder = tmp_path / "logs"
    folder.mkdir()
    (folder / "auth.log").write_bytes((FIXTURES / "authlog" / "auth.log").read_bytes())
    out = tmp_path / "report"
    argv = ["analyze", str(folder), "-o", str(out), "--format", "html,md", "--year", "2024"]
    assert main([*argv, "--lang", "fr", "--plain"]) == 0
    assert '<html lang="fr"' in (out / "report.html").read_text(encoding="utf-8")
    assert "## Alerts" in (out / "report.md").read_text(encoding="utf-8")
    assert main([*argv, "--plain"]) == 0
    assert '<html lang="en"' in (out / "report.html").read_text(encoding="utf-8")
    capsys.readouterr()
    # A language that neither Vigie nor a pack has is refused, with the ones there are.
    assert main(["demo", "--lang", "de", "--no-open", "-o", str(tmp_path / "de")]) == 2
    err = capsys.readouterr().err
    assert "--lang 'de' is not a language of Vigie or of the pack" in err
    assert "choose one of en, fr" in err


def test_watch_writes_its_live_report_in_the_chosen_language(tmp_path):
    log = tmp_path / "auth.log"
    log.write_bytes((FIXTURES / "authlog" / "auth.log").read_bytes())
    watcher = Watcher(
        [FileSource(log, "authlog")],
        load_rules(RULES_DIR),
        tmp_path / "out" / "report.html",
        out=io.StringIO(),
        notifier=lambda title, message: None,
        clock=lambda: GENERATED_AT,
        lang="fr",
    )
    watcher.write_report(live=True)
    html = watcher.report_path.read_text(encoding="utf-8")
    assert '<html lang="fr"' in html
    assert "Aucune alerte pour l'instant" in visible_text(html)
    assert ">En direct</button></strong>" in html
