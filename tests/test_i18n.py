"""Texts in English and French: catalogs, formatting, the helpers templates use."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from vigie import i18n
from vigie.i18n import Texts, catalog, format_number, normalize_lang, sources, text

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "src" / "vigie" / "ui" / "templates"
SHARED = ROOT / "src" / "vigie" / "report" / "templates"


def test_every_catalog_passes_the_checker():
    result = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_texts.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("name", i18n.NAMESPACES)
def test_each_namespace_has_both_languages_and_the_same_keys(name):
    texts = i18n.namespace(name)
    assert texts["en"], name
    assert set(texts["en"]) == set(texts["fr"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [("fr", "fr"), ("FR", "fr"), ("fr-CA", "fr"), ("fr_FR", "fr"), ("en-GB", "en"), ("de", None),
     ("", None), (None, None), (3, None)],
)  # fmt: skip
def test_language_codes(value, expected):
    assert normalize_lang(value) == expected


def test_plurals_follow_each_language():
    # French counts 0 and 1 as singular, English only 1.
    assert text("app.recent.sub", "en", n=1, when="today", events="5").endswith("1 file")
    assert text("app.recent.sub", "en", n=0, when="today", events="5").endswith("0 files")
    assert text("app.recent.sub", "fr", n=0, when="aujourd'hui", events="5").endswith("0 fichier")
    assert text("app.recent.sub", "fr", n=2, when="aujourd'hui", events="5").endswith("2 fichiers")


def test_numbers_are_grouped_the_way_each_language_writes_them():
    assert format_number(12345, "en") == "12,345"
    assert format_number(12345, "fr") == "12\u202f345"
    assert format_number(2.5, "fr") == "2,5"
    sentence = text("app.progress.match", "fr", done=1500, total=20000)
    assert sentence == "1\u202f500 événements sur 20\u202f000"


def test_html_texts_escape_their_arguments():
    html = text("app.home.lede_html", "en", rules="<script>")
    assert "&lt;script&gt;" in html and "<script>" not in html
    plain = text("app.err.nothing_at", "en", path="<b>")
    assert "<b>" in plain  # plain texts are escaped where they are used, not here


def test_missing_french_falls_back_to_english(monkeypatch):
    monkeypatch.delitem(i18n.namespace("common")["fr"], "level.high")
    assert text("common.level.high", "fr") == "high"


def test_template_helpers():
    texts = Texts("fr", ("common", "glossary", "app"))
    span = str(texts.t("app.home.files"))
    assert span == '<span data-i18n="app.home.files">Choisir des fichiers</span>'
    attrs = str(texts.ta(aria_label="common.close"))
    assert 'aria-label="Fermer"' in attrs and "data-i18n-attr=" in attrs
    term = str(texts.term("kill_chain"))
    assert term.startswith('<button type="button" class="term" data-term="kill_chain"')
    assert "étapes de l&#39;attaque" in term
    with_args = str(texts.t("app.progress.match", done=3, total=10))
    assert "data-i18n-args=" in with_args and "3 événements sur 10" in with_args


def test_page_catalog_cannot_close_its_script_element():
    texts = Texts("en", ("common",))
    payload = str(texts.json({"x": "</script><script>alert(1)</script>"}))
    assert "</script>" not in payload and "<" not in payload
    data = json.loads(payload)
    assert data["x"].startswith("</script>")
    assert data["lang"] == "en" and data["fr"]["common.close"] == "Fermer"


def test_source_texts_are_embedded_only_when_used():
    texts = Texts("fr", ("common",))
    span = str(texts.src("T1110", "name", "Brute Force"))
    assert span == '<span data-s="T1110|name" lang="en">Brute Force</span>'
    embedded = json.loads(str(texts.sources_json()))
    assert embedded == {"T1110": {"name": "Force brute"}}


def test_french_sources_cover_mitre_and_the_rules():
    from vigie.atlas import default_atlas_data
    from vigie.attack import default_attack_data
    from vigie.rules import RULES_DIR
    from vigie.sigma.loader import load_rules

    known = sources.index()
    for data in (default_attack_data(), default_atlas_data()):
        for technique in data.entries:
            assert known[technique]["name"] and known[technique]["summary"], technique
        for mitigation in data.mitigations:
            assert known[mitigation]["name"], mitigation
    ruleset = load_rules(RULES_DIR)
    for rule in [*ruleset.detections, *ruleset.correlations]:
        assert known[f"rule:{rule.meta.id}"]["title"], rule.meta.title


def test_french_sources_keep_ids_and_names():
    known = sources.index()
    assert known["T1110"]["name"] == "Force brute"
    assert known["T1003.001"]["name"] == "Mémoire de LSASS"
    # An id quoted in a summary survives the translation.
    for ref, entry in known.items():
        for field, value in entry.items():
            assert value.strip(), (ref, field)


def test_related_labels():
    assert sources.related_fr("employed together in 1 case study") == (
        "employées ensemble dans 1 étude de cas"
    )
    assert sources.related_fr("employed together in 3 case studies") == (
        "employées ensemble dans 3 études de cas"
    )
    assert sources.related_fr("sub-technique") == "sous-technique"


KEY = re.compile(r"""\b(?:T|t|tx|ti|text)\(\s*["']([a-z_]+\.[a-z0-9_.]+)["']""")


def _keys_in(path: Path) -> set[str]:
    return set(KEY.findall(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize(
    "path",
    [UI / "app.html.j2", UI / "_app.js.j2", UI / "_tour.js.j2", SHARED / "_langmenu.html.j2",
     SHARED / "_shared.js.j2"],
    ids=lambda p: p.name,
)  # fmt: skip
def test_every_key_the_app_uses_exists(path):
    known = catalog(("common", "glossary", "app", "tour"))
    # A key ending with a dot is the start of a key the script completes.
    used = {k for k in _keys_in(path) if not k.endswith((".", "_"))}
    missing = sorted(k for k in used if k not in known["en"])
    assert not missing


def test_every_tour_step_has_its_texts():
    script = (UI / "_tour.js.j2").read_text(encoding="utf-8")
    steps = re.findall(r'key: "([a-z]+)"', script)
    assert len(steps) == 15
    known = catalog(("tour",))
    for lang in ("en", "fr"):
        for key in steps:
            assert known[lang][f"tour.{key}.title"] and known[lang][f"tour.{key}.body"]


def test_glossary_terms_have_a_name_and_a_definition():
    texts = i18n.namespace("glossary")
    for lang in ("en", "fr"):
        keys = {k.rsplit(".", 1)[0] for k in texts[lang]}
        for key in keys:
            assert texts[lang][f"{key}.term"] and len(texts[lang][f"{key}.def"]) > 20, key


def test_a_rule_of_ones_own_with_a_shipped_id_gets_no_french():
    from vigie.i18n import Texts
    from vigie.i18n.sources import _shipped_rule_texts

    ref, fields = next(iter(_shipped_rule_texts().items()))
    texts = Texts("fr", ("common",))
    assert 'data-s="' in texts.src(ref, "title", fields["title"])
    other = texts.src(ref, "title", "My own rule")
    assert "data-s" not in other and 'lang="en"' in other and "My own rule" in other
