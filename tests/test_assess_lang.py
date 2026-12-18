"""The assessment page and its summary in English and in French."""

import json
import re
from pathlib import Path

import pytest

from vigie.cli import main
from vigie.i18n import namespace

TEMPLATES = Path(__file__).parents[1] / "src" / "vigie" / "report" / "templates"
KEY = re.compile(r"""["']((?:assess|common|glossary)\.[a-z0-9_.]+)["']""")


def page_json(html, element_id):
    match = re.search(rf'<script type="application/json" id="{element_id}">(.*?)</script>', html)
    return json.loads(match.group(1))


@pytest.fixture(scope="module")
def written(tmp_path_factory):
    """The sample assessment, written once in each language."""
    pages = {}
    for lang in ("en", "fr"):
        out = tmp_path_factory.mktemp(lang)
        args = ["assess", "--demo", "--no-open", "--plain", "--format", "html,md", "-o", str(out)]
        assert main([*args, "--lang", lang]) == 0
        pages[lang] = {
            "html": (out / "assessment.html").read_text(encoding="utf-8"),
            "md": (out / "assessment.md").read_text(encoding="utf-8"),
        }
    return pages


def test_every_text_the_page_names_is_in_both_languages():
    known = {lang: set() for lang in ("en", "fr")}
    for name in ("common", "glossary", "assess"):
        for lang in known:
            known[lang] |= {f"{name}.{key}" for key in namespace(name)[lang]}
    used = set()
    for name in ("assessment.html.j2", "_assess.js.j2"):
        source = (TEMPLATES / name).read_text(encoding="utf-8")
        # Keys built from a value ("assess.level." + n) end with a dot: checked below.
        used |= {key for key in KEY.findall(source) if not key.endswith((".", "_"))}
    assert len(used) > 150
    for lang in known:
        assert sorted(used - known[lang]) == [], lang
    for level in range(6):
        assert f"assess.level.{level}" in known["en"] and f"assess.level.{level}" in known["fr"]


def test_english_is_the_default(written):
    html = written["en"]["html"]
    assert '<html lang="en"' in html
    assert page_json(html, "vigie-i18n")["lang"] == "en"
    assert written["en"]["md"].startswith("# Sample organization (demo)")


def test_french_page_and_summary(written):
    html = written["fr"]["html"]
    assert '<html lang="fr"' in html
    assert "<title>Organisation fictive (démo) · Vigie</title>" in html
    texts = page_json(html, "vigie-i18n")
    # The page carries both languages, to switch in place.
    assert texts["lang"] == "fr"
    assert texts["en"]["assess.prio.title"] == "What to raise first"
    assert texts["fr"]["assess.prio.title"] == "Ce qu'il faut renforcer en premier"
    md = written["fr"]["md"]
    assert md.startswith("# Organisation fictive (démo)")
    assert "Indice d'exposition\u00a0:" in md
    assert "Exposure index" not in md


def test_mitre_texts_stay_english_until_asked(written):
    html = written["fr"]["html"]
    # The French of the MITRE names the page shows travels with it, for the menu to switch.
    assert page_json(html, "vigie-sources")["TA0001"]["name"] == "Accès initial"
    assert "Initial Access" in written["fr"]["md"]


def test_a_sector_example_in_french(tmp_path):
    out = tmp_path / "bank"
    args = ["assess", "--demo", "bank", "--lang", "fr", "--no-open", "--plain", "--format", "md"]
    assert main([*args, "-o", str(out)]) == 0
    assert (out / "assessment.md").read_text(encoding="utf-8").startswith("# Banque fictive (démo)")


def test_an_unknown_language_is_refused(capsys, tmp_path):
    # en, fr, or a language a pack adds: here no pack, so not "de".
    assert main(["assess", "--demo", "--lang", "de", "--no-open", "-o", str(tmp_path)]) == 2
    assert "--lang 'de' is not a language of Vigie or of the pack" in capsys.readouterr().err


@pytest.mark.parametrize("key", ["assess.hero.blocked", "assess.chain.blocked_html"])
def test_brackets_in_the_data_are_not_read_as_marks(key):
    from vigie.assess.render import _prose
    from vigie.i18n import Texts

    texts = Texts("en", ("common", "glossary", "assess"))
    hostile = '"><img src=x>[[mfa]] [[@attack_mitigations|click]]'
    html = str(_prose(texts, key, fw="ATT&CK", stage=hostile))
    # The catalog's own mark is a glossary button…
    assert 'data-term="easiest_path"' in html
    # …the data's brackets stay text, escaped.
    assert "&#91;&#91;mfa]]" in html and "&#91;&#91;@attack_mitigations|click]]" in html
    assert 'data-term="mfa"' not in html and "attack.mitre.org" not in html
    assert "<img" not in html
