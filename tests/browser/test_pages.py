"""The assessment page, opened on its own, with hostile text in the questionnaire."""

import csv
from pathlib import Path

from vigie.cli import main

SECTORS = Path(__file__).parents[2] / "src" / "vigie" / "demo" / "sectors"
HOSTILE = '"><img src=x onerror="window.__pwned=1">[[mfa]] [[@attack_mitigations|click]] '


def hostile_assessment(tmp_path):
    """The bank's answered questionnaire, every control renamed with markup and marks."""
    with (SECTORS / "bank" / "assessment.csv").open(encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    for row in rows:
        row["control"] = HOSTILE + row["control"]
        row["notes"] = HOSTILE
    answers = tmp_path / "answers.csv"
    with answers.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    out = tmp_path / "out"
    assert (
        main(["assess", str(answers), "--format", "html", "--no-open", "--plain", "-o", str(out)])
        == 0
    )
    return out / "assessment.html"


def test_hostile_titles_stay_text_in_both_languages(browser, tmp_path):
    page_file = hostile_assessment(tmp_path)
    context = browser.new_context(viewport={"width": 1280, "height": 900})
    page = context.new_page()
    dialogs = []
    page.on("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
    page.goto(page_file.as_uri())
    page.locator("#chain-list .node").first.wait_for()

    def check():
        assert page.evaluate("() => window.__pwned") is None
        assert page.locator("main img").count() == 0
        # No glossary button nor MITRE link made from the data's brackets.
        assert page.locator('.term[data-term="mfa"]').count() == 0
        links = (
            "() => [...document.querySelectorAll('a')]"
            ".filter(a => a.textContent.trim() === 'click').length"
        )
        assert page.evaluate(links) == 0
        # The text itself is shown as written.
        assert page.get_by_text("[[mfa]]").first.count() == 1

    check()
    for lang in ("fr", "en"):
        page.click("#lang-btn")
        page.check(f'input[name="vigie-lang"][value="{lang}"]')
        page.wait_for_function("(l) => document.documentElement.lang === l", arg=lang)
        page.keyboard.press("Escape")
        check()
    # Every control's drawer and the priorities, where titles are written again.
    page.locator("#priorities").scroll_into_view_if_needed()
    page.locator("#chain-list .node").first.click()
    page.locator("#drawer").wait_for()
    check()
    assert dialogs == []
    context.close()
