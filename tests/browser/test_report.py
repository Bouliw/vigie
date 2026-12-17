"""The report page with grouped cards, switched to French in the browser."""

import re

from report.conftest import BRUTE_FORCE_SOURCES, GENERATED_AT
from report.test_lang import ENGLISH
from vigie.analysis import analyze
from vigie.report.builder import build_report
from vigie.report.render import render_html

# The text a reader sees, without what the page keeps in English on purpose.
SHOWN_TEXT = """() => {
  const kept = "script, style, svg, code, kbd, [data-s], [lang=en]:not(html), "
    + ".ev-text, .event, .idref, .id";
  const parts = [];
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    if (!node.parentElement.closest(kept)) { parts.push(node.textContent); }
  }
  return parts.join(" ");
}"""


def grouped_page(tmp_path):
    """A SYNTHETIC auth.log: three addresses, nine brute force alerts, two cards per rule."""
    lines = []
    for minute, (address, count) in zip((0, 10, 20), BRUTE_FORCE_SOURCES.items(), strict=True):
        lines += [
            f"Mar 10 09:{minute + i // 60:02d}:{i % 60:02d} web01 sshd[1]: "
            f"Failed password for root from {address} port {4000 + i} ssh2"
            for i in range(count)
        ]
    (tmp_path / "auth.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = build_report(
        analyze(tmp_path / "auth.log", year=2024),
        generated_at=GENERATED_AT,
        cards_per_rule=2,
        full_timeline=True,
        timeline_limit=7,
    )
    page_file = tmp_path / "report.html"
    page_file.write_text(render_html(report), encoding="utf-8")
    return page_file


def test_grouped_report_switches_to_french(browser, tmp_path):
    context = browser.new_context(viewport={"width": 1280, "height": 900}, locale="en-US")
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(grouped_page(tmp_path).as_uri())
    assert page.locator("#count").text_content() == "Showing 3 of 3 cards"
    page.click("#lang-btn")
    page.check('input[name="vigie-lang"][value="fr"]')
    page.wait_for_function("() => document.documentElement.lang === 'fr'")
    page.keyboard.press("Escape")
    text = page.evaluate(SHOWN_TEXT)
    assert {word for word in re.findall(r"[^\W\d_]+", text.lower())} & ENGLISH == set()
    for said in (
        "1 règle a levé plus de 2 alertes",
        "Sans fiche",
        "Alerte 6 sur 6",
        "les 4 premiers et les 3 derniers",
        "83 événements, du",
    ):
        assert said in text
    assert page.locator("#count").text_content() == "3 fiches affichées sur 3"
    # The search box finds a source in the list of the rule's sources.
    page.fill("#q", "198.51.100.7")
    page.wait_for_function("() => document.querySelector('#count').textContent.startsWith('1 ')")
    assert page.locator("#count").text_content() == "1 fiche affichée sur 3"
    assert page.locator(".sources-card table.sources tbody tr:not([hidden])").count() == 1
    assert errors == []
    context.close()
