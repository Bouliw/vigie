"""The report page with grouped cards in the browser: switched to French, searched, and
live as vigie watch rewrites it."""

import re
from datetime import timedelta

from flood_logs import START, lost_in_the_middle, new_users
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
    assert page.locator("#count").text_content() == "Showing 2 of 2 cards"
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
    assert page.locator("#count").text_content() == "2 fiches affichées sur 2"
    # The search box finds a source in the list of the rule's sources, which has no card:
    # the list shows its row only, the count of cards of alerts falls to none, and the
    # count says the list has it.
    page.fill("#q", "198.51.100.7")
    page.wait_for_function("() => document.querySelector('#count').textContent.startsWith('0 ')")
    assert page.locator("#count").text_content() == (
        "0 fiche affichée sur 2, et 1 source trouvée dans les listes de sources"
    )
    assert page.locator(".sources-card:not([hidden])").count() == 1
    assert page.locator(".sources-card table.sources tbody tr:not([hidden])").count() == 1
    assert page.locator("#empty").is_hidden()
    assert errors == []
    context.close()


def page_of(tmp_path, name, log, **options):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "auth.log").write_text(log, encoding="utf-8")
    report = build_report(analyze(folder, year=2024), generated_at=GENERATED_AT, **options)
    return report


def test_the_search_finds_an_alert_in_the_lines_of_a_grouped_card(browser, tmp_path):
    """The flood of the review: 5,001 accounts made on one host, the backdoor in the middle.
    When a grouped card showed the evidence of 3 of them, the search found nothing."""
    page_file = tmp_path / "report.html"
    page_file.write_text(render_html(page_of(tmp_path, "logs", new_users())), encoding="utf-8")
    context = browser.new_context(
        viewport={"width": 1280, "height": 900}, locale="en-US", reduced_motion="reduce"
    )
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(page_file.as_uri())
    assert page.locator("#count").text_content() == "Showing 1 of 1 card"
    page.fill("#q", "backdoor")
    page.wait_for_function("() => document.querySelector('#clear').hidden === false")
    page.wait_for_timeout(300)
    card = page.locator("article.grouped-card")
    assert card.is_visible() and page.locator("#empty").is_hidden()
    assert page.locator("#count").text_content() == "Showing 1 of 1 card"
    card.locator(".why").click()
    page.wait_for_function("() => document.querySelector('.grouped-card.is-open')")
    lines = card.locator("table.alert-rows tbody tr:not([hidden])")
    assert lines.count() == 1
    lines.first.scroll_into_view_if_needed()
    assert lines.first.is_visible()
    assert "new user: name=backdoor, UID=4500" in lines.first.inner_text()
    # A word in no line, nor anywhere else, empties the page.
    page.fill("#q", "no-such-word-anywhere")
    page.wait_for_function("() => !document.querySelector('#empty').hidden")
    assert "No alert matches these filters" in page.locator("#empty").inner_text()
    page.fill("#q", "")
    page.wait_for_function("() => document.querySelector('#empty').hidden")
    assert card.locator("table.alert-rows tbody tr:not([hidden])").count() == 5001
    assert errors == []
    context.close()


def live_page(report, page_file):
    report.watch_started, report.refresh = GENERATED_AT, 3600
    page_file.write_text(render_html(report), encoding="utf-8")


def test_a_live_page_marks_new_lines_by_their_id_not_their_place(browser, tmp_path):
    """vigie watch rewrites the page: the lines that appear are new, not those that moved."""
    flood = lost_in_the_middle()
    earlier = START - timedelta(hours=1)
    burst = "".join(  # a new source, first seen before all the others: every row moves
        f"{earlier:%b} {earlier.day:2d} {earlier:%H:%M}:{i:02d} web01 sshd[1]: Failed password "
        f"for root from 192.0.2.99 port {5000 + i} ssh2\n"
        for i in range(20)
    )
    page_file = tmp_path / "report.html"
    live_page(page_of(tmp_path, "before", flood, elsewhere="watch"), page_file)
    context = browser.new_context(viewport={"width": 1280, "height": 900}, locale="en-US")
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(page_file.as_uri())
    assert page.locator(".new-badge").count() == 0
    live_page(page_of(tmp_path, "after", burst + flood, elsewhere="watch"), page_file)
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    new_lines = page.locator("table.sources tr.is-new")
    assert new_lines.count() == 1
    assert "src_ip = 192.0.2.99" in new_lines.first.text_content()
    assert new_lines.first.locator(".new-badge").count() == 1
    assert page.locator(".sources-card .card-title + .new-badge").count() == 1
    # The alerts of a grouped card: the one added is new, the 30 before it are not.
    live_page(page_of(tmp_path, "u30", new_users(30), cards_per_rule=2), page_file)
    page.reload()
    live_page(page_of(tmp_path, "u31", new_users(31), cards_per_rule=2), page_file)
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    new_lines = page.locator("table.alert-rows tr.is-new")
    assert new_lines.count() == 1 and "name=svc030" in new_lines.first.text_content()
    assert page.locator("table.alert-rows tbody tr").count() == 31
    assert errors == []
    context.close()
