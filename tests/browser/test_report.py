"""The report page with grouped cards in the browser: switched to French, searched, and
live as vigie watch rewrites it."""

import re
from datetime import timedelta

from flood_logs import (
    START,
    decoy,
    decoys_take_every_card,
    lost_in_the_middle,
    new_users,
)
from report.conftest import BRUTE_FORCE_SOURCES, GENERATED_AT
from report.test_lang import ENGLISH
from vigie.analysis import analyze
from vigie.report import builder, render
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


def opened(browser, page_file, **options):
    """A tab on ``page_file``, and the script errors it logs."""
    context = browser.new_context(
        viewport={"width": 1280, "height": 900}, locale="en-US", reduced_motion="reduce", **options
    )
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(page_file.as_uri())
    return context, page, errors


def search(page, words, count):
    page.fill("#q", words)
    page.wait_for_function(f"() => document.querySelector('#count').textContent === {count!r}")


def test_the_search_finds_an_alert_of_a_source_without_a_card(browser, tmp_path):
    """The flood of the second review: decoys take the 25 cards of the rule, and web01,
    whose second account is the backdoor, has none. Its alerts are lines of the card that
    lists the rule's sources, which the search finds."""
    page_file = tmp_path / "report.html"
    report = page_of(tmp_path, "logs", decoys_take_every_card())
    page_file.write_text(render_html(report), encoding="utf-8")
    context, page, errors = opened(browser, page_file)
    assert page.locator("#count").text_content() == "Showing 25 of 25 cards"
    search(page, "backdoor", "Showing 0 of 25 cards, and 1 source found in the lists of sources")
    listing = page.locator(".sources-card")
    assert listing.is_visible() and page.locator("#empty").is_hidden()
    listing.locator(".why").click()
    page.wait_for_function("() => document.querySelector('.sources-card.is-open')")
    lines = listing.locator("table.alert-rows tbody tr:not([hidden])")
    assert lines.count() == 1
    lines.first.scroll_into_view_if_needed()
    lines.first.wait_for(state="visible")
    assert lines.first.text_content().startswith(
        "host = web012024-03-10 01:05:30Zauth.log:34new user: name=backdoor,"
    )
    # Its source is found in the list, by its line.
    sources = listing.locator("table.sources tbody tr:not([hidden])")
    assert sources.count() == 1 and "host = web01" in sources.first.text_content()
    # Two words in two fields: the source of a line, and its event.
    search(
        page, "web01 backdoor", "Showing 0 of 25 cards, and 1 source found in the lists of sources"
    )
    assert lines.count() == 1 and "name=backdoor" in lines.first.text_content()
    # The lines of a card do not repeat its host: the search finds a line by it all the same.
    busy = page.locator('article.grouped-card[data-hosts="busy02"]')
    search(page, "busy02 svc2024", "Showing 1 of 25 cards")
    busy.locator(".why").click()
    page.wait_for_function("() => document.querySelector('.grouped-card.is-open')")
    shown = busy.locator("table.alert-rows tbody tr:not([hidden])")
    shown.first.wait_for(state="visible")
    assert shown.count() == 1 and "name=svc2024" in shown.first.text_content()
    # In French.
    page.fill("#q", "")
    page.wait_for_function("() => document.querySelector('#clear').hidden")
    page.click("#lang-btn")
    page.check('input[name="vigie-lang"][value="fr"]')
    page.wait_for_function("() => document.documentElement.lang === 'fr'")
    page.keyboard.press("Escape")
    text = page.evaluate(SHOWN_TEXT)
    assert {word for word in re.findall(r"[^\W\d_]+", text.lower())} & ENGLISH == set()
    assert "Les 3 alertes des sources sans fiche, chacune sur une ligne" in text
    search(
        page, "backdoor", "0 fiche affichée sur 25, et 1 source trouvée dans les listes de sources"
    )
    assert lines.count() == 1 and "name=backdoor" in lines.first.text_content()
    assert errors == []
    context.close()


def test_a_line_that_says_what_a_list_leaves_out_is_never_a_match(browser, tmp_path, monkeypatch):
    """A list of 31 sources that keeps 4: the line between them says 27 are not listed.
    It stays, and is no source found."""
    monkeypatch.setattr(builder, "SOURCES_PER_RULE", 4)
    monkeypatch.setattr(render, "SOURCES_PER_RULE", 4)
    page_file = tmp_path / "report.html"
    report = page_of(tmp_path, "logs", lost_in_the_middle(), cards_per_rule=2)
    page_file.write_text(render_html(report), encoding="utf-8")
    context, page, errors = opened(browser, page_file)
    listing = page.locator(".sources-card")
    gap = listing.locator("table.sources tr.gap")
    assert gap.count() == 1 and "27 sources are not listed here." in gap.first.text_content()
    rows = listing.locator("table.sources tbody tr:not(.gap):not([hidden])")
    assert rows.count() == 4
    # A word only the gap line has: no source is found, and every row stays.
    search(page, "listed", "Showing 0 of 2 cards")
    assert listing.is_visible() and rows.count() == 4
    assert listing.locator("table.sources tr.gap:not([hidden])").count() == 1
    # A source: its row, and the gap line, which no search hides.
    search(page, decoy(0), "Showing 1 of 2 cards, and 1 source found in the lists of sources")
    assert rows.count() == 1 and decoy(0) in rows.first.text_content()
    assert listing.locator("table.sources tr.gap:not([hidden])").count() == 1
    assert errors == []
    context.close()
