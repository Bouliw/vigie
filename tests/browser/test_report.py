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
    useradd,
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
    assert "Les 3 alertes des sources listées sans fiche, chacune sur une ligne" in text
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


def toast_text(page):
    page.wait_for_function("() => document.querySelector('#toast').classList.contains('is-on')")
    return page.locator("#toast span").text_content()


def test_a_live_page_marks_the_new_alert_of_a_card_that_had_none_listed(browser, tmp_path):
    """vigie watch rewrites the page. A source whose one alert had a card gets a second:
    its card now lists both, and only the second is new; so is a rule that passes its
    cards per rule. A source without a card is new again when its count grows."""
    page_file = tmp_path / "report.html"
    accounts = [
        useradd(START + timedelta(minutes=i), "web01", f"svc{i}", 2000 + i) for i in range(5)
    ]
    second = START + timedelta(minutes=5)
    first_of = "".join(accounts) + useradd(second, "web02", "first", 3000)
    live_page(page_of(tmp_path, "one", first_of, cards_per_rule=2), page_file)
    context, page, errors = opened(browser, page_file)
    assert page.locator(".new-badge").count() == 0
    both = first_of + useradd(second + timedelta(minutes=1), "web02", "backdoor", 3001)
    live_page(page_of(tmp_path, "two", both, cards_per_rule=2), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    new_lines = page.locator("table.alert-rows tr.is-new")
    assert new_lines.count() == 1 and "name=backdoor" in new_lines.first.text_content()
    assert new_lines.first.locator(".new-badge").count() == 1
    rows = page.locator("table.sources tr.is-new")  # web02 has 2 alerts now
    assert rows.count() == 1 and "host = web02" in rows.first.text_content()
    card = page.locator('article.grouped-card[data-hosts="web02"]')
    assert card.locator(".card-title + .new-badge").count() == 1
    # A rule of 24 alerts, a card each (on a page of its own), gets a 25th, then a 26th:
    # one card lists them all. The 26th is new; the 25th, marked new as a card less than a
    # minute before, keeps its mark as a line.
    page_file = tmp_path / "users.html"
    live_page(page_of(tmp_path, "u24", new_users(24)), page_file)
    page.goto(page_file.as_uri())
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    live_page(page_of(tmp_path, "u25", new_users(25)), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    assert page.locator("article.card:not(.sources-card)").count() == 25
    assert page.locator("article.card.is-new").count() == 1
    assert "name=svc024" in page.locator("article.card.is-new").text_content()
    live_page(page_of(tmp_path, "u26", new_users(26)), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    new_lines = page.locator("table.alert-rows tr.is-new")
    assert [re.search(r"name=(\w+)", text)[1] for text in new_lines.all_text_contents()] == [
        "svc024",
        "svc025",
    ]
    assert page.locator("table.alert-rows tbody tr").count() == 26
    # A source without a card gets a third alert: its row and its line are new (on a page
    # of its own, where nothing else is new).
    flood = decoys_take_every_card()
    page_file = tmp_path / "decoys.html"
    live_page(page_of(tmp_path, "decoys", flood), page_file)
    page.goto(page_file.as_uri())
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    assert page.locator(".new-badge").count() == 0
    # Appended to the log, as vigie watch reads it, though it happened between two others.
    third = useradd(START + timedelta(seconds=335), "web01", "third", 2100)
    grown = flood + third
    live_page(page_of(tmp_path, "grown", grown), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    rows = page.locator("table.sources tr.is-new")
    assert rows.count() == 1 and "host = web01" in rows.first.text_content()
    new_lines = page.locator(".sources-card table.alert-rows tr.is-new")
    assert new_lines.count() == 1 and "name=third" in new_lines.first.text_content()
    assert page.locator(".sources-card .card-title + .new-badge").count() == 1
    assert errors == []
    context.close()


# Storage that holds at most localStorage["quota"] characters a value, as a full one would,
# and, as one too full for them would, no state with the lines of a page (localStorage
# "lean") or with anything of the page (localStorage "nomem").
QUOTA = """(() => {
  const set = Storage.prototype.setItem;
  Storage.prototype.setItem = function (key, value) {
    const quota = Number(localStorage.getItem("quota") || "Infinity");
    const text = String(value);
    if (this === sessionStorage && (text.length > quota ||
        (localStorage.getItem("lean") && text.indexOf('"lines":"') >= 0) ||
        (localStorage.getItem("nomem") && text.indexOf('"mem":') >= 0))) {
      throw new DOMException("full", "QuotaExceededError");
    }
    return set.call(this, key, value);
  };
})();"""


def stored(page):
    return page.evaluate(
        "() => JSON.parse(sessionStorage.getItem('vigie:' + location.pathname) || 'null')"
    )


def test_a_live_page_whose_state_fills_the_storage_marks_nothing_old_as_new(browser, tmp_path):
    """A flood of lines can fill the storage of the tab. The page then keeps what is small
    (its cards and the alerts of each rule) and marks no line, rather than keeping an older
    state that marks old alerts as new again; past that, it keeps nothing."""
    page_file = tmp_path / "report.html"
    live_page(page_of(tmp_path, "u3000", new_users(3000), cards_per_rule=2), page_file)
    context = browser.new_context(viewport={"width": 1280, "height": 900}, locale="en-US")
    context.add_init_script(QUOTA)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(page_file.as_uri())
    page.evaluate("() => localStorage.setItem('quota', '4000')")
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    kept = stored(page)
    assert kept["live"] and kept["mem"]["lines"] is None and kept["mem"]["cards"]
    # The same page again: nothing is new.
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    assert page.locator(".is-new").count() == 0
    # An alert more: counted, though no line is marked; a new card is still marked.
    more = new_users(3001) + useradd(START, "db01", "svc", 9000)
    live_page(page_of(tmp_path, "u3001", more, cards_per_rule=2), page_file)
    page.reload()
    assert toast_text(page) == "2 new alerts"
    assert page.locator("tr.is-new").count() == 0
    assert page.locator('article.card[data-hosts="db01"] .new-badge').count() == 1
    # Room for nothing: nothing is kept, and the next page marks nothing.
    page.evaluate("() => localStorage.setItem('quota', '10')")
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    assert stored(page) is None
    live_page(page_of(tmp_path, "u3002", new_users(3002), cards_per_rule=2), page_file)
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    assert page.locator(".is-new").count() == 0
    # Room for the filters, the search and the opened cards, but for nothing of the page:
    # they stay, and the next page marks nothing.
    page.evaluate("() => { localStorage.removeItem('quota'); localStorage.setItem('nomem', '1'); }")
    search(page, "svc2999", "Showing 1 of 1 card")
    page.locator("article.grouped-card .why").click()
    page.wait_for_function("() => document.querySelector('.grouped-card.is-open')")
    kept = stored(page)
    assert kept["q"] == "svc2999" and kept["open"] and "mem" not in kept
    live_page(page_of(tmp_path, "u3003", new_users(3003), cards_per_rule=2), page_file)
    page.reload()
    page.wait_for_function("() => document.querySelector('#count').textContent !== ''")
    assert page.locator("#q").input_value() == "svc2999"
    assert page.locator("article.grouped-card.is-open").count() == 1
    assert page.locator(".is-new").count() == 0
    assert errors == []
    context.close()


def test_a_search_hides_the_gap_lines_of_the_sources_it_does_not_show(
    browser, tmp_path, monkeypatch
):
    """Ten hosts without a card have three accounts each, and the page lists two of them
    each: the line that counts the one left out names its host. A search shows the gap
    lines of the sources it shows a line of, and only those (it showed every one)."""
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 1)
    monkeypatch.setattr(render, "ROWS_PER_RULE", 1)
    hosts = (
        [f"h{index:02d}" for index in range(5)]
        + ["web01"]
        + [f"h{index:02d}" for index in range(5, 11)]
    )
    log, minute = "", 0
    for host in hosts:
        for name in ("backdoor", "svc", "svc") if host == "web01" else ("svc", "svc", "svc"):
            when = START + timedelta(minutes=minute)
            log += useradd(when, host, f"{name}{minute}", 2000 + minute)
            minute += 1
    page_file = tmp_path / "report.html"
    page_file.write_text(render_html(page_of(tmp_path, "logs", log, cards_per_rule=2)), "utf-8")
    context, page, errors = opened(browser, page_file)
    listing = page.locator(".sources-card")
    listing.locator(".why").click()
    page.wait_for_function("() => document.querySelector('.sources-card.is-open')")
    lines = listing.locator("table.alert-rows tbody tr:not(.gap):not([hidden])")
    gaps = listing.locator("table.alert-rows tr.gap:not([hidden])")
    assert lines.count() == 2 * 10 and gaps.count() == 10
    assert gaps.first.text_content().startswith("host = h011 alert of this source, from")
    found = "Showing 0 of 2 cards, and 1 source found in the lists of sources"

    def narrowed(words, count, shown):
        page.fill("#q", words)
        page.wait_for_function(
            """([count, shown]) => document.querySelector('#count').textContent === count &&
              [...document.querySelectorAll('.sources-card table.alert-rows tbody tr:not(.gap)')]
                .filter(row => !row.hidden).length === shown""",
            arg=[count, shown],
        )

    narrowed("backdoor", found, 1)
    assert "name=backdoor" in lines.first.text_content()
    assert gaps.count() == 1 and gaps.first.text_content().startswith("host = web01")
    narrowed("web01", found, 2)
    assert gaps.count() == 1 and gaps.first.text_content().startswith("host = web01")
    # A word in no line keeps every line, and every gap line.
    narrowed("listed", "Showing 2 of 2 cards", 20)
    assert gaps.count() == 10
    narrowed("h03", found, 2)
    assert gaps.count() == 1 and gaps.first.text_content().startswith("host = h03")
    narrowed("", "Showing 2 of 2 cards", 20)
    assert gaps.count() == 10
    assert errors == []
    context.close()


def names(page, selector):
    """The account names of the lines ``selector`` finds, with a star when marked new."""
    return page.eval_on_selector_all(
        selector,
        """rows => rows.map(row => row.querySelector('.event').textContent.match(/name=(\\w+)/)[1]
          + (row.classList.contains('is-new') ? '*' : ''))""",
    )


def marked_cards(page):
    """The hosts of the cards marked new, LIST for a list of sources."""
    return page.eval_on_selector_all(
        "article.card.is-new",
        "cards => cards.map(c => c.classList.contains('sources-card') ? 'LIST' : c.dataset.hosts)",
    )


def accounts(tmp_path, name, made, **options):
    """A report of accounts made one minute apart: ``made`` holds (host, name) pairs."""
    log = "".join(
        useradd(START + timedelta(minutes=minute), host, account, 2000 + minute)
        for minute, (host, account) in enumerate(made)
    )
    return page_of(tmp_path, name, log, **options)


def test_a_live_page_marks_no_old_alert_a_shift_of_the_lines_brings_into_view(
    browser, tmp_path, monkeypatch
):
    """The limits of a page, scaled down: 4 sources listed, 6 lines. B, busiest, has a card
    that lists b0, b1 and b9. A new source makes T1 leave the list, which gives B more
    lines: b8, an old alert, comes into view, and is not new; when B gains an alert, that
    one is."""
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 6)
    monkeypatch.setattr(render, "ROWS_PER_RULE", 6)
    monkeypatch.setattr(builder, "SOURCES_PER_RULE", 4)
    monkeypatch.setattr(render, "SOURCES_PER_RULE", 4)
    made = [("B", f"b{index}") for index in range(10)]
    made += [("H2", "h2"), ("M", "m"), ("T1", "t1a"), ("T1", "t1b"), ("T2", "t2")]
    page_file = tmp_path / "report.html"
    live_page(accounts(tmp_path, "v1", made, cards_per_rule=2), page_file)
    context, page, errors = opened(browser, page_file)
    b_lines = 'article.grouped-card[data-hosts="B"] table.alert-rows tbody tr:not(.gap)'
    assert names(page, b_lines) == ["b0", "b1", "b9"]
    live_page(accounts(tmp_path, "v2", [*made, ("N", "n")], cards_per_rule=2), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    assert names(page, b_lines) == ["b0", "b1", "b8", "b9"]
    assert page.locator("table.alert-rows tr.is-new").count() == 0
    assert sorted(marked_cards(page)) == ["LIST", "N"]
    new_rows = page.locator("table.sources tr.is-new")
    assert new_rows.count() == 1 and "host = N" in new_rows.first.text_content()
    live_page(
        accounts(tmp_path, "v3", [*made, ("N", "n"), ("B", "b10")], cards_per_rule=2), page_file
    )
    page.reload()
    assert toast_text(page) == "1 new alert"
    assert names(page, b_lines) == ["b0", "b1", "b9", "b10*"]
    assert "B" in marked_cards(page)
    assert errors == []
    context.close()


def test_a_live_page_tells_a_card_that_moves_from_a_new_alert(browser, tmp_path):
    """Three cards per rule. A, B and C have an alert each, a card each; D's makes the rule
    list its sources: A, B and D get the cards, C a line. Then D gains one: C gets a
    card, B loses its own. Only D's alerts are new, with the lines of the page before or
    without them (a storage too full for them)."""
    for lean in (False, True):
        page_file = tmp_path / f"report-{lean}.html"
        made = [("A", "a1"), ("B", "b1"), ("C", "c1")]
        live_page(accounts(tmp_path, f"v1-{lean}", made, cards_per_rule=3), page_file)
        context = browser.new_context(locale="en-US", reduced_motion="reduce")
        context.add_init_script(QUOTA)
        page = context.new_page()
        errors = []
        page.on("pageerror", lambda error, errors=errors: errors.append(str(error)))
        page.goto(page_file.as_uri())
        made.append(("D", "d1"))
        live_page(accounts(tmp_path, f"v2-{lean}", made, cards_per_rule=3), page_file)
        page.reload()
        assert toast_text(page) == "1 new alert"
        assert sorted(marked_cards(page)) == ["D", "LIST"]
        new_rows = page.locator("table.sources tr.is-new")
        assert new_rows.count() == 1 and "host = D" in new_rows.first.text_content()
        # A minute later, as the marks of the page before are gone.
        page.evaluate("() => { const real = Date.now; Date.now = () => real() + 120000; }")
        if lean:
            page.evaluate("() => localStorage.setItem('lean', '1')")
        made.append(("D", "d2"))
        live_page(accounts(tmp_path, f"v3-{lean}", made, cards_per_rule=3), page_file)
        page.reload()
        assert toast_text(page) == "1 new alert"
        assert stored(page)["mem"]["lines"] is None if lean else True
        cards = page.locator("article.card:not(.sources-card)")
        assert sorted(cards.evaluate_all("cs => cs.map(c => c.dataset.hosts)")) == ["A", "C", "D"]
        if lean:
            assert marked_cards(page) == ["D"] and page.locator("tr.is-new").count() == 0
        else:
            assert sorted(marked_cards(page)) == ["D", "LIST"]
            assert names(page, "table.alert-rows tr.is-new") == ["d2*"]
            new_rows = page.locator("table.sources tr.is-new")
            assert new_rows.count() == 1 and "host = D" in new_rows.first.text_content()
        assert errors == []
        context.close()


def test_a_live_page_marks_the_new_line_of_a_rule_that_passes_its_cards(browser, tmp_path):
    """Two cards per rule: A and B have an alert each, a card each. C's, made between theirs
    but read last, makes the rule list its sources; C gets no card. The list is not new
    as a whole: its line and its row for C are, and nothing of A or B."""
    page_file = tmp_path / "report.html"
    made = [("A", "a1"), ("X", "x"), ("B", "b1")]
    log = "".join(
        useradd(START + timedelta(minutes=minute), host, account, 2000 + minute)
        for minute, (host, account) in enumerate(made)
        if host != "X"
    )
    live_page(page_of(tmp_path, "v1", log, cards_per_rule=2), page_file)
    context, page, errors = opened(browser, page_file)
    late = useradd(START + timedelta(minutes=1), "C", "c1", 2001)
    live_page(page_of(tmp_path, "v2", log + late, cards_per_rule=2), page_file)
    page.reload()
    assert toast_text(page) == "1 new alert"
    listing = page.locator(".sources-card")
    assert listing.locator(".card-title + .new-badge").count() == 1
    assert names(page, ".sources-card table.alert-rows tbody tr") == ["c1*"]
    new_rows = page.locator("table.sources tr.is-new")
    assert new_rows.count() == 1 and "host = C" in new_rows.first.text_content()
    assert marked_cards(page) == ["LIST"]
    assert errors == []
    context.close()
