"""Grouped cards of a rule that matches single events list their alerts, one line each, so
an alert drowned among thousands of others on the same host stays on the HTML and
Markdown pages; past the limits of a page, what it leaves out is counted and the page
says where it is. Every log here is SYNTHETIC (tests/flood_logs.py)."""

import dataclasses
import json
import random
import re
import time
from datetime import timedelta

import pytest

from flood_logs import (
    ATTACKER,
    START,
    decoys_take_every_card,
    lost_in_the_middle,
    new_users,
    past_the_listed_sources,
    useradd,
)
from vigie.analysis import analyze
from vigie.attack import AttackMapping
from vigie.cli import main
from vigie.models import RuleMeta
from vigie.owasp import OwaspMapping
from vigie.report import builder, render
from vigie.report.builder import AlertCard, AlertView, EventView, build_report
from vigie.report.render import (
    alert_anchors,
    html_view,
    line_ids,
    render_html,
    render_json,
    render_markdown,
    source_row_ids,
)

from .conftest import GENERATED_AT, visible_text

NEEDLE = "name=backdoor"


def empty_state(html):
    """The text the page shows when the filters leave no card."""
    return visible_text(html.split('id="empty" hidden>')[1].split("</div>")[0])


def report_of(folder, **options):
    return build_report(analyze(folder, year=2024), generated_at=GENERATED_AT, **options)


def logs(tmp_path, text, name="logs"):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "auth.log").write_text(text, encoding="utf-8")
    return folder


@pytest.fixture
def few_rows(monkeypatch):
    """A page that lists at most 100 alerts per grouped rule, one line each."""
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 100)
    monkeypatch.setattr(render, "ROWS_PER_RULE", 100)


# --- How the lines are shared out ---------------------------------------------------------


def test_shares_give_small_cards_all_their_lines_and_split_the_rest():
    assert builder._shares([5, 100, 3], 50) == [5, 42, 3]
    assert builder._shares([10, 10], 100) == [10, 10]
    assert builder._shares([7, 7, 7], 10) == [3, 3, 4]
    assert builder._shares([], 10) == []
    rng = random.Random(7)
    for _ in range(200):
        sizes = [rng.randint(2, 400) for _ in range(rng.randint(1, 25))]
        budget = rng.randint(1, 3000)
        shares = builder._shares(sizes, budget)
        assert sum(shares) == min(budget, sum(sizes))
        assert all(0 <= share <= size for share, size in zip(shares, sizes, strict=True))


def view(minute, name):
    when = START + timedelta(minutes=minute)
    event = EventView(when, "auth", None, "web01", f"auth.log:{minute + 1}", name)
    return AlertView(
        rule=RuleMeta(id="r", title="R", level="low"),
        attack=AttackMapping(),
        atlas=AttackMapping(),
        owasp=OwaspMapping(),
        first_seen=when,
        last_seen=when,
        hosts=("web01",),
        group={},
        event_count=1,
        evidence=(event,),
    )


def test_lines_list_every_alert_or_the_first_and_last():
    alerts = [view(n, f"a{n}") for n in range(1, 8)]
    assert builder._lines(alerts, 9) == (tuple(alerts), 7, 0)
    rows, head, omitted = builder._lines(alerts, 5)
    assert [x.evidence[0].summary for x in rows] == ["a1", "a2", "a3", "a6", "a7"]
    assert (head, omitted) == (3, 2)
    assert builder._lines(alerts, 1) == ((alerts[0],), 1, 6)  # the first, then the gap
    assert builder._lines(alerts, 0) == ((), 0, 7)


def lined_rule(sizes, per_rule=2):
    """The cards and the grouped rule of alerts of one rule on single events, one host per
    entry of ``sizes``, one after another in time."""
    alerts, keys, minute = [], [], 0
    for host, count in sizes.items():
        for _ in range(count):
            alerts.append(view(minute, f"{host}{minute}"))
            keys.append((("host", host),))
            minute += 1
    cards, (rule,) = builder.alert_cards(alerts, keys, per_rule)
    return {card.key[0][1]: card for card in cards}, rule


def summaries(rows):
    return [x.evidence[0].summary for x in rows]


def test_sources_with_and_without_a_card_share_the_lines(monkeypatch):
    """The lines of a grouped rule on single events go to its listed sources, with a card
    or not: the smallest all of theirs, the others an even share of what is left."""
    sizes = {"a": 7, "b": 3, "c": 1, "d": 4}  # a, the busiest, and d, the last, get a card
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 9)
    cards, rule = lined_rule(sizes)
    assert set(cards) == {"a", "d"}
    assert summaries(cards["a"].rows) == ["a0", "a1", "a6"] and cards["a"].rows_omitted == 4
    assert summaries(cards["d"].rows) == ["d11", "d12", "d14"] and cards["d"].rows_omitted == 1
    b, c = (source for source in rule.sources if source.card is None)
    assert summaries(b.rows) == ["b7", "b9"] and (b.rows_head, b.rows_omitted) == (1, 1)
    assert summaries(c.rows) == ["c10"] and (c.rows_head, c.rows_omitted) == (1, 0)
    assert rule.lined_sources == (b, c) and (rule.lined_alerts, rule.lines_omitted) == (4, 1)
    assert rule.shown_evidence == 3 + 3 + 2 + 1 and rule.unshown_alerts == 6
    # Fewer lines than sources: every source still lists its first and its last alert, with
    # a card or not (its one, for a source of one), a little past the budget.
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 1)
    cards, rule = lined_rule(sizes)
    assert summaries(cards["a"].rows) == ["a0", "a6"] and cards["a"].rows_omitted == 5
    assert summaries(cards["d"].rows) == ["d11", "d14"] and cards["d"].rows_omitted == 2
    b, c = (source for source in rule.sources if source.card is None)
    assert summaries(b.rows) == ["b7", "b9"] and (b.rows_head, b.rows_omitted) == (1, 1)
    assert summaries(c.rows) == ["c10"] and c.rows_omitted == 0
    assert rule.lined_sources == (b, c) and rule.unshown_alerts == 15 - 7
    # Every alert has a line when they fit; a card of one alert needs none.
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 10_000)
    cards, rule = lined_rule({"a": 7, "b": 3, "c": 1, "d": 1}, per_rule=2)
    assert set(cards) == {"a", "d"} and not cards["d"].rows and rule.unshown_alerts == 0


def test_a_correlation_lists_no_line_of_its_sources_without_a_card(brute_forces):
    report = build_report(brute_forces, generated_at=GENERATED_AT, cards_per_rule=2)
    (rule,) = report.grouped_rules
    assert rule.lined_sources == () and all(not source.rows for source in rule.sources)
    assert 'table class="alert-rows"' not in render_html(report)


def card(number, minute):
    alert = view(minute, f"s{number}")
    return AlertCard(alert, number, alert.first_seen, alert.last_seen, (), 1)


def test_a_long_list_keeps_its_first_and_last_sources_and_every_one_with_a_card():
    in_time = [card(number, minute) for minute, number in enumerate(range(1, 11))]
    assert builder._listed(in_time, {5, 9}, 10) == [True] * 10
    # Past 4 sources: the first 2, the last 2, and the 5th, which has a card.
    keep = builder._listed(in_time, {5, 9}, 4)
    assert [c.number for c, kept in zip(in_time, keep, strict=True) if kept] == [1, 2, 5, 9, 10]
    assert builder._listed(in_time, set(), 3) == [True, True] + [False] * 7 + [True]


# --- The flood of the review: 5,001 accounts on one host, the backdoor in the middle -----


def test_the_alert_in_the_middle_of_5001_on_one_host_is_on_both_pages(tmp_path, capsys):
    folder = logs(tmp_path, new_users())
    out = tmp_path / "out"
    assert main(["analyze", str(folder), "-o", str(out), "--year", "2024"]) == 0
    printed = capsys.readouterr().out
    assert (
        "Cards: 5,001 alerts in 1 card in the HTML and Markdown reports, which list the 1 "
        "source of the grouped rule (--all-alerts gives each alert a card)."
    ) in printed
    html = (out / "report.html").read_text(encoding="utf-8")
    markdown = (out / "report.md").read_text(encoding="utf-8")
    alerts = html.split('id="alert-list"')[1].split('id="rules"')[0]
    assert alerts.count(NEEDLE) == 1 and alerts.count("<tr data-id=") == 5001 + 1
    assert re.search(
        r"<tr data-id=\"l-[0-9a-f]{20}\"><td class=\"time\">2024-03-11 18:40:00Z<"
        r"/td><td class=\"nowrap\">auth\.log:2501</td><td class=\"event\">new user: "
        r"name=backdoor,",
        alerts,
    )
    assert (
        "| 2024-03-11 18:40:00Z | auth.log:2501 | new user: name=backdoor, UID=4500, GID=4500, "
        "home=/srv/backdoor, shell=/bin/bash, from=/dev/pts/1 |"
    ) in markdown
    # The timeline, capped at 5,000 events, leaves out exactly that one: the cards do not.
    timeline = markdown.split("## Timeline")[1]
    assert NEEDLE not in timeline and "1 event from 2024-03-11 18:39:00Z to" in timeline
    # Every alert of the card is listed: none whose evidence is not shown.
    assert "| Local User Account Created (medium) | 5001 | 1 | 1 | 5001 | 0 |" in markdown
    table = html.split('<div class="grouped" id="grouped">')[1].split("</table>")[0]
    assert table.split("</tr>")[1].endswith('<td class="num"><span data-num="0">0</span></td>')
    assert "Every alert of this card, one line each, in time order." in markdown
    assert "No card on this page matches these filters" not in visible_text(html)


def test_past_the_lines_of_a_page_a_card_counts_what_it_leaves_out(tmp_path, few_rows, capsys):
    folder = logs(tmp_path, new_users(501, 250))
    report = report_of(folder)
    (card,) = report.cards
    (rule,) = report.grouped_rules
    assert (len(card.rows), card.rows_head, card.rows_omitted) == (100, 50, 401)
    assert rule.unshown_alerts == report.unshown_alerts == 401 and rule.omitted_alerts == 0
    first, last = card.rows[49].first_seen, card.rows[50].first_seen
    gap = f"401 alerts from {first:%Y-%m-%d %H:%M:%SZ} to {last:%Y-%m-%d %H:%M:%SZ}"
    html, markdown = render_html(report), render_markdown(report)
    shown = visible_text(html)
    assert f"{gap} are not listed." in shown
    assert f"| … | | {gap} are not listed |" in markdown
    said = "the first 50 and the last 50; the 401 between them are not listed"
    assert said in shown and said in markdown
    assert "The 401 alerts left out are not on this page: the note above the cards" in shown
    assert "The 401 alerts left out are not in this file: the note at the top" in markdown
    assert "(past 100 lines for a rule, the first and the last ones of each source)" in shown
    assert "| Local User Account Created (medium) | 501 | 1 | 1 | 501 | 401 |" in markdown
    assert NEEDLE not in html.split('id="alert-list"')[1].split('id="rules"')[0]
    # The search box cannot find it on this page: its empty state says so, and where it is.
    empty = empty_state(html)
    assert "No card on this page matches these filters" in empty
    assert "This page does not show the evidence of 401 alerts" in empty
    assert "--all-alerts" in empty
    # Written with report.json, the pages send the reader there.
    report = report_of(folder, elsewhere="json")
    assert "lists the 401 alerts left out, with their evidence" in visible_text(render_html(report))
    assert "report.json, next to this file, lists the 401 alerts left out" in render_markdown(
        report
    )
    french = visible_text(render_html(report, lang="fr"))
    assert "401 alertes, du 2024-03-10 01:49:00Z au 2024-03-10 08:31:00Z, ne sont pas" in french
    assert "les 50 premières et les 50 dernières\u202f; les 401 intermédiaires" in french
    # The summary of vigie analyze counts them as well.
    assert main(["analyze", str(folder), "-o", str(tmp_path / "out"), "--year", "2024"]) == 0
    assert (
        "they do not show the evidence of 401 alerts: those of sources with neither a card "
        "nor a line, and those of a card or a source past its examples or its lines"
    ) in capsys.readouterr().out


def test_json_lists_every_alert_of_a_card_of_lines(tmp_path, few_rows):
    folder = logs(tmp_path, new_users(160, 80))
    grouped = json.loads(render_json(report_of(folder)))
    every = json.loads(render_json(report_of(folder, cards_per_rule=None)))
    assert grouped == every and grouped["alert_count"] == len(grouped["alerts"]) == 160
    assert sum(NEEDLE in a["evidence"][0]["summary"] for a in grouped["alerts"]) == 1


# --- The flood of the second review: decoys take every card of the rule ------------------


def test_the_alert_of_a_source_without_a_card_is_on_both_pages(tmp_path, capsys):
    """27 hosts, 25 cards: web01, whose second account is the backdoor, gets none. When the
    lines went to the sources with a card only, its alerts were on no page, nor in a
    capped timeline, and the search said no card matches."""
    folder = logs(tmp_path, decoys_take_every_card())
    out = tmp_path / "out"
    argv = ["analyze", str(folder), "-o", str(out), "--year", "2024", "--timeline-limit", "20"]
    assert main(argv) == 0
    assert (
        "Cards: 56 alerts in 25 cards in the HTML and Markdown reports, which list the 27 "
        "sources of the grouped rule (--all-alerts gives each alert a card)."
    ) in capsys.readouterr().out
    report = report_of(folder)
    (rule,) = report.grouped_rules
    web01 = next(source for source in rule.sources if source.key == (("host", "web01"),))
    assert web01.card is None and [x.evidence[0].origin for x in web01.rows] == [
        "auth.log:33",
        "auth.log:34",
    ]
    html = (out / "report.html").read_text(encoding="utf-8")
    markdown = (out / "report.md").read_text(encoding="utf-8")
    # In the card that lists the rule's sources: a line per alert of a source without one.
    listing = html.split('<article class="card sources-card')[1].split("</article>")[0]
    assert html.count(NEEDLE) == listing.count(NEEDLE) == 1
    assert re.search(
        r'<tr data-id="l-[0-9a-f]{20}" data-source="[0-9a-f]{20}"><td><code>host = web01</code>'
        r'</td><td class="time">2024-03-10 01:05:30Z</td><td class="nowrap">auth\.log:34</td>'
        r'<td class="event">new user: name=backdoor,',
        listing,
    )
    shown = visible_text(listing)
    assert "The 3 alerts of the listed sources without a card, one line each" in shown
    assert "Every alert of the listed sources without a card, source by source" in shown
    assert (
        "| host = web01 | 2024-03-10 01:05:30Z | auth.log:34 | new user: name=backdoor, "
        "UID=2033, GID=2033, home=/srv/backdoor, shell=/bin/bash, from=/dev/pts/1 |"
    ) in markdown
    assert "Every alert of the listed sources without a card, one line each" in markdown
    # The capped timeline leaves it out: the list of sources does not.
    assert NEEDLE not in markdown.split("## Timeline")[1]
    # Every alert's evidence is on the page: none counted as left out.
    assert rule.unshown_alerts == report.unshown_alerts == 0
    assert "| Local User Account Created (medium) | 56 | 27 | 25 | 53 | 0 |" in markdown
    assert empty_state(html).startswith("No alert matches these filters")
    french = visible_text(render_html(report, lang="fr"))
    assert "Les 3 alertes des sources listées sans fiche, chacune sur une ligne" in french
    assert "Chaque alerte des sources listées sans fiche, source par source" in french


def test_past_the_lines_of_a_page_a_source_without_a_card_counts_what_it_leaves_out(
    tmp_path, monkeypatch
):
    """web01, without a card, makes a third account after the backdoor. Past the lines of
    the page, it lists its first and its last alert, and counts the backdoor's between."""
    third = useradd(START + timedelta(seconds=335), "web01", "third", 2100)
    folder = logs(tmp_path, decoys_take_every_card() + third)
    # 9 lines for 9 sources: each lists its first and its last alert (17 lines).
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 9)
    report = report_of(folder)
    (rule,) = report.grouped_rules
    web01 = next(source for source in rule.sources if source.key == (("host", "web01"),))
    assert web01.card is None and [x.evidence[0].origin for x in web01.rows] == [
        "auth.log:33",
        "auth.log:57",
    ]
    assert (web01.rows_head, web01.rows_omitted) == (1, 1)
    assert (rule.lines_omitted, rule.unshown_alerts) == (1, 1 + 7 * 3)
    lines = sum(len(card.rows) for card in report.cards) + sum(len(s.rows) for s in rule.sources)
    assert lines == 1 + 2 * 8
    html, markdown = render_html(report), render_markdown(report)
    # The timeline, not capped here, has it: the alerts do not.
    assert NEEDLE not in html.split('id="alert-list"')[1].split('id="rules"')[0]
    assert NEEDLE not in markdown.split("## Alerts")[1].split("## Timeline")[0]
    gap = "1 alert of this source, from 2024-03-10 01:05:20Z to 2024-03-10 01:05:35Z, is not"
    assert f"{gap} listed." in visible_text(html)
    assert f"| … | | | {gap} listed |" in markdown
    # The line that counts them names the source, as the lines around it do.
    assert re.search(
        r'<tr class="gap" data-source="[0-9a-f]{20}"><td><code>host = web01</code></td>'
        r'<td colspan="3"><span data-i18n="report.sources.rows_gap"[^>]*>1 alert of this source',
        html,
    )
    assert "otherwise; the alert left out between them is not listed." in visible_text(html)
    assert "The alert left out is not on this page: the note above the cards" in html
    assert "The alert left out is not in this file: the note at the top" in markdown
    # Written with report.json, the pages send the reader there.
    report = report_of(folder, elsewhere="json")
    html, markdown = render_html(report), render_markdown(report)
    assert "lists the alert left out, with its evidence." in visible_text(html)
    assert "report.json, next to this file, lists the alert left out" in markdown
    french = visible_text(render_html(report, lang="fr"))
    assert "1 alerte de cette source, du 2024-03-10 01:05:20Z au 2024-03-10 01:05:35Z" in french


def test_every_listed_source_keeps_its_first_and_its_last_alert_within_a_known_bound(
    monkeypatch,
):
    """Random rules, budgets and limits: whatever the budget, each listed source of a rule
    on single events lists its first and its last alert (its one, for a source of one),
    and the lines of a rule never pass max(budget, twice its listed sources)."""
    rng = random.Random(11)
    for _ in range(400):
        monkeypatch.setattr(builder, "ROWS_PER_RULE", rng.choice([1, 2, 3, 5, 8, 13, 40]))
        monkeypatch.setattr(builder, "SOURCES_PER_RULE", rng.choice([1, 2, 3, 4, 6, 10, 50]))
        sizes = [rng.choice([1, 1, 2, 3, 5, 9]) for _ in range(rng.randint(2, 30))]
        stream = [host for host, size in enumerate(sizes) for _ in range(size)]
        rng.shuffle(stream)
        alerts = [view(minute, f"h{host}-{minute}") for minute, host in enumerate(stream)]
        alerts = [
            dataclasses.replace(alert, hosts=(f"h{host}",))
            for alert, host in zip(alerts, stream, strict=True)
        ]
        keys = [(("host", f"h{host}"),) for host in stream]
        cards, grouped = builder.alert_cards(alerts, keys, rng.choice([1, 2, 3, 5]))
        if not grouped:
            continue
        (rule,) = grouped
        mine = {}
        for alert, key in zip(alerts, keys, strict=True):
            mine.setdefault(key, []).append(alert)
        lists = [(card.key, card.rows) for card in cards if card.grouped]
        lists += [(source.key, source.rows) for source in rule.sources if source.card is None]
        for key, rows in lists:
            first, last = mine[key][0], mine[key][-1]
            assert rows[0] is first and rows[-1] is last
        lined = len(lists)
        total = sum(len(rows) for _, rows in lists)
        assert total <= max(builder.ROWS_PER_RULE, 2 * lined)
        assert lined <= builder.SOURCES_PER_RULE + len(cards)


def test_past_5000_listed_sources_each_keeps_its_first_and_its_last_alert(tmp_path):
    """The real limits: more than 5,000 listed sources share the 10,000 lines of their
    rule. When a source got one line, web01 listed its first account and only counted the
    backdoor, its last; each listed source now lists both, a few lines past the budget."""
    report = report_of(logs(tmp_path, past_the_listed_sources()))
    (rule,) = report.grouped_rules
    assert rule.group_count == 5037 and len(rule.sources) > builder.SOURCES_PER_RULE
    assert rule.unlisted
    lists = [card.rows for card in report.cards if card.grouped]
    lists += [source.rows for source in rule.sources if source.card is None]
    assert len(lists) > builder.ROWS_PER_RULE // 2
    alerts = {}
    for alert in report.alerts:
        alerts.setdefault(alert.hosts, []).append(alert)
    for rows in lists:
        own = alerts[rows[0].hosts]
        assert rows[0] is own[0] and rows[-1] is own[-1]
    total = sum(len(rows) for rows in lists)
    assert builder.ROWS_PER_RULE < total <= 2 * len(lists)
    assert total <= 2 * (builder.SOURCES_PER_RULE + builder.CARDS_PER_RULE)
    web01 = next(source for source in rule.sources if source.key == (("host", "web01"),))
    assert web01.card is None and len(web01.rows) == 2 and not web01.rows_omitted
    assert NEEDLE in web01.rows[-1].evidence[0].summary
    html, markdown = render_html(report), render_markdown(report)
    alerts = html.split('id="alert-list"')[1].split('id="rules"')[0]
    assert alerts.count(NEEDLE) == 1
    assert markdown.split("## Alerts")[1].split("## Timeline")[0].count(NEEDLE) == 1


# --- What the page counts ----------------------------------------------------------------


def test_the_popover_of_a_technique_counts_every_alert_of_its_rule(tmp_path):
    report = report_of(logs(tmp_path, lost_in_the_middle()))
    (rule,) = report.grouped_rules
    assert (rule.alert_count, rule.shown_alerts) == (62, 50)  # 6 sources have no card
    techniques = html_view(report)["data"]["techniques"]
    assert techniques and {item["count"] for item in techniques.values()} == {62}


def test_the_empty_search_says_what_the_page_leaves_out(brute_forces, monkeypatch):
    def empty_of(report, lang="en"):
        return empty_state(render_html(report, lang=lang))

    every = empty_of(build_report(brute_forces, generated_at=GENERATED_AT, cards_per_rule=None))
    assert every.startswith("No alert matches these filters Try another search")
    grouped = build_report(brute_forces, generated_at=GENERATED_AT, cards_per_rule=2)
    assert grouped.unshown_alerts == 5 and grouped.unlisted_sources == 0
    text = empty_of(grouped)
    assert text.startswith("No card on this page matches these filters This page does not show")
    assert "the evidence of 5 alerts, so the search does not look into it." in text
    assert "No JSON report was written with this page." in text and "sources" not in text
    assert "les preuves de 5 alertes\u00a0: la recherche ne les parcourt donc pas." in empty_of(
        grouped, "fr"
    )
    monkeypatch.setattr(builder, "SOURCES_PER_RULE", 2)
    monkeypatch.setattr(render, "SOURCES_PER_RULE", 2)
    capped = build_report(brute_forces, generated_at=GENERATED_AT, cards_per_rule=2)
    assert "Its lists of sources leave out 1 source." in empty_of(capped)
    assert "Ses listes de sources laissent 1 source de côté." in empty_of(capped, "fr")


# --- Ids that vigie watch keeps from one page to the next --------------------------------


def test_lines_keep_their_ids_when_the_list_shifts(tmp_path):
    flood = lost_in_the_middle()
    earlier = START - timedelta(hours=1)
    burst = "".join(
        f"{earlier:%b} {earlier.day:2d} {earlier:%H:%M}:{i:02d} web01 sshd[1]: Failed password "
        f"for root from 192.0.2.99 port {5000 + i} ssh2\n"
        for i in range(20)
    )
    before = report_of(logs(tmp_path, flood, "before"))
    after = report_of(logs(tmp_path, burst + flood, "after"))
    (old,), (new,) = before.grouped_rules, after.grouped_rules
    old_ids = dict(zip((s.key for s in old.sources), source_row_ids(old), strict=True))
    new_ids = dict(zip((s.key for s in new.sources), source_row_ids(new), strict=True))
    assert new.sources[0].key == (("src_ip", "192.0.2.99"),)  # every row moved down one
    assert set(new_ids) - set(old_ids) == {(("src_ip", "192.0.2.99"),)}
    assert all(new_ids[key] == old_ids[key] for key in old_ids)
    assert len(set(new_ids.values())) == len(new_ids)
    assert old_ids[(("src_ip", ATTACKER),)] == new_ids[(("src_ip", ATTACKER),)]
    # The lines of a card's alerts: the 30 of the first page keep theirs on the second.
    first = html_view(report_of(logs(tmp_path, new_users(30), "u30"), cards_per_rule=2))
    second = html_view(report_of(logs(tmp_path, new_users(31), "u31"), cards_per_rule=2))
    (ids,), (more,) = [[c["row_ids"] for c in page["cards"]] for page in (first, second)]
    assert len(ids) == 30 and more[:30] == ids and more[30] not in ids


def test_alerts_that_share_an_id_get_unique_ones_in_linear_time():
    """Whoever writes the logs chooses what an id is made of (an EVTX record number and its
    time): 10,000 alerts with the same one took 7 s to number, one more each time."""
    alerts = [view(0, "same")] * 10_000
    started = time.perf_counter()
    anchors, lines = alert_anchors(alerts), line_ids(alerts)
    took = time.perf_counter() - started
    assert len(set(anchors)) == len(set(lines)) == 10_000
    first = anchors[0]
    assert anchors[:3] == [first, f"{first}-2", f"{first}-3"] and anchors[-1] == f"{first}-10000"
    assert took < 1, f"{took:.2f} s"
    # Other ids in between keep their own numbering, as before.
    other = view(1, "other")
    assert alert_anchors([alerts[0], other, alerts[0], other]) == [
        first,
        alert_anchors([other])[0],
        f"{first}-2",
        f"{alert_anchors([other])[0]}-2",
    ]


def test_ids_of_lines_and_rows_are_long_and_anchors_stay(tmp_path):
    """The ids vigie watch tells new lines by have 80 bits, too many to make a new alert
    take the id of an old one; the anchors of the cards keep their form."""
    report = report_of(logs(tmp_path, new_users(30)), cards_per_rule=2)
    (card,) = html_view(report)["cards"]
    assert re.fullmatch(r"a-[0-9a-f]{12}", card["anchor"])
    assert all(re.fullmatch(r"l-[0-9a-f]{20}", line) for line in card["row_ids"])
    assert card["line"] == card["row_ids"][0] and card["key"] == "host = web01"
    (rule,) = report.grouped_rules
    assert all(re.fullmatch(r"[0-9a-f]{20}", row) for row in source_row_ids(rule))
