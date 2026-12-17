"""Grouped cards of a rule that matches single events list their alerts, one line each, so
an alert drowned among thousands of others on the same host stays on the HTML and
Markdown pages; past the limits of a page, what it leaves out is counted and the page
says where it is. Every log here is SYNTHETIC (tests/flood_logs.py)."""

import json
import random
import re
import time
from datetime import timedelta

import pytest

from flood_logs import ATTACKER, START, lost_in_the_middle, new_users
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


def test_cards_list_every_alert_or_their_first_and_last(monkeypatch):
    groups = {
        (("host", "a"),): [(n, view(n, f"a{n}")) for n in range(1, 8)],  # 7 alerts
        (("host", "b"),): [(n, view(n, f"b{n}")) for n in range(8, 11)],  # 3 alerts
        (("host", "c"),): [(11, view(11, "c11"))],  # 1 alert: a card of its own
    }
    cards = [builder._card(members, key) for key, members in groups.items()]
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 8)
    a, b, c = builder._with_rows(cards, groups)
    # b gets its 3 lines, a the 5 left: its first 3 and its last 2, and 2 counted between.
    assert [x.evidence[0].summary for x in a.rows] == ["a1", "a2", "a3", "a6", "a7"]
    assert (a.rows_head, a.rows_omitted, a.shown_evidence) == (3, 2, 5)
    assert [x.evidence[0].summary for x in b.rows] == ["b8", "b9", "b10"]
    assert (b.rows_head, b.rows_omitted, b.shown_evidence) == (3, 0, 3)
    assert c == cards[2] and not c.rows and c.shown_evidence == 1
    # Fewer lines than cards: each still lists its first and its last alert.
    monkeypatch.setattr(builder, "ROWS_PER_RULE", 1)
    a, b, _ = builder._with_rows(cards, groups)
    assert [x.evidence[0].summary for x in a.rows] == ["a1", "a7"] and a.rows_omitted == 5
    assert [x.evidence[0].summary for x in b.rows] == ["b8", "b10"] and b.rows_omitted == 1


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
        r"<tr data-id=\"a-[0-9a-f]{12}\"><td class=\"time\">2024-03-11 18:40:00Z<"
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
    assert "(past 100 lines for a rule, the first and the last ones of each card)" in shown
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
        "they do not show the evidence of 401 alerts: those of sources without a card, and "
        "those of a card past its examples or its lines"
    ) in capsys.readouterr().out


def test_json_lists_every_alert_of_a_card_of_lines(tmp_path, few_rows):
    folder = logs(tmp_path, new_users(160, 80))
    grouped = json.loads(render_json(report_of(folder)))
    every = json.loads(render_json(report_of(folder, cards_per_rule=None)))
    assert grouped == every and grouped["alert_count"] == len(grouped["alerts"]) == 160
    assert sum(NEEDLE in a["evidence"][0]["summary"] for a in grouped["alerts"]) == 1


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
    anchors = alert_anchors(alerts)
    took = time.perf_counter() - started
    assert len(set(anchors)) == 10_000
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
