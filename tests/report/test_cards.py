"""Bounded reports: the alerts of a busy rule grouped into cards, by rule and key, with
every source listed, and the timeline's first and last events."""

import json
import re
from collections import Counter
from datetime import timedelta
from html.parser import HTMLParser

import pytest

from flood_logs import ATTACKER, buried, lost_in_the_middle
from vigie.analysis import analyze
from vigie.attack import AttackMapping
from vigie.models import Alert, Event, RuleMeta
from vigie.owasp import OwaspMapping
from vigie.report import builder, render
from vigie.report.builder import (
    CARDS_PER_RULE,
    AlertCard,
    AlertView,
    build_report,
    card_key,
    pick_cards,
)
from vigie.report.render import (
    agent_facts,
    card_anchors,
    render_html,
    render_json,
    render_markdown,
    source_anchor,
)
from vigie.timeutils import UTC

from .conftest import FIXTURES, GENERATED_AT, visible_attributes, visible_text
from .test_lang import english_words, untranslated


def without_catalog(html):
    """The page without the texts its script holds in both languages."""
    return re.sub(r'<script type="application/json" id="vigie-i18n">.*?</script>', "", html)


def report_of(analysis, **options):
    return build_report(analysis, generated_at=GENERATED_AT, **options)


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def cards_in(html):
    parser = Tags()
    parser.feed(html)
    return [a for tag, a in parser.tags if tag == "article" and "card" in a["class"].split()]


def test_few_alerts_get_one_card_each(brute_forces):
    report = report_of(brute_forces)
    assert report.alert_count == 9 <= CARDS_PER_RULE
    assert [card.alert for card in report.cards] == report.alerts
    assert [card.number for card in report.cards] == list(range(1, 10))
    assert not any(card.grouped for card in report.cards)
    assert report.grouped_rules == [] and report.omitted_alerts == 0


def test_a_busy_rule_is_grouped_by_key(brute_forces):
    report = report_of(brute_forces, cards_per_rule=2)
    assert report.alert_count == 9  # every alert is still in the report
    busiest, last = report.cards  # the busiest source, then the one active last
    assert (busiest.alert_count, last.alert_count) == (6, 1)
    assert busiest.key == (("src_ip", "203.0.113.66"),)
    assert last.key == (("src_ip", "192.0.2.10"),) and not last.grouped
    assert busiest.event_count == 60
    assert busiest.number == 1 and last.number == 9  # their first alert in report.alerts
    assert busiest.first_seen == report.alerts[0].first_seen
    assert busiest.last_seen == report.alerts[5].last_seen
    # The evidence of the first alerts and of the last one.
    assert list(busiest.examples) == [report.alerts[i] for i in (0, 1, 5)]
    (rule,) = report.grouped_rules
    assert rule.rule.title == "SSH Brute Force"
    assert (rule.alert_count, rule.group_count, rule.card_count) == (9, 3, 2)
    assert (rule.shown_alerts, rule.omitted_alerts, rule.omitted_cards) == (7, 2, 1)
    assert report.omitted_alerts == 2 and rule.unlisted == 0 and rule.first_card == 1
    # Every source is listed, in time order, with or without a card.
    assert [(s.key[0][1], s.alert_count, s.event_count, s.card) for s in rule.sources] == [
        ("203.0.113.66", 6, 60, 1),
        ("198.51.100.7", 2, 20, None),
        ("192.0.2.10", 1, 10, 9),
    ]
    middle = rule.sources[1]
    assert (middle.first_seen, middle.last_seen) == (
        report.alerts[6].first_seen,
        report.alerts[7].last_seen,
    )


def card(number, alerts, first, last):
    """A card of ``alerts`` alerts seen from minute ``first`` to minute ``last``."""
    view = AlertView(
        rule=RuleMeta(id="r", title="R", level="low"),
        attack=AttackMapping(),
        atlas=AttackMapping(),
        owasp=OwaspMapping(),
        first_seen=GENERATED_AT + timedelta(minutes=first),
        last_seen=GENERATED_AT + timedelta(minutes=last),
        hosts=(),
        group={},
        event_count=10 * alerts,
        evidence=(),
    )
    return AlertCard(view, number, view.first_seen, view.last_seen, (), 10 * alerts, alerts)


def test_cards_go_in_turn_to_the_busiest_latest_earliest_and_quietest_sources():
    made = [
        card(1, 5, 0, 9),  # the busiest, and the earliest
        card(6, 3, 10, 19),
        card(9, 2, 20, 29),
        card(11, 1, 30, 39),  # the quietest
        card(12, 4, 40, 49),
        card(16, 2, 50, 59),  # the latest
    ]
    # The earliest is the busiest, already picked: the next earliest is.
    assert [c.number for c in pick_cards(made, 4)] == [1, 16, 6, 11]
    assert [c.number for c in pick_cards(made, 5)] == [1, 16, 6, 11, 12]
    assert pick_cards(made, 6) == pick_cards(made, 9) == made  # one card per source
    # Ties go to the source whose first alert comes first.
    same = [card(n, 3, n, n) for n in range(1, 31)]
    assert [c.number for c in pick_cards(same, 4)] == [1, 30, 2, 3]


def test_all_alerts_gives_every_alert_a_card(brute_forces):
    report = report_of(brute_forces, cards_per_rule=None)
    assert len(report.cards) == report.alert_count and report.grouped_rules == []
    with pytest.raises(ValueError, match="at least 1"):
        report_of(brute_forces, cards_per_rule=0)
    with pytest.raises(ValueError, match="unknown elsewhere"):
        report_of(brute_forces, elsewhere="nowhere")


def test_grouped_html_lists_every_source_and_says_how_to_see_everything(brute_forces):
    report = report_of(brute_forces, cards_per_rule=2)
    html = render_html(report)
    # The list of the rule's sources comes before its first card.
    sources, *cards = cards_in(html)
    assert "sources-card" in sources["class"] and sources["data-sources"] == "3"
    assert sources["id"] == source_anchor(report.grouped_rules[0])
    assert sources["data-rule"] == cards[0]["data-rule"]
    assert [card.get("data-alerts") for card in cards] == ["6", None]
    assert "grouped-card" in cards[0]["class"]
    assert [card["id"] for card in cards] == card_anchors(report.cards)
    assert "1 rule raised more than 2 alerts: its alerts are grouped by source" in html
    # The toolbar counts the cards of alerts, not the list of the rule's sources.
    assert 'data-noun="cards">Showing 2 of 2 cards</output>' in html
    # The last example is numbered as the last alert.
    assert "Alert 6 of 6: 2024-03-10" in visible_text(html)
    # The source without a card: listed, with its alerts and times, and no card to link.
    row = html.split("<code>src_ip = 198.51.100.7</code>")[1].split("</tr>")[0]
    assert '<td class="num"><span data-num="2">2</span></td>' in row
    assert '<td class="num"><span data-num="20">20</span></td>' in row
    assert "none" in row and "href" not in row
    row = html.split("<code>src_ip = 203.0.113.66</code>")[1].split("</tr>")[0]
    assert f'href="#{card_anchors(report.cards)[0]}"' in row
    # No JSON report was written with it: the page says so, and how to see every alert.
    assert "No JSON report was written with this page" in html
    assert "--all-alerts" in html and "--format html,md,json" in html
    shown = visible_text(html)
    assert "in the JSON report" not in shown and "next to this page" not in shown
    assert "The evidence of the other 3 alerts of this card is not on this page" in html


def test_grouped_pages_send_their_reader_where_every_alert_is(brute_forces):
    said = {
        "json": "<code>report.json</code>, written next to this page, lists every alert",
        "analyze": "No JSON report was written with this page",
        "watch": "Every alert is printed in the terminal where <code>vigie watch</code> runs",
        "app": "The app has no way to show every alert of these rules",
    }
    for elsewhere, text in said.items():
        report = report_of(brute_forces, cards_per_rule=2, elsewhere=elsewhere)
        html, markdown = render_html(report), render_markdown(report).replace("`", "")
        assert text in html
        plain = text.replace("<code>", "").replace("</code>", "").replace("page", "file")
        assert plain in markdown
        for other, said_there in said.items():
            if other != elsewhere:
                assert said_there not in without_catalog(html)
        assert ("report.json, next to this file" in markdown) == (elsewhere == "json")
        assert ("in <code>report.json</code>, next to this page" in html) == (elsewhere == "json")


def test_grouped_markdown_lists_every_source_before_the_cards(brute_forces):
    text = render_markdown(report_of(brute_forces, cards_per_rule=2))
    assert "**1 rule raised more than 2 alerts: its alerts are grouped by source" in text
    assert "### 1. SSH Brute Force (medium), 6 alerts\n" in text
    assert "### 9. SSH Brute Force (medium)\n" in text
    assert "- **Alerts:** 6 alerts of this rule with src\\_ip = 203.0.113.66, 60 events" in text
    # 9 alerts, 7 in the cards, the evidence of 4 shown: 3 examples and a single alert.
    assert "| SSH Brute Force (medium) | 9 | 3 | 2 | 7 | 5 |" in text
    listed = text.index("### SSH Brute Force (medium): every source")
    assert listed < text.index("### 1. SSH Brute Force")
    assert "The 3 sources of this rule's 9 alerts, in time order; 2 of them have a card" in text
    for row in (
        "| src\\_ip = 198.51.100.7 | 2 | 20 | 2024-03-10 09:10:00Z | 2024-03-10 09:10:19Z | none |",
        "| src\\_ip = 192.0.2.10 | 1 | 10 | 2024-03-10 09:20:00Z | 2024-03-10 09:20:09Z | #9 |",
    ):
        assert row in text
    assert "No JSON report was written with this file" in text
    assert "in the JSON report" not in text


def test_a_long_list_of_sources_says_how_many_it_leaves_out(brute_forces, monkeypatch):
    monkeypatch.setattr(builder, "SOURCES_PER_RULE", 2)
    monkeypatch.setattr(render, "SOURCES_PER_RULE", 2)
    report = report_of(brute_forces, cards_per_rule=2)
    (rule,) = report.grouped_rules
    # The first and the last sources, which have a card too; the one between them is not.
    assert [s.key[0][1] for s in rule.sources] == ["203.0.113.66", "192.0.2.10"]
    assert [s.skipped_before for s in rule.sources] == [0, 1]
    assert rule.unlisted == 1 and report.unlisted_sources == 1
    middle = report.alerts[6].first_seen
    assert rule.unlisted_first == rule.unlisted_last == middle
    html, text = render_html(report), render_markdown(report)
    shown = visible_text(html)
    assert "its sources are listed, even those without a card; past 2 sources, the list" in shown
    assert "2 of the 3 sources this rule raised alerts for: the first ones, the last ones" in shown
    gap = html.split('<tr class="gap"><td colspan="6">')[1].split("</tr>")[0]
    assert ">1 source is not listed here.</span>" in gap
    assert "| … | | | | | 1 source is not listed here |" in text
    note = (
        f"1 source of this rule, first seen at {_ts_of(middle)}, is not listed: past 2 sources, "
        "the list keeps the first and the last ones, and every one with a card."
    )
    assert note in shown and note in text
    assert "2 of the 3 sources of this rule's 9 alerts, in time order: the first ones" in text
    assert "src_ip = 198.51.100.7" not in html and "src\\_ip = 198.51.100.7" not in text


def test_json_keeps_every_alert(brute_forces):
    grouped = json.loads(render_json(report_of(brute_forces, cards_per_rule=2)))
    every = json.loads(render_json(report_of(brute_forces, cards_per_rule=None)))
    assert grouped == every
    assert grouped["alert_count"] == len(grouped["alerts"]) == 9
    assert not {"cards", "cards_per_rule", "grouped_rules", "elsewhere"} & set(grouped)


def test_small_reports_do_not_change(brute_forces):
    """Up to cards_per_rule alerts per rule, the pages are those of one card per alert."""
    analysis = brute_forces
    every = report_of(analysis, cards_per_rule=None)
    busiest = max(Counter(alert.rule.id for alert in every.alerts).values())
    assert 2 <= busiest <= CARDS_PER_RULE  # or the comparisons below prove nothing
    html, text = render_html(every), render_markdown(every)
    assert len(cards_in(html)) == every.alert_count
    assert text.count("\n### ") == every.alert_count
    for cards in (CARDS_PER_RULE, busiest):  # the default, and a rule right at the limit
        report = report_of(analysis, cards_per_rule=cards)
        assert render_html(report) == html and render_markdown(report) == text
    # One alert past the limit, and the pages change: this test can fail.
    below = report_of(analysis, cards_per_rule=busiest - 1)
    assert below.grouped_rules
    assert render_html(below) != html and render_markdown(below) != text


def test_the_attacker_buried_under_busier_sources_keeps_a_card(tmp_path):
    """The flood of the review: the busiest sources took every card, the attacker's one
    alert had none, and its address was nowhere on the pages."""
    (tmp_path / "auth.log").write_text(buried(), encoding="utf-8")
    report = report_of(analyze(tmp_path, year=2024))
    (rule,) = report.grouped_rules
    assert (rule.alert_count, rule.group_count, rule.card_count) == (751, 26, 25)
    (source,) = [s for s in rule.sources if s.key == (("src_ip", ATTACKER),)]
    assert source.alert_count == 1 and source.card is not None  # the quietest source
    for page in (render_html(report), render_markdown(report)):
        assert ATTACKER in page


def test_a_source_without_a_card_is_listed_and_found_by_the_search(tmp_path):
    (tmp_path / "auth.log").write_text(lost_in_the_middle(), encoding="utf-8")
    report = report_of(analyze(tmp_path, year=2024))
    (rule,) = report.grouped_rules
    assert (rule.group_count, rule.card_count) == (31, 25)
    (source,) = [s for s in rule.sources if s.key == (("src_ip", ATTACKER),)]
    assert source.card is None and source.alert_count == 2
    assert all(card.key != source.key for card in report.cards)
    html = render_html(report)
    # The page's search box looks for its words in the text of each card.
    (listing,) = [c for c in cards_in(html) if "sources-card" in c["class"]]
    body = html.split(f'id="{listing["id"]}"')[1].split("</article>")[0]
    assert f"<code>src_ip = {ATTACKER}</code>" in body
    assert ATTACKER in render_markdown(report)


def test_card_keys():
    detection = RuleMeta(id="d", title="D", level="low")
    correlation = RuleMeta(id="c", title="C", level="low", kind="correlation")
    when = GENERATED_AT
    on_host = Event(when, "auth", host="web01", fields={"user": "root"})
    agent = Event(when, "agentlog", host="example-app", fields={"actor": "alice"})
    nowhere = Event(when, "agentlog")
    assert card_key(Alert(detection, (on_host,))) == (("host", "web01"),)
    assert card_key(Alert(detection, (agent,))) == (("host", "example-app"), ("actor", "alice"))
    assert card_key(Alert(detection, (nowhere,))) == ()
    grouped = Alert(correlation, (on_host, agent), {"src_ip": "192.0.2.1"})
    assert card_key(grouped) == (("src_ip", "192.0.2.1"),)
    # A correlation without group-by is one key, whatever the hosts.
    assert card_key(Alert(correlation, (on_host,))) == ()


def test_agent_facts_follow_the_cards(atlas_rule):
    analysis = analyze(FIXTURES / "authlog" / "auth.log", rules=[atlas_rule], year=2024)
    report = report_of(analysis, cards_per_rule=1)
    assert report.alert_count == 3
    facts = agent_facts(report)
    anchors = {card["id"] for card in cards_in(render_html(report))}
    assert set(facts) <= anchors and facts
    for anchor, card in zip(card_anchors(report.cards), report.cards, strict=True):
        if anchor in facts:
            shown = card.examples or (card.alert,)
            assert len(facts[anchor]["events"]) == sum(len(a.evidence) for a in shown)


def test_grouped_page_in_french(brute_forces):
    html = render_html(report_of(brute_forces, cards_per_rule=2), lang="fr")
    text = visible_text(html)
    assert "1 règle a levé plus de 2 alertes\u00a0: ses alertes sont regroupées par source" in text
    assert "Aucun rapport JSON n'a été écrit avec cette page." in text
    assert "SSH Brute Force\u00a0: toutes les sources 3 sources" in text
    assert "Les 3 sources des 9 alertes de cette règle, dans l'ordre chronologique" in text
    assert "Sans fiche 1 source, 2 alertes" in text
    assert "Alerte 6 sur 6\u00a0: du 2024-03-10" in text
    assert "Les preuves des 3 autres alertes de cette fiche ne sont pas sur cette page" in text
    assert english_words([visible_text(html, skip=untranslated)]) == set()
    assert english_words(visible_attributes(html, skip=untranslated)) == set()


def test_timeline_keeps_the_first_and_the_last_events(brute_forces):
    full = report_of(brute_forces, full_timeline=True)
    capped = report_of(brute_forces, full_timeline=True, timeline_limit=7)
    assert full.timeline_head == len(full.timeline) == 90 and full.timeline_omitted == 0
    assert capped.timeline_head == 4 and capped.timeline_omitted == 83
    assert capped.timeline == full.timeline[:4] + full.timeline[-3:]
    first, last = _ts(full.timeline[3]), _ts(full.timeline[-3])
    html, text = render_html(capped), render_markdown(capped)
    assert f"83 events from {first} to {last} are not shown." in html
    assert f"83 events from {first} to {last} are not shown" in text
    assert "the first 4 and the last 3; the 83 in between are not shown" in visible_text(html)
    french = visible_text(render_html(capped, lang="fr"))
    assert f"83 événements, du {first} au {last}, ne sont pas affichés." in french
    assert "les 4 premiers et les 3 derniers\u202f; les 83 intermédiaires ne sont pas" in french
    assert json.loads(render_json(capped))["timeline_head"] == 4
    one = report_of(brute_forces, full_timeline=True, timeline_limit=1)
    assert one.timeline == full.timeline[:1] and one.timeline_head == 1
    assert "the first one; the 89 that follow are not shown" in render_markdown(one)
    assert "the first one; the 89 that follow are not shown" in visible_text(render_html(one))
    assert "le premier\u202f; les 89 suivants ne sont pas affichés" in visible_text(
        render_html(one, lang="fr")
    )


def _ts(view):
    return _ts_of(view.timestamp)


def _ts_of(when):
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")
