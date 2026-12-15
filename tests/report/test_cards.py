"""Bounded reports: the alerts of a busy rule grouped into cards, by rule and key, and
the timeline's first and last events."""

import json
from html.parser import HTMLParser

import pytest

from vigie.analysis import analyze
from vigie.models import Alert, Event, RuleMeta
from vigie.report.builder import CARDS_PER_RULE, build_report, card_key
from vigie.report.render import (
    agent_facts,
    card_anchors,
    render_html,
    render_json,
    render_markdown,
)
from vigie.timeutils import UTC

from .conftest import FIXTURES, GENERATED_AT, visible_attributes, visible_text
from .test_lang import english_words, untranslated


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
    busiest, second = report.cards  # the two groups with the most alerts, in time order
    assert (busiest.alert_count, second.alert_count) == (6, 2)
    assert busiest.key == (("src_ip", "203.0.113.66"),)
    assert busiest.event_count == 60
    assert busiest.number == 1 and second.number == 7  # their first alert in report.alerts
    assert busiest.first_seen == report.alerts[0].first_seen
    assert busiest.last_seen == report.alerts[5].last_seen
    # The evidence of the first alerts and of the last one.
    assert list(busiest.examples) == [report.alerts[i] for i in (0, 1, 5)]
    assert second.examples == tuple(report.alerts[6:8])
    (rule,) = report.grouped_rules
    assert rule.rule.title == "SSH Brute Force"
    assert (rule.alert_count, rule.group_count, rule.card_count) == (9, 3, 2)
    assert (rule.shown_alerts, rule.omitted_alerts, rule.omitted_cards) == (8, 1, 1)
    assert report.omitted_alerts == 1


def test_all_alerts_gives_every_alert_a_card(brute_forces):
    report = report_of(brute_forces, cards_per_rule=None)
    assert len(report.cards) == report.alert_count and report.grouped_rules == []
    with pytest.raises(ValueError, match="at least 1"):
        report_of(brute_forces, cards_per_rule=0)


def test_grouped_html_says_what_was_grouped_and_how_to_see_everything(brute_forces):
    report = report_of(brute_forces, cards_per_rule=2)
    html = render_html(report)
    cards = cards_in(html)
    assert [card.get("data-alerts") for card in cards] == ["6", "2"]
    assert "grouped-card" in cards[0]["class"]
    assert [card["id"] for card in cards] == card_anchors(report.cards)
    assert "This page shows 8 of the 9 alerts, in 2 cards; the other 1 is in the JSON" in html
    assert "--all-alerts" in html and "--format html,json" in html
    assert 'data-noun="cards">Showing 2 of 2 cards</output>' in html
    # The last example is numbered as the last alert.
    assert "Alert 6 of 6: 2024-03-10" in visible_text(html)
    assert "The other 3 alerts of this card are in the JSON report." in html


def test_grouped_markdown_numbers_cards_by_their_first_alert(brute_forces):
    text = render_markdown(report_of(brute_forces, cards_per_rule=2))
    assert "This file shows 8 of the 9 alerts, in 2 cards" in text
    assert "### 1. SSH Brute Force (medium), 6 alerts" in text
    assert "### 7. SSH Brute Force (medium), 2 alerts" in text
    assert "- **Alerts:** 6 alerts of this rule with src\\_ip = 203.0.113.66, 60 events" in text
    assert "| SSH Brute Force (medium) | 9 | 2 of 3 | 8 | 1 |" in text


def test_json_keeps_every_alert(brute_forces):
    grouped = json.loads(render_json(report_of(brute_forces, cards_per_rule=2)))
    every = json.loads(render_json(report_of(brute_forces, cards_per_rule=None)))
    assert grouped == every
    assert grouped["alert_count"] == len(grouped["alerts"]) == 9
    assert not {"cards", "cards_per_rule", "grouped_rules"} & set(grouped)


def test_small_reports_do_not_change(analysis_of):
    analysis = analysis_of("authlog/auth.log")
    default = report_of(analysis)
    every = report_of(analysis, cards_per_rule=None)
    assert render_html(default) == render_html(every)
    assert render_markdown(default) == render_markdown(every)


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
    assert "Cette page présente 8 des 9 alertes, réparties sur 2 fiches\u202f;" in text
    assert "Alerte 6 sur 6\u00a0: du 2024-03-10" in text
    assert "1 fiche sur 2" not in text and "2 sur 3" in text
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
    assert f"83 event(s) from {first} to {last} are not shown" in text
    assert "the first 4 and the last 3; the 83 in between are not shown" in visible_text(html)
    french = visible_text(render_html(capped, lang="fr"))
    assert f"83 événements, du {first} au {last}, ne sont pas affichés." in french
    assert "les 4 premiers et les 3 derniers\u202f; les 83 intermédiaires ne sont pas" in french
    assert json.loads(render_json(capped))["timeline_head"] == 4
    one = report_of(brute_forces, full_timeline=True, timeline_limit=1)
    assert one.timeline == full.timeline[:1] and one.timeline_head == 1
    assert "the first 1; the 89 after them are not shown" in render_markdown(one)
    assert "le premier\u202f; les 89 suivants ne sont pas affichés" in visible_text(
        render_html(one, lang="fr")
    )


def _ts(view):
    return view.timestamp.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%SZ")
