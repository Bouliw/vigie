"""Command line interface: ``vigie analyze``, ``demo``, ``watch``, ``ui``, ``assess``, ``rules``."""

from __future__ import annotations

import argparse
import copy
import csv
import io
import json
import os
import shutil
import sys
import tempfile
import time
import webbrowser
from collections.abc import Sequence
from datetime import datetime, tzinfo
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from vigie import __version__
from vigie.analysis import analyze
from vigie.assess import questionnaire as questionnaires
from vigie.assess.engine import (
    STATUS_LABELS,
    Assessment,
    assess,
    detection_of,
    observed_techniques,
)
from vigie.assess.knowledge import ProfileError, default_knowledge
from vigie.assess.library import LibraryError, MappingLibrary, load_libraries
from vigie.assess.offense import ai_offense, is_ai_offense
from vigie.assess.render import render_html as render_assessment_html
from vigie.assess.render import render_json as render_assessment_json
from vigie.assess.render import render_markdown as render_assessment_markdown
from vigie.assess.suggest import (
    map_questionnaire,
    merge_keywords,
    normalized_keywords,
    proposals,
    raw_keywords,
)
from vigie.atlas import agent, default_atlas_data
from vigie.atlas.context import render_text, technique_context
from vigie.attack import default_attack_data
from vigie.collect import detect_format
from vigie.demo import DEMO_ASSESSMENT, DEMO_LOGS, DEMO_YEAR
from vigie.models import LEVELS
from vigie.packs import Pack, PackError, Preset, active_pack
from vigie.parsers import unifiedlog
from vigie.report.builder import Report, build_report
from vigie.report.render import render_html, render_json, render_markdown
from vigie.rules import RULES_DIR
from vigie.sigma.loader import RuleSet, load_rules
from vigie.term import TEXT, AnalysisProgress, Console, Spinner, TopAlert, show_summary
from vigie.timeutils import UTC
from vigie.watch import (
    FOLLOWED_FORMATS,
    JOURNALCTL,
    LOG_COMMAND,
    WINDOWS_CHANNELS,
    FileSource,
    JournaldSource,
    Source,
    UnifiedLogSource,
    Watcher,
    WatchError,
    WindowsEventSource,
    desktop_notifier,
    journal_access_hint,
    windows_sources,
    windows_wevtutil,
)

RENDERERS = {"html": render_html, "md": render_markdown, "json": render_json}
EXIT_USAGE = 2
DEFAULT_TIMELINE_LIMIT = 5000
DEFAULT_REFRESH = 5
MIN_YEAR, MAX_YEAR = 1, 9999  # the range of datetime
SUPPORTED = (
    "Vigie reads Windows .evtx files, Windows events exported as JSON (.json, .jsonl, .zip), "
    "Linux auth.log or secure files, macOS unified log exports (.ndjson) and AI agent logs "
    "in JSON Lines"
)
EXAMPLES = """\
examples:
  vigie ui                            open the Vigie app in the browser
  vigie demo                          try Vigie on sample logs, opens the report
  vigie analyze ./logs --open         analyze a folder of logs and open the report
  vigie watch /var/log/auth.log       follow a log as it is written
  vigie watch --journald              follow the systemd journal of this Linux machine
  vigie assess                        rate your controls, see the attack paths they leave open
  vigie assess answers.xlsx --logs ./logs   assess a questionnaire, crossed with the alerts
  vigie assess controls.xlsx --map --sector healthcare   your own controls, mapped for you
  vigie rules                         list the detection rules
  vigie atlas explain AML.T0051       what MITRE ATLAS says about a technique
  vigie atlas explain 1 --ask "How do I fix it?"   ask a local model about an alert
  vigie mcp --allow-dir ./audits      serve the assessment tools to an AI agent (MCP)
  vigie shortcut --remove             remove the desktop icon of the app
"""


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_USAGE
    if args.command not in ("shortcut", "mcp"):  # an MCP client starts mcp: no icon
        _first_run()
    try:
        return args.handler(args)
    except UsageError as exc:
        _error(str(exc), exc.hint)
        return EXIT_USAGE
    except WatchError as exc:
        _error(str(exc), None)
        return 1
    except BrokenPipeError:
        # Output piped into a command that stopped reading, such as head: stop quietly.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 1


def _first_run() -> None:
    """The first time Vigie runs in a terminal, it adds its desktop icon (once)."""
    try:
        from vigie.shortcut import first_run

        first_run(sys.stderr)
    except Exception:  # an icon must never stop a command
        pass


class UsageError(Exception):
    """A problem with the command line the user can fix, and how to fix it."""

    def __init__(self, message: str, hint: str | None = None) -> None:
        super().__init__(message)
        self.hint = hint


def _error(message: str, hint: str | None) -> None:
    console = Console(sys.stderr, sys.stderr)  # colors only when stderr is a terminal
    print(f"vigie: {console.style('error', TEXT['high'])}: {message}", file=sys.stderr)
    if hint:
        print(f"{console.dim('hint')}: {hint}", file=sys.stderr)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vigie",
        description="Analyze Windows, Linux, macOS and AI agent logs with Sigma rules mapped to "
        "MITRE ATT&CK and ATLAS.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"vigie {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    run = commands.add_parser(
        "analyze",
        help="analyze a folder of logs and write a report",
        description="Read every supported log under LOGS (EVTX, OTRF JSON, auth.log, macOS "
        "unified log exports, AI agent logs), run the detection rules and write the report.",
    )
    run.add_argument("logs", type=Path, help="folder of logs (searched recursively) or one file")
    run.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("vigie-report"),
        help="folder for the report files (default: ./vigie-report)",
    )
    run.add_argument(
        "--format",
        default="html,md",
        help="comma-separated list of html, md and json (default: html,md)",
    )
    _min_level_argument(run)
    run.add_argument(
        "--full-timeline",
        action="store_true",
        help="list every event in the timeline, not only those behind the alerts",
    )
    run.add_argument(
        "--timeline-limit",
        type=int,
        default=DEFAULT_TIMELINE_LIMIT,
        metavar="N",
        help=f"most events listed in the timeline (default: {DEFAULT_TIMELINE_LIMIT}); "
        "the report says how many were left out",
    )
    _rules_argument(run)
    run.add_argument(
        "--year",
        type=int,
        help="year of the first line of classic syslog files, which carry no year "
        "(default: guessed from the file's modification date)",
    )
    _tz_argument(run)
    run.add_argument(
        "--open", action="store_true", help="open the HTML report in the browser when done"
    )
    _plain_argument(run)
    run.set_defaults(handler=_analyze)

    demo = commands.add_parser(
        "demo",
        help="try Vigie on sample logs and open the report",
        description="Analyze the sample logs shipped with Vigie (synthetic AI agent logs and a "
        "Linux auth.log), write the HTML report and open it in the browser.",
    )
    demo.add_argument(
        "-o",
        "--output",
        type=Path,
        help="folder for report.html (default: a new temporary folder)",
    )
    demo.add_argument(
        "--no-open", action="store_true", help="write the report without opening the browser"
    )
    _plain_argument(demo)
    demo.set_defaults(handler=_demo)

    watch = commands.add_parser(
        "watch",
        help="follow logs as they are written and raise alerts as they happen",
        description="Follow log files (auth.log, unified log exports, AI agent logs) like "
        "tail -F, and the live logs of this machine: the unified log of a Mac (--macos), the "
        "systemd journal of a Linux machine (--journald) or the Windows event log (--windows). "
        "Every new event goes through the detection rules: alerts are printed, the most severe "
        "raise a desktop notification, and an HTML report reloads itself as they come in. "
        "Stop with Ctrl-C.",
    )
    watch.add_argument("files", type=Path, nargs="*", metavar="FILE", help="log file to follow")
    watch.add_argument(
        "--macos",
        action="store_true",
        help="follow the unified log of this Mac with `log stream` (no administrator rights)",
    )
    watch.add_argument(
        "--journald",
        action="store_true",
        help="follow the systemd journal of this Linux machine with `journalctl` (sshd, sudo, "
        "su, useradd...): for systems without auth.log; needs root or the systemd-journal group",
    )
    watch.add_argument(
        "--windows",
        action="store_true",
        help="follow the event log of this Windows machine (Security, System and Sysmon if "
        "installed); needs a terminal run as administrator",
    )
    watch.add_argument(
        "--channel",
        action="append",
        metavar="NAME",
        help="with --windows, a channel to follow instead of the default ones (repeatable), "
        "for example Microsoft-Windows-PowerShell/Operational",
    )
    watch.add_argument(
        "--predicate",
        default=unifiedlog.PREDICATE,
        help="which unified log entries to read, as a `log stream` predicate "
        "(default: those Vigie's rules use)",
    )
    watch.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("vigie-report"),
        help="folder of the live report.html (default: ./vigie-report)",
    )
    _min_level_argument(watch, shown="printed and shown in the report")
    watch.add_argument(
        "--notify-level",
        choices=[*LEVELS, "off"],
        default="high",
        help="lowest severity that raises a desktop notification (macOS, Windows, Linux with "
        "notify-send), or off (default: high)",
    )
    watch.add_argument(
        "--refresh",
        type=int,
        default=DEFAULT_REFRESH,
        metavar="SECONDS",
        help=f"how often the report reloads in the browser (default: {DEFAULT_REFRESH})",
    )
    _rules_argument(watch)
    _tz_argument(watch)
    _plain_argument(watch)
    watch.set_defaults(handler=_watch)

    app = commands.add_parser(
        "ui",
        help="open the Vigie app in the browser",
        description="Start the Vigie app on this computer (127.0.0.1 only) and open it in the "
        "browser: drop logs to analyze them, read the reports, watch logs live. It stops with "
        "Ctrl-C, or a few minutes after its last page is closed.",
    )
    app.add_argument("--port", type=int, help="port to listen on (default: a free one)")
    app.add_argument("--no-open", action="store_true", help="do not open the browser")
    _pack_argument(app)
    app.set_defaults(handler=_ui)

    evaluate = commands.add_parser(
        "assess",
        help="from a security maturity level to the attack paths it leaves open",
        description="Map a maturity questionnaire to MITRE ATT&CK and ATLAS: each control "
        "implements MITRE mitigations, and the techniques whose mitigations are immature "
        "are facilitated. Vigie writes an interactive page that shows the easiest path "
        "through the stages of an attack, what to raise first and, with --logs, which "
        "alerts hit techniques the maturity leaves open. Without ANSWERS, the page starts "
        "from Vigie's generic questionnaire, one control per MITRE mitigation, to fill in "
        "the browser.",
        epilog="ANSWERS is a table with a column naming each control, a column of MITRE "
        "mitigations (M1032, AML.M0020) or techniques (T1078) per control, and a maturity "
        "column from 0 to the top of the scale. vigie assess --template answers.csv writes "
        "the generic questionnaire to fill in. With --map, the MITRE column can be missing: "
        "Vigie proposes the mitigations of each control from its wording.",
    )
    evaluate.add_argument(
        "answers",
        nargs="?",
        type=Path,
        metavar="ANSWERS",
        help="questionnaire with maturity levels: .csv, .xlsx or .json (default: the generic "
        "questionnaire, unanswered)",
    )
    evaluate.add_argument(
        "--demo",
        action="store_true",
        help="try it on a sample: the generic questionnaire answered for a fictitious "
        "organization, crossed with the sample logs of vigie demo",
    )
    evaluate.add_argument(
        "--template",
        type=Path,
        metavar="FILE",
        help="write the generic questionnaire to FILE (.csv or .json) and stop",
    )
    evaluate.add_argument(
        "--scale",
        type=int,
        help="top of the maturity scale (default: 5, levels 0 to 5)",
    )
    evaluate.add_argument("--title", help="title shown on the page (default: the file name)")
    evaluate.add_argument(
        "--map",
        action="store_true",
        help="propose the MITRE mitigations of the controls that name none, from their "
        "wording (English or French), and write them to questionnaire-mapped.csv to check",
    )
    evaluate.add_argument(
        "--sector",
        help="threat profile: keep the ATT&CK techniques of the groups whose ATT&CK "
        "description names this sector (healthcare, financial, government, defense, energy, "
        "industry, telecom, technology, education, retail, media, transport, legal, "
        "civil-society)",
    )
    evaluate.add_argument(
        "--group",
        action="append",
        metavar="GROUP",
        help="threat profile: keep the ATT&CK techniques of this group (id, name or alias, "
        "e.g. G0016, APT29, FIN7); repeatable, or comma-separated",
    )
    evaluate.add_argument(
        "--ai-offense",
        action="store_true",
        help="threat profile for MITRE ATLAS: keep the techniques where the adversary uses "
        "AI (autonomous reconnaissance, exploits written by an agent, deepfake phishing), "
        "countered through the ATT&CK techniques they speed up, instead of the attacks on "
        "your own AI systems",
    )
    evaluate.add_argument(
        "--rule",
        choices=("strongest", "weakest"),
        default=None,
        help="how a technique's level follows from its mitigations: as hard as the strongest "
        "assessed one (default) or the weakest, so that a mature control no longer hides an "
        "immature one",
    )
    evaluate.add_argument(
        "--baseline",
        type=Path,
        metavar="FILE",
        help="a previous questionnaire with its answers: the page and the summary show what "
        "changed since",
    )
    evaluate.add_argument(
        "--logs",
        type=Path,
        help="folder of logs or file to analyze: alerts on facilitated techniques are pointed out",
    )
    _rules_argument(evaluate)
    evaluate.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("vigie-assessment"),
        help="folder for the files (default: ./vigie-assessment)",
    )
    evaluate.add_argument(
        "--format",
        default="html,md",
        help="comma-separated list of html, md and json (default: html,md)",
    )
    evaluate.add_argument(
        "--mappings",
        action="append",
        type=Path,
        metavar="CSV",
        help="a library of validated mappings (control wording -> MITRE ids, see the page's "
        "Export, Mappings): with --map, a control it knows takes its mapping before any "
        "word is read; repeatable",
    )
    evaluate.add_argument(
        "--questionnaire",
        metavar="ID",
        help="with a pack and no ANSWERS: start from this questionnaire of the pack",
    )
    evaluate.add_argument(
        "--preset",
        metavar="ID",
        help="with a pack: its preset of rule, threat profile, ATLAS profile and questionnaire "
        "(options given on the command line win)",
    )
    _pack_argument(evaluate)
    evaluate.add_argument(
        "--no-open", action="store_true", help="do not open the page in the browser"
    )
    _plain_argument(evaluate)
    evaluate.set_defaults(handler=_assess)

    web = commands.add_parser(
        "web",
        help="the assessment as a static web site, to host behind your sign-in",
        description="Write the assessment page as a static site (one HTML file, with its HTTP "
        "headers for nginx and for hosts that read a _headers file). Everything is computed "
        "in the browser: the server sends the same page to everyone and receives nothing, and "
        "the page's Content Security Policy forbids it to send anything anywhere.",
    )
    web_commands = web.add_subparsers(dest="web_command", metavar="build", required=True)
    web_build = web_commands.add_parser("build", help="write the site to a folder")
    web_build.add_argument(
        "-o", "--output", type=Path, default=Path("vigie-web"), help="folder (default: ./vigie-web)"
    )
    web_build.add_argument("--title", help="title of the questionnaire on the page")
    web_build.add_argument(
        "--questionnaire", metavar="ID", help="start from this questionnaire of the pack"
    )
    web_build.add_argument(
        "--preset", metavar="ID", help="start with this preset of the pack (rule, profiles)"
    )
    _pack_argument(web_build)
    web_build.set_defaults(handler=_web_build)

    packs = commands.add_parser(
        "pack",
        help="check a pack, or list the text of the page for its translations",
        description="A pack is a team's own settings for Vigie, as data only: theme and "
        "PowerPoint template of the client report, translations of the page, questionnaires, "
        "a library of validated mappings to MITRE, presets and files to download.",
    )
    pack_commands = packs.add_subparsers(
        dest="pack_command", metavar="check|messages", required=True
    )
    pack_check = pack_commands.add_parser("check", help="read a pack and say what it holds")
    pack_check.add_argument("path", type=Path, help="the pack: a folder or a .zip")
    pack_check.add_argument(
        "--strict",
        action="store_true",
        help="also fail on warnings and on text of the page a locale leaves in English",
    )
    pack_messages = pack_commands.add_parser(
        "messages",
        help="write the English text of the page, to translate (JSON: English -> translation)",
    )
    pack_messages.add_argument("output", type=Path, help="the JSON file to write")
    pack_messages.add_argument(
        "--from",
        dest="existing",
        type=Path,
        metavar="LOCALE",
        help="a locale file whose translations to keep (the rest is left empty)",
    )
    pack_messages.set_defaults(handler=_pack_messages)
    pack_check.set_defaults(handler=_pack_check)

    icon = commands.add_parser(
        "shortcut",
        help="add a desktop icon that opens the Vigie app, or remove it",
        description="Add an icon that opens the Vigie app (vigie ui) without a terminal: "
        "Vigie.app on macOS, a shortcut on the Windows Desktop, a desktop entry on Linux. "
        "Vigie adds it by itself the first time it runs in a terminal; --remove takes it "
        "away for good.",
    )
    icon.add_argument("--remove", action="store_true", help="remove the icon")
    icon.add_argument(
        "--applications",
        action="store_true",
        help="macOS: put Vigie.app in ~/Applications rather than on the Desktop",
    )
    icon.set_defaults(handler=_shortcut)

    rules = commands.add_parser(
        "rules", help="list the detection rules and their ATT&CK or ATLAS mapping"
    )
    _rules_argument(rules)
    rules.set_defaults(handler=_list_rules)

    atlas = commands.add_parser(
        "atlas", help="what MITRE ATLAS says about a technique or about an alert"
    )
    explain = atlas.add_subparsers(
        dest="atlas_command", metavar="explain", required=True
    ).add_parser(
        "explain",
        help="the ATLAS context of a technique or of an alert, and a question about it",
        description="Print what the MITRE ATLAS data shipped with Vigie says about a technique "
        "(description, tactics, maturity, mitigations, related techniques, case studies), "
        "without any network access. With --ask, a language model answers a question from "
        "that context and the events of the alert; every ATLAS id it cites is checked "
        "against the shipped data and an unknown one is marked as unverified.",
        epilog="Providers: mitre is the MITRE ATLAS agent on a local Langflow server "
        "(VIGIE_MITRE_AGENT_URL, _FLOW, _KEY); mitre-mcp is the same agent through the MCP "
        "server of its Langflow project (VIGIE_MITRE_MCP_URL, _TOOL); "
        "local is an OpenAI-compatible server such as "
        "LM Studio (VIGIE_LLM_URL, _MODEL, _KEY); anthropic is the Anthropic API "
        "(pip install 'vigie[agent]', VIGIE_ANTHROPIC_MODEL). auto tries mitre then local, "
        "on this machine only: log content goes to a cloud API only when you name it.",
    )
    explain.add_argument(
        "target",
        metavar="ALERT|AML.Txxxx",
        help="an ATLAS technique id, or an alert of the analyzed logs: its number, or part "
        "of the title or id of its rule",
    )
    explain.add_argument(
        "--logs",
        type=Path,
        help="folder of logs or file the alert comes from (default: the sample logs)",
    )
    _rules_argument(explain)
    explain.add_argument("--ask", metavar="QUESTION", help="question for the language model")
    explain.add_argument(
        "--provider",
        choices=agent.PROVIDERS,
        default="auto",
        help="who answers --ask (default: auto, or VIGIE_AGENT_PROVIDER)",
    )
    explain.set_defaults(handler=_explain)

    server = commands.add_parser(
        "mcp",
        help="serve the assessment tools to an AI agent (Model Context Protocol, stdio)",
        description="Run an MCP server on stdin and stdout, for an MCP client to start: an AI "
        "agent can then assess a maturity questionnaire (assess), explain a MITRE ATT&CK or "
        "ATLAS technique, mitigation or tactic in the context of an assessment (explain), "
        "propose MITRE mitigations for control wordings (map_controls), get the generic "
        "questionnaire (questionnaire_template) and list the sectors and groups of threat "
        "profiles (threat_profiles). The JSON Schemas of Vigie's JSON outputs are resources "
        "(vigie://schemas/assessment-1, vigie://schemas/report-1). Offline: no network, no "
        "file written, and no file read outside the folders given with --allow-dir. Needs "
        'the MCP SDK: pip install "vigie[mcp]".',
        epilog='MCP client configuration: {"mcpServers": {"vigie": {"command": "vigie", '
        '"args": ["mcp", "--allow-dir", "/path/to/questionnaires"]}}}. The agent\'s arguments '
        "are treated as untrusted data: sizes are capped and errors never quote a file.",
    )
    server.add_argument(
        "--allow-dir",
        action="append",
        type=Path,
        metavar="DIR",
        help="folder whose questionnaires (.csv, .xlsx, .json, up to 20 MB) the tools may "
        "read, subfolders included; repeatable. Without it, controls are given inline and "
        "no file is read",
    )
    server.add_argument(
        "--mappings",
        action="append",
        type=Path,
        metavar="CSV",
        help="a library of validated mappings: the tools take them before mapping from words",
    )
    _pack_argument(server)
    server.set_defaults(handler=_mcp)
    return parser


def _min_level_argument(
    parser: argparse.ArgumentParser, shown: str = "shown in the report"
) -> None:
    parser.add_argument(
        "--min-level",
        choices=LEVELS,
        default="low",
        help=f"lowest severity {shown} (default: low)",
    )


def _tz_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tz",
        default="UTC",
        help="time zone of classic syslog lines, e.g. Europe/Berlin (default: UTC)",
    )


def _rules_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rules",
        type=Path,
        action="append",
        metavar="PATH",
        help="Sigma rule file or folder, repeatable; replaces the rules shipped with Vigie",
    )


def _plain_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--plain",
        action="store_true",
        help="plain text output, without colors or animation (as when piped; NO_COLOR too)",
    )


MCP_HINT = 'vigie: vigie mcp needs the MCP SDK 2.x: pip install "vigie[mcp]"'


def _mcp(args: argparse.Namespace) -> int:
    try:
        import mcp.server  # noqa: F401  (the optional extra)
    except ImportError:
        print(MCP_HINT, file=sys.stderr)
        return EXIT_USAGE
    if not _mcp_sdk_supported():
        print(MCP_HINT, file=sys.stderr)
        return EXIT_USAGE
    folders = args.allow_dir or []
    for folder in folders:
        if not folder.is_dir():
            raise UsageError(f"--allow-dir: {folder} is not a folder")
    from vigie.mcp_server import serve

    pack = _pack(args)
    library = MappingLibrary()
    if pack is not None:
        library = library.merged(pack.library)
    if args.mappings:
        try:
            library = library.merged(load_libraries(args.mappings))
        except LibraryError as exc:
            raise UsageError(f"--mappings: {exc}") from exc
    words = (
        normalized_keywords(merge_keywords(raw_keywords(), pack.keywords))
        if pack is not None and pack.keywords
        else None
    )
    return serve(folders, library or None, words)


def _mcp_sdk_supported() -> bool:
    """Whether the installed MCP SDK is a 2.x from 2.3 (the 1.x API differs)."""
    from importlib.metadata import PackageNotFoundError, version

    try:
        found = version("mcp")
    except PackageNotFoundError:  # bundled without its metadata: trust the import
        return True
    parts = [int(part) for part in found.split(".")[:2] if part.isdigit()]
    return len(parts) == 2 and parts[0] == 2 and parts[1] >= 3


def _explain(args: argparse.Namespace) -> int:
    atlas = default_atlas_data()
    facts = None
    if agent.ATLAS_ID.fullmatch(args.target):
        techniques = [args.target.upper()]
        if technique_context(atlas, techniques[0]) is None:
            raise UsageError(
                f"{techniques[0]} is not a technique of MITRE ATLAS {atlas.version}",
                "technique ids look like AML.T0051 or AML.T0051.001",
            )
    else:
        console = Console(plain=True)
        report, _ = _run(
            console,
            args.logs or DEMO_LOGS,
            _load_ruleset(args.rules, console),
            year=None if args.logs else DEMO_YEAR,
            tz=UTC,
            min_level="low",
            full_timeline=False,
            timeline_limit=DEFAULT_TIMELINE_LIMIT,
        )
        wanted = args.target.lower()
        numbered = list(enumerate(report.alerts, 1))
        found = [
            (n, a)
            for n, a in numbered
            if wanted == str(n)
            or (
                not wanted.isdigit()
                and (wanted in a.rule.title.lower() or wanted in str(a.rule.id).lower())
            )
        ]
        if not found:
            listing = "; ".join(f"{n}: {a.rule.title}" for n, a in numbered if a.atlas.techniques)
            raise UsageError(
                f"no alert matches {args.target!r}",
                f"alerts with an ATLAS technique: {listing or 'none'}",
            )
        # Several alerts can match a word: the first one ATLAS knows about is shown.
        number, alert = next((f for f in found if f[1].atlas.techniques), found[0])
        if len(found) > 1:
            others = ", ".join(str(n) for n, _ in found if n != number)
            print(
                f"{len(found)} alerts match {args.target!r}: showing alert {number} "
                f"(others: {others}); give a number to pick one",
                file=sys.stderr,
            )
        techniques = [t.id for t in alert.atlas.techniques]
        if not techniques:
            raise UsageError(f"alert {number} ({alert.rule.title}) maps to no ATLAS technique")
        facts = agent.AlertFacts(
            title=alert.rule.title,
            level=alert.rule.level,
            description=alert.rule.description,
            events=tuple(event.summary for event in alert.evidence),
        )
        print(f"Alert {number}: [{alert.rule.level}] {alert.rule.title}")
        for line in facts.events:
            print(f"  {agent.clean(line)}")  # log content: no escape sequence to the terminal
        print()
    contexts = [c for t in techniques if (c := technique_context(atlas, t)) is not None]
    print("\n\n".join(render_text(c, atlas.version) for c in contexts))
    if not args.ask:
        return 0
    try:
        answer = agent.ask(
            args.ask, atlas=atlas, contexts=contexts, alert=facts, provider=args.provider
        )
    except agent.AgentError as exc:
        _error(str(exc), None)
        return 1
    print(f"\nQuestion: {args.ask}\n\n{answer.text}\n")
    for citation in answer.citations:
        if citation.known:
            print(f"  verified    {citation.id} {citation.name} [{citation.url}]")
        else:
            print(f"  UNVERIFIED  {citation.id} is not in MITRE ATLAS {atlas.version}")
    print(
        f"Generated by {answer.model} ({answer.provider} provider) from the ATLAS entries"
        " and the events of the alert: verify it before acting on it."
    )
    return 0


def _analyze(args: argparse.Namespace) -> int:
    console = Console(plain=args.plain)
    formats = _formats(args.format)
    tz = _timezone(args.tz)
    if not args.logs.exists():
        raise UsageError(
            f"no such file or directory: {args.logs}",
            "check the path; to see Vigie at work on sample logs first, run: vigie demo",
        )
    _check_output(args.output)
    if args.year is not None and not MIN_YEAR <= args.year <= MAX_YEAR:
        raise UsageError(f"--year expects a year from {MIN_YEAR} to {MAX_YEAR}, got {args.year}")
    if args.timeline_limit < 1:
        raise UsageError(f"--timeline-limit expects a positive number, got {args.timeline_limit}")
    if args.open and "html" not in formats:
        raise UsageError("--open opens the HTML report", "add html to --format, e.g. html,json")
    ruleset = _load_ruleset(args.rules, console)

    _header(console, f"analyzing {args.logs}")
    report, elapsed = _run(
        console,
        args.logs,
        ruleset,
        year=args.year,
        tz=tz,
        min_level=args.min_level,
        full_timeline=args.full_timeline,
        timeline_limit=args.timeline_limit,
    )
    written = _write(report, args.output, formats)
    _summary(
        console,
        report,
        written,
        source=args.logs,
        min_level=args.min_level,
        timeline_limit=args.timeline_limit,
        elapsed=elapsed,
        browse=args.output / "report.html" if args.open else None,
        tip="add --open to open the report in your browser when the analysis is done"
        if "html" in formats
        else None,
    )
    return 0


def _demo(args: argparse.Namespace) -> int:
    console = Console(plain=args.plain)
    # resolve(): on Windows, %TEMP% can hold a short 8.3 name (C:\Users\ABCDEF~1\...);
    # print the folder under its real name.
    output = args.output or Path(tempfile.mkdtemp(prefix="vigie-demo-")).resolve()
    _check_output(output)
    ruleset = _load_ruleset(None, console)
    intro = "the sample logs shipped with Vigie: synthetic AI agent logs and a Linux auth.log"
    if console.fancy:
        _header(console, f"demo on {intro}")
    else:
        print(f"Analyzing {intro}.")
    report, elapsed = _run(
        console,
        DEMO_LOGS,
        ruleset,
        year=DEMO_YEAR,
        tz=UTC,
        min_level="low",
        full_timeline=False,
        timeline_limit=DEFAULT_TIMELINE_LIMIT,
    )
    written = _write(report, output, ["html"])
    _summary(
        console,
        report,
        written,
        source=DEMO_LOGS,
        min_level="low",
        timeline_limit=DEFAULT_TIMELINE_LIMIT,
        elapsed=elapsed,
        browse=None if args.no_open else output / "report.html",
        tip=None,
    )
    return 0


def _check_output(output: Path) -> None:
    if output.exists() and not output.is_dir():
        raise UsageError(
            f"--output must be a folder, {output} is a file",
            "give a folder, new or existing, for example: -o ./vigie-report",
        )


def _header(console: Console, text: str) -> None:
    if console.fancy:
        console.print(f"{console.bold('Vigie')} {console.dim(__version__)}  {text}")


def _run(
    console: Console,
    logs: Path,
    ruleset: RuleSet,
    *,
    year: int | None,
    tz: tzinfo,
    min_level: str,
    full_timeline: bool,
    timeline_limit: int,
) -> tuple[Report, float]:
    """Analyze and build the report, with a progress line on a terminal."""
    started = time.monotonic()
    rule_count = len(ruleset.detections) + len(ruleset.correlations)
    progress = AnalysisProgress(console, rule_count)
    with Spinner(console, progress.line):
        analysis = analyze(
            logs, rules=ruleset, year=year, tz=tz, progress=progress if console.fancy else None
        )
    report = build_report(
        analysis,
        generated_at=datetime.now(UTC),
        min_level=min_level,
        full_timeline=full_timeline,
        timeline_limit=timeline_limit,
    )
    return report, time.monotonic() - started


def _write(report: Report, output: Path, formats: list[str]) -> list[Path]:
    output.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = output / f"report.{fmt}"
        # Lone surrogates (a non UTF-8 file name, "\ud800" in JSON logs) cannot be
        # encoded: write them as escapes rather than fail halfway through a file.
        path.write_text(RENDERERS[fmt](report), encoding="utf-8", errors="backslashreplace")
        written.append(path)
    return written


def _summary(
    console: Console,
    report: Report,
    written: list[Path],
    *,
    source: Path,
    min_level: str,
    timeline_limit: int,
    elapsed: float,
    browse: Path | None,
    tip: str | None,
) -> None:
    """What was found and where the report is: plain lines, or a summary box on a terminal.

    The plain lines are what scripts may read: they do not change.
    """
    if not report.files:
        console.print(f"warning: no supported log file found in {source}", err=True)
        console.print(f"hint: {SUPPORTED}. To see Vigie at work, run: vigie demo", err=True)
    warnings = sum(len(f.warnings) for f in report.files)
    hidden = sum(report.hidden_by_level.values())
    if not console.fancy:
        print(
            f"Read {report.event_count} events from {len(report.files)} file(s)"
            + (f", {len(report.skipped)} skipped" if report.skipped else "")
            + (f", {warnings} parser warning(s) listed in the report" if warnings else "")
            + f". {report.rule_count} rules loaded."
        )
        counts = ", ".join(
            f"{count} {level}" for level, count in report.level_counts.items() if count
        )
        print(
            f"Alerts: {counts or 'none'}"
            + (f" ({hidden} below {min_level} not shown)" if hidden else "")
            + "."
        )
        if report.timeline_omitted:
            print(
                f"Timeline: {report.timeline_omitted} event(s) beyond the first "
                f"{timeline_limit} left out (see --timeline-limit)."
            )
        if browse is not None:
            _browse(console, browse)
        print("Report: " + ", ".join(str(path) for path in written))
        return

    notes = []
    if hidden:
        lower = next(iter(report.hidden_by_level))
        notes.append(f"{hidden} below {min_level} not shown (--min-level {lower} shows them)")
    if warnings:
        notes.append(f"{warnings} parser warning(s), listed in the report")
    if report.skipped:
        notes.append(f"{len(report.skipped)} file(s) skipped, listed in the report")
    if report.timeline_omitted:
        notes.append(f"timeline: {report.timeline_omitted} event(s) left out (--timeline-limit)")
    count = report.alert_count
    show_summary(
        console,
        headline=(count, "alert to review" if count == 1 else "alerts to review"),
        counts=report.level_counts,
        notes=notes,
        top=_top_alerts(report),
        footer=f"{report.event_count:,} events from {len(report.files)} file(s), "
        f"{report.rule_count} rules, {elapsed:.1f} s",
    )
    if browse is not None:
        _browse(console, browse)
    elif tip:
        console.print(console.dim(f"Tip: {tip}."))
    console.print(f"{console.bold('Report:')} " + ", ".join(str(path) for path in written))


def _top_alerts(report: Report, limit: int = 3) -> list[TopAlert]:
    frameworks = (default_attack_data(), default_atlas_data())
    return [
        TopAlert(
            level=summary.rule.level,
            title=summary.rule.title,
            count=summary.alert_count,
            techniques=tuple(
                technique.id
                for framework in frameworks
                for technique in framework.map_tags(summary.rule.tags).techniques
            ),
        )
        for summary in report.rules[:limit]
    ]


def _browse(console: Console, path: Path) -> None:
    try:
        opened = webbrowser.open(path.resolve().as_uri())
    except webbrowser.Error:
        opened = False
    if opened:
        console.print(
            console.dim("Opening the report in your browser.")
            if console.fancy
            else ("Opening the report in your browser.")
        )
    else:
        console.print(f"warning: could not open a browser; open {path} yourself", err=True)


ASSESS_RENDERERS = {
    "html": render_assessment_html,
    "md": render_assessment_markdown,
    "json": render_assessment_json,
}


def _assess(args: argparse.Namespace) -> int:
    console = Console(plain=args.plain)
    scale = None if args.scale is None else _scale(args.scale)
    if args.template:
        return _write_template(console, args.template)
    formats = _formats(args.format)
    _check_output(args.output)
    pack = _pack(args)
    preset = _preset(pack, args.preset)
    if preset is not None:
        args.rule = args.rule or preset.rule
        if not (args.sector or args.group):
            args.sector = preset.sector or None
            args.group = list(preset.groups) or None
        args.ai_offense = args.ai_offense or preset.ai_offense
        args.questionnaire = args.questionnaire or preset.questionnaire or None
    args.rule = args.rule or "strongest"
    library = MappingLibrary()
    if pack is not None:
        library = library.merged(pack.library)
    if args.mappings:
        try:
            library = library.merged(load_libraries(args.mappings))
        except LibraryError as exc:
            raise UsageError(f"--mappings: {exc}") from exc
    logs, year = args.logs, None
    if args.demo:
        if args.answers or args.logs:
            raise UsageError("--demo uses its own answers and logs", "drop ANSWERS and --logs")
        args.answers, logs, year = DEMO_ASSESSMENT, DEMO_LOGS, DEMO_YEAR
    try:
        if args.answers:
            questionnaire = questionnaires.load(args.answers, scale=scale, unmapped_ok=args.map)
        elif args.questionnaire:
            questionnaire = _pack_questionnaire(pack, args.questionnaire)
            if not args.map and any(not c.maps_to_something for c in questionnaire.controls):
                args.map = True  # a pack's questionnaire may rely on its mapping library
        else:
            questionnaire = questionnaires.generic()
            if scale is not None and scale != questionnaire.scale:
                questionnaire.scale = scale
    except questionnaires.QuestionnaireError as exc:
        hint = "vigie assess --template answers.csv writes a questionnaire to start from"
        if "no column maps the controls to MITRE" in str(exc):
            hint = "add --map: Vigie proposes the mitigations of each control from its wording"
        raise UsageError(str(exc), hint) from exc
    knowledge = default_knowledge()
    if args.ai_offense:
        knowledge = ai_offense(knowledge)
    profile = None
    if args.sector or args.group:
        names = [name for value in args.group or [] for name in value.split(",") if name.strip()]
        try:
            profile = knowledge.profile(args.sector or "", names)
        except ProfileError as exc:
            raise UsageError(str(exc)) from exc
    baseline = None
    if args.baseline:
        try:
            baseline = questionnaires.load(
                args.baseline, scale=questionnaire.scale, unmapped_ok=args.map
            )
        except questionnaires.QuestionnaireError as exc:
            raise UsageError(f"--baseline: {exc}") from exc
    suggested: dict[str, list[dict[str, Any]]] = {}
    validated: dict[str, Any] = {}
    if args.map:
        known = set(knowledge.mitigations)
        words = (
            normalized_keywords(merge_keywords(raw_keywords(), pack.keywords))
            if pack is not None and pack.keywords
            else None
        )
        questionnaire, mapped = map_questionnaire(questionnaire, known, library, words)
        if baseline is not None:
            baseline, _ = map_questionnaire(baseline, known, library, words)
        suggested = proposals(mapped)
        for item in mapped:
            if item.validated is not None:
                validated[item.control.id] = item.validated
    if args.demo:
        questionnaire.title = "Sample organization (demo)"
    if args.title:
        questionnaire.title = args.title
    observed: dict[str, int] = {}
    if logs and not logs.exists():
        raise UsageError(f"no such file or directory: {logs}")
    ruleset = _load_ruleset(args.rules, console)
    rules = [*ruleset.detections, *ruleset.correlations]
    detection = detection_of(rules, (default_attack_data(), default_atlas_data()))
    detection_source = (
        f"the {len(rules)} detection rules of {', '.join(str(p) for p in args.rules)}"
        if args.rules
        else f"the {len(rules)} detection rules shipped with Vigie"
    )
    if logs:
        _header(console, f"analyzing {logs}" if not args.demo else "analyzing the sample logs")
        report, _ = _run(
            console,
            logs,
            ruleset,
            year=year,
            tz=UTC,
            min_level="low",
            full_timeline=False,
            timeline_limit=DEFAULT_TIMELINE_LIMIT,
        )
        observed = observed_techniques(report.alerts)
    assessment = assess(
        questionnaire,
        knowledge,
        observed=observed,
        profile=profile,
        detection=detection,
        detection_source=detection_source,
        baseline=baseline,
        rule=args.rule,
    )
    assessment.suggested = suggested
    assessment.validated = validated
    args.output.mkdir(parents=True, exist_ok=True)
    written = []
    if args.map:
        path = args.output / "questionnaire-mapped.csv"
        path.write_text(
            "\ufeff" + _mapped_csv(questionnaire, suggested, validated), encoding="utf-8"
        )
        written.append(path)
        _mapping_summary(console, questionnaire, suggested, validated)
    for fmt in formats:
        path = args.output / f"assessment.{fmt}"
        if fmt == "html":
            text = render_assessment_html(assessment, pack=pack, library=library)
        else:
            text = ASSESS_RENDERERS[fmt](assessment)
        path.write_text(text, encoding="utf-8")
        written.append(path)
    _assessment_summary(console, assessment, logs is not None)
    for path in written:
        console.print(f"{path.suffix[1:].upper():>4}: {path}")
    if "html" in formats and not args.no_open:
        _browse(console, args.output / "assessment.html")
    return 0


def _scale(value: int) -> int:
    try:
        return questionnaires.check_scale(value)
    except questionnaires.QuestionnaireError as exc:
        raise UsageError(str(exc)) from exc


def _write_template(console: Console, path: Path) -> int:
    questionnaire = questionnaires.generic()
    if path.suffix.lower() == ".json":
        rows = questionnaires.to_rows(questionnaire)
        keys = ["id", "domain", "title", "description", "mitigations", "techniques"]
        keys += ["maturity", "notes"]
        controls = [dict(zip(keys, row, strict=True)) for row in rows[1:]]
        for control in controls:
            control["maturity"] = None
        text = json.dumps(
            {"title": questionnaire.title, "scale": questionnaire.scale, "controls": controls},
            indent=2,
            ensure_ascii=False,
        )
        path.write_text(text + "\n", encoding="utf-8")
    elif path.suffix.lower() in (".csv", ".txt"):
        # A byte order mark, so Excel opens the file as UTF-8.
        path.write_text("\ufeff" + questionnaires.to_csv(questionnaire), encoding="utf-8")
    else:
        raise UsageError("--template writes a .csv or a .json file")
    console.print(
        f"Wrote the generic questionnaire ({len(questionnaire.controls)} controls) to {path}. "
        "Fill in the maturity column (0 to 5), then run: vigie assess " + str(path)
    )
    return 0


def _mapped_csv(
    questionnaire: questionnaires.Questionnaire,
    suggested: dict[str, list[dict[str, Any]]],
    validated: dict[str, Any] | None = None,
) -> str:
    """The questionnaire with the proposed mitigations, and on what words each rests."""
    rows = questionnaires.to_rows(questionnaire)
    rows[0].append("mapped by vigie")
    for row, control in zip(rows[1:], questionnaire.controls, strict=True):
        found = suggested.get(control.id, [])
        entry = (validated or {}).get(control.id)
        if entry is not None:
            who = f" by {entry.validated_by}" if entry.validated_by else ""
            when = f" on {entry.validated_on}" if entry.validated_on else ""
            row.append(f"validated{who}{when} (mapping library)")
            continue
        row.append(
            "; ".join(
                f"{s['mitigation']} {s['confidence']} ({', '.join(map(str, s['terms']))})"
                for s in found
            )
        )
    buffer = io.StringIO()
    csv.writer(buffer, lineterminator="\n").writerows(
        [[questionnaires.csv_cell(cell) for cell in row] for row in rows]
    )
    return buffer.getvalue()


def _mapping_summary(
    console: Console,
    questionnaire: questionnaires.Questionnaire,
    suggested: dict[str, list[dict[str, Any]]],
    validated: dict[str, Any] | None = None,
) -> None:
    unmapped = [c for c in questionnaire.controls if not c.maps_to_something]
    likely = sum(1 for found in suggested.values() if found[0]["confidence"] == "likely")
    known = f"{len(validated)} control(s) took a validated mapping; " if validated else ""
    console.print(
        f"{known}Mapped {len(suggested)} control(s) from their wording ({likely} likely, "
        f"{len(suggested) - likely} possible); {len(unmapped)} left unmapped. Check "
        "questionnaire-mapped.csv (or the page), correct it, and run vigie assess on it."
    )


def _web_build(args: argparse.Namespace) -> int:
    from vigie.web import build

    pack = _pack(args)
    preset = _preset(pack, args.preset)
    questionnaire_id = args.questionnaire or (preset.questionnaire if preset else "")
    questionnaire = _pack_questionnaire(pack, questionnaire_id) if questionnaire_id else None
    _check_output(args.output)
    try:
        site = build(args.output, pack, questionnaire, preset, args.title)
    except ProfileError as exc:
        raise UsageError(f"preset {preset.id if preset else ''}: {exc}") from exc
    for path in site.files:
        print(path)
    print(
        f"Serve {site.index.parent} as static files, with the headers of security-headers.conf "
        "(nginx) or _headers; nothing else is needed."
    )
    return 0


def _pack_check(args: argparse.Namespace) -> int:
    from vigie.packs import load_pack
    from vigie.packs.messages import missing

    try:
        pack = load_pack(args.path)
    except (PackError, OSError) as exc:
        print(f"vigie: {exc}", file=sys.stderr)
        return 1
    print(f"{pack.name} ({pack.id}{' ' + pack.version if pack.version else ''})")
    if pack.description:
        print(f"  {pack.description}")
    locales = ", ".join(sorted(pack.locales)) or "none"
    print(f"  locales: {locales} (default: {pack.default_locale or 'en'})")
    template = "yes" if pack.theme["pptx"]["template"] else "no"
    print(f"  theme: {pack.theme['name']}, PowerPoint template: {template}")
    print(f"  questionnaires: {', '.join(q.id for q in pack.questionnaires) or 'none'}")
    print(f"  validated mappings: {len(pack.library)}")
    print(f"  presets: {', '.join(p.id for p in pack.presets) or 'none'}")
    print(f"  downloads: {', '.join(d.name for d in pack.downloads) or 'none'}")
    problems = list(pack.warnings)
    knowledge = default_knowledge()
    for preset in pack.presets:
        if not (preset.sector or preset.groups):
            continue
        try:
            knowledge.profile(preset.sector, list(preset.groups))
        except ProfileError as exc:
            problems.append(f"preset {preset.id}: {exc}")
    gaps = {lang: missing(messages) for lang, messages in pack.locales.items()}
    for problem in problems:
        print(f"  warning: {problem}")
    for lang, left in gaps.items():
        if left:
            print(f"  {lang}: {len(left)} text(s) left in English, e.g. {left[0][:70]!r}")
    if args.strict and (problems or any(gaps.values())):
        return 1
    return 0


def _pack_messages(args: argparse.Namespace) -> int:
    from vigie.packs.messages import catalog

    existing: dict[str, str] = {}
    if args.existing:
        try:
            data = json.loads(args.existing.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise UsageError(f"--from: {exc}") from exc
        if isinstance(data, dict):
            existing = {k: v for k, v in data.items() if isinstance(v, str)}
    out = catalog(existing)
    args.output.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    left = sum(1 for k, v in out.items() if not k.startswith("_") and v == "")
    print(f"Wrote {len(out) - 2} texts to {args.output} ({left} to translate).")
    return 0


def _pack_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--pack",
        type=Path,
        metavar="PATH",
        help="a pack (folder or .zip with vigie-pack.json): a team's theme, translations, "
        "questionnaires, validated mappings and presets (default: $VIGIE_PACK, or the pack "
        "bundled in the app)",
    )


def _pack(args: argparse.Namespace) -> Pack | None:
    try:
        return active_pack(getattr(args, "pack", None))
    except (PackError, OSError) as exc:
        raise UsageError(f"pack: {exc}", "vigie pack check PATH explains what is wrong") from exc


def _preset(pack: Pack | None, preset_id: str | None) -> Preset | None:
    if not preset_id:
        return None
    if pack is None:
        raise UsageError("--preset needs a pack", "add --pack PATH or set VIGIE_PACK")
    found = next((p for p in pack.presets if p.id == preset_id), None)
    if found is None:
        names = ", ".join(p.id for p in pack.presets) or "none"
        raise UsageError(f"the pack has no preset {preset_id!r} (it has: {names})")
    return found


def _pack_questionnaire(pack: Pack | None, questionnaire_id: str) -> questionnaires.Questionnaire:
    if pack is None:
        raise UsageError("--questionnaire needs a pack", "add --pack PATH or set VIGIE_PACK")
    found = pack.questionnaire(questionnaire_id)
    if found is None:
        names = ", ".join(q.id for q in pack.questionnaires) or "none"
        raise UsageError(f"the pack has no questionnaire {questionnaire_id!r} (it has: {names})")
    return copy.deepcopy(found.questionnaire)


def _assessment_summary(console: Console, assessment: Assessment, with_logs: bool) -> None:
    q = assessment.questionnaire
    console.print(f"{q.title}: {q.answered} of {len(q.controls)} controls answered.")
    if q.ratings:
        read = ", ".join(f"{word} = {level:g}" for word, level in q.ratings.items())
        console.print(f"Ratings in words read as levels: {read}.")
    if assessment.rule == "weakest":
        console.print("Rule: the weakest link (a technique is as hard as its weakest mitigation).")
    if is_ai_offense(assessment.knowledge):
        console.print("MITRE ATLAS threat profile: attacks augmented by AI.")
    if assessment.profile:
        console.print(
            f"Threat profile: {assessment.profile.label} "
            f"({len(assessment.profile.groups)} ATT&CK group(s))."
        )
    for warning in q.warnings[:5]:
        console.print(f"warning: {warning}", err=True)
    if len(q.warnings) > 5:
        console.print(f"warning: and {len(q.warnings) - 5} more, listed on the page", err=True)
    if assessment.unknown_ids:
        console.print(
            "warning: unknown to the MITRE data shipped with Vigie: "
            + ", ".join(assessment.unknown_ids[:10]),
            err=True,
        )
    for result in assessment.frameworks:
        framework = result.framework
        if not result.assessed:
            console.print(f"{framework.label}: nothing assessed yet.")
            continue
        blocked = framework.stage(result.blocked_at) if result.blocked_at else None
        path = (
            f"the easiest path is blocked at {blocked.name}"
            if blocked
            else "nothing blocks the easiest path"
        )
        console.print(
            f"{framework.label}: exposure {result.exposure_index}/100, "
            f"{result.counts['facilitated']} {STATUS_LABELS['facilitated'].lower()}, "
            f"{result.counts['partial']} partly hindered, {result.counts['hindered']} hindered; "
            f"{path}."
        )
    for number, priority in enumerate(assessment.priorities[:3], start=1):
        console.print(
            f"  {number}. raise {priority.control.id} {priority.control.title} to "
            f"{priority.target:g}: {len(priority.relieved)} technique(s) no longer facilitated"
        )
    if with_logs:
        seen = assessment.observed_open
        console.print(
            f"Alerts on {len(seen)} technique(s) the maturity leaves open."
            if seen
            else "No alert on a technique the maturity leaves open."
        )
    if assessment.detection is not None and q.answered:
        console.print(
            f"{len(assessment.blind_spots)} technique(s) left open that "
            f"{assessment.detection_source} do not detect."
        )
    for change in assessment.comparison():
        if change.index_change is not None:
            console.print(
                f"Since the baseline, {change.label}: exposure {change.index_before} → "
                f"{change.index_after} ({change.index_change:+d}), {len(change.improved)} "
                f"technique(s) improved, {len(change.worsened)} worsened."
            )


def _watch(args: argparse.Namespace) -> int:
    console = Console(plain=args.plain)
    tz = _timezone(args.tz)
    if not args.files and not (args.macos or args.journald or args.windows):
        raise UsageError(
            "nothing to watch: give log files to follow, or --macos, --journald or --windows",
            "for example: vigie watch /var/log/auth.log",
        )
    if args.macos and (sys.platform != "darwin" or not Path(LOG_COMMAND).exists()):
        raise UsageError("--macos reads the unified log of the Mac Vigie runs on: it needs macOS")
    if args.journald and not (sys.platform.startswith("linux") and shutil.which(JOURNALCTL)):
        raise UsageError(
            "--journald reads the systemd journal of the Linux machine Vigie runs on: "
            "it needs Linux with journalctl",
            "on a system with an auth.log, follow it instead: vigie watch /var/log/auth.log",
        )
    if args.windows and (sys.platform != "win32" or not shutil.which(windows_wevtutil())):
        raise UsageError(
            "--windows reads the event log of the Windows machine Vigie runs on: it needs Windows"
        )
    if args.channel and not args.windows:
        raise UsageError("--channel chooses the Windows channels to follow: add --windows")
    if args.refresh < 1:
        raise UsageError(f"--refresh expects a positive number of seconds, got {args.refresh}")
    _check_output(args.output)
    formats = {path: _followed_format(path) for path in args.files}
    ruleset = _load_ruleset(args.rules, console)

    sources: list[Source] = [FileSource(path, fmt, tz=tz) for path, fmt in formats.items()]
    notes: list[str] = []
    if args.windows:
        try:
            channels, notes = windows_sources(args.channel or WINDOWS_CHANNELS)
        except WatchError as exc:
            raise UsageError(str(exc)) from exc
        if not channels:
            raise UsageError("no Windows channel to follow: " + "; ".join(notes))
        sources += channels
    if args.macos:
        sources.append(UnifiedLogSource(args.predicate))
    if args.journald:
        hint = journal_access_hint()
        if hint:
            notes.append(hint)
        sources.append(JournaldSource())
    notifier = desktop_notifier()
    if notifier is None and args.notify_level != "off" and sys.platform.startswith("linux"):
        notes.append(
            "no desktop notifications: notify-send is missing "
            "(install libnotify-bin on Debian and Ubuntu, libnotify elsewhere)"
        )
    notify_level = None if args.notify_level == "off" or notifier is None else args.notify_level
    report_path = args.output / "report.html"
    watcher = Watcher(
        sources,
        ruleset,
        report_path,
        min_level=args.min_level,
        notify_level=notify_level,
        refresh=args.refresh,
        notifier=notifier or (lambda title, message: None),
        console=console,
    )
    names = [str(path) for path in args.files]
    if args.windows:
        names += [
            f"the Windows {source.channel} log"
            for source in sources
            if isinstance(source, WindowsEventSource)
        ]
    if args.macos:
        names.append("the macOS unified log")
    if args.journald:
        names.append("the systemd journal")
    rule_count = len(ruleset.detections) + len(ruleset.correlations)
    lines = [
        f"Watching {', '.join(names)} with {rule_count} rules. Stop with Ctrl-C.",
        f"Alerts at level {args.min_level} and above are printed"
        + (f"; {notify_level} and above also raise a notification." if notify_level else "."),
        f"Report: {report_path} (reloads every {args.refresh} s)",
    ]
    if console.fancy:
        _header(console, "watch")
        for line in lines:
            console.print(console.dim(line))
    else:
        for line in lines:
            print(line, flush=True)
    for note in notes:
        console.print(f"note: {note}", err=True)
    try:
        watcher.run()
    finally:
        console.clear_live()
        counts = {level: 0 for level in reversed(LEVELS)}
        for alert in watcher.alerts:
            counts[alert.rule.level] += 1
        summary = ", ".join(f"{count} {level}" for level, count in counts.items() if count)
        if console.fancy:
            shown = {
                level: count
                for level, count in counts.items()
                if LEVELS.index(level) >= LEVELS.index(args.min_level)
            }
            show_summary(
                console,
                headline=(sum(shown.values()), f"alerts at level {args.min_level} and above"),
                counts=shown,
                notes=[],
                top=[],
                footer=f"Stopped. Read {watcher.event_count:,} events from {len(sources)} "
                f"source(s).",
                animate=False,
            )
            console.print(f"{console.bold('Report:')} {report_path}")
        else:
            print(
                f"\nStopped. Read {watcher.event_count} events, alerts: {summary or 'none'}. "
                f"Report: {report_path}"
            )
    return 0


def _ui(args: argparse.Namespace) -> int:
    from vigie.ui.server import serve  # the app's modules load only when asked for

    if args.port is not None and not 0 < args.port < 65536:
        raise UsageError(f"--port expects a port number from 1 to 65535, got {args.port}")
    try:
        return serve(port=args.port, open_browser=not args.no_open, pack=_pack(args))
    except OSError as exc:
        raise UsageError(
            f"cannot listen on port {args.port}: {exc.strerror or exc}",
            "pick another port, or leave --port out to use a free one",
        ) from exc


def _shortcut(args: argparse.Namespace) -> int:
    from vigie import shortcut

    if args.remove:
        removed = shortcut.remove()
        for path in removed:
            print(f"Removed {path}")
        if not removed:
            print("No Vigie icon to remove.")
        return 0
    try:
        made = shortcut.create(applications=args.applications)
    except (shortcut.ShortcutError, OSError) as exc:
        raise UsageError(f"could not add the icon: {exc}") from exc
    for path in made:
        print(f"Created {path}")
    print("Double-click it to open the Vigie app. Remove it with: vigie shortcut --remove")
    return 0


def _followed_format(path: Path) -> str:
    if not path.is_file():
        raise UsageError(f"no such file: {path}", "check the path of the log file to follow")
    fmt = detect_format(path)
    if path.suffix == ".gz" or fmt not in FOLLOWED_FORMATS:
        raise UsageError(
            f"{path}: vigie watch follows auth.log files, unified log exports (ndjson) and "
            "AI agent logs (JSON Lines); analyze other logs with vigie analyze",
            f"run: vigie analyze {path}",
        )
    return fmt


def _list_rules(args: argparse.Namespace) -> int:
    ruleset = _load_ruleset(args.rules)
    frameworks = (default_attack_data(), default_atlas_data())
    rules = sorted(
        [*ruleset.detections, *ruleset.correlations],
        key=lambda rule: (-rule.meta.severity, rule.meta.title),
    )
    hidden = ruleset.hidden_rule_ids()
    for rule in rules:
        techniques = ", ".join(
            technique.id
            for framework in frameworks
            for technique in framework.map_tags(rule.meta.tags).techniques
        )
        note = " (feeds a correlation)" if rule.meta.id in hidden else ""
        print(f"{rule.meta.level:<13} {rule.meta.title}{note}  [{techniques}]")
    return 0


def _load_ruleset(paths: list[Path] | None, console: Console | None = None) -> RuleSet:
    """Load the ``--rules`` paths, or the shipped rules; report rejected rules on stderr."""
    for path in paths or []:
        if not path.exists():
            raise UsageError(f"no such rule file or directory: {path}")
    ruleset = load_rules(paths if paths else RULES_DIR)
    for error in ruleset.errors:
        message = f"warning: rule rejected: {error}"
        if console:
            console.print(message, err=True)
        else:
            print(message, file=sys.stderr)
    if not ruleset.detections and not ruleset.correlations:
        raise UsageError(
            "no valid rule loaded from " + ", ".join(map(str, paths or [RULES_DIR])),
            "the warnings above say why each rule was rejected",
        )
    return ruleset


def _formats(value: str) -> list[str]:
    formats = [item.strip().lower() for item in value.split(",") if item.strip()]
    unknown = [item for item in formats if item not in RENDERERS]
    if unknown or not formats:
        raise UsageError(
            f"--format expects html, md or json, got {value!r}", "for example: --format html,json"
        )
    return list(dict.fromkeys(formats))


def _timezone(name: str) -> tzinfo:
    # UTC, the default, needs no time zone database: Windows has none of its own
    # (the tzdata package provides it there for the other names).
    if name.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise UsageError(
            f"unknown time zone {name!r}",
            "use a name from the time zone database, such as UTC or Europe/Paris",
        ) from exc


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
