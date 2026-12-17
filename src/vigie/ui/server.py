"""``vigie ui``: the Vigie app, served to the browser from this computer only.

The server listens on 127.0.0.1 and hands out the same HTML report as
``vigie analyze``. Because it runs on the machine of a security analyst and
reads logs, it is strict about who talks to it:

* the address of the app carries a bootstrap code, good once and for a minute
  or two: the first page exchanges it for a session cookie (HttpOnly,
  SameSite=Strict, named after the port) and gives the page the app's token.
  The address, printed in the terminal or the log and kept in the history, is
  useless once opened. On Linux, where every user can read the arguments of
  every process, the server answers only the programs of the user who started
  it (the owner of the client's socket, in ``/proc/self/net/tcp``), so the code
  in the arguments of the browser is no use to anyone else, but under WSL, on a
  Chromebook and when asked (:func:`any_local_user`); on macOS and Windows
  the browser is opened on a page of Vigie's private data folder that sends it
  on to that address, so the code never shows in the arguments of a process.
  The API needs the token, in an ``X-Vigie-Token`` header
  that a page of another site cannot set; the cookie, which browsers also send
  to every other server on 127.0.0.1, only opens the pages and their event
  streams;
* the pages that show log content (reports, the assessment) are sandboxed: they
  run in an origin of their own, without the token, cookies or storage of the
  app, and ask it for what they need with ``postMessage``;
* the Host header must be ``127.0.0.1:<port>`` or ``localhost:<port>``, so a
  web page cannot reach the server through DNS rebinding;
* no CORS header is ever sent, and request bodies have a size limit;
* it reads only what an analysis needs: the logs the user picked, uploaded
  copies in a private temporary folder (deleted when the analysis ends and
  when the server stops), and the reports it wrote itself;
* it stops on Ctrl-C, or a few minutes after the last open page stopped
  checking in;
* the only request it sends out is a question to GitHub, at most once a day,
  about the number of the latest release (:mod:`vigie.updates`), which the
  user or the machine can turn off.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from jinja2 import ChoiceLoader, Environment, PackageLoader, StrictUndefined
from markupsafe import escape

from vigie import __version__
from vigie.analysis import analyze
from vigie.assess import questionnaire as questionnaires
from vigie.assess.engine import assess, detection_of, observed_techniques
from vigie.assess.knowledge import default_knowledge
from vigie.assess.render import render_html as render_assessment
from vigie.atlas import agent, default_atlas_data
from vigie.atlas.context import technique_context
from vigie.attack import default_attack_data
from vigie.collect import detect_format
from vigie.demo import DEMOS, demo_for
from vigie.i18n import LANGS, Texts, normalize_lang, text
from vigie.icons import ICONS_DIR
from vigie.models import LEVELS
from vigie.packs import Pack, template_values, texts_of
from vigie.report.builder import build_report
from vigie.report.render import agent_facts, render_html, timestamp
from vigie.rules import RULES_DIR
from vigie.safeio import private_dir, visible, write_text
from vigie.sigma.loader import RuleSet, load_rules
from vigie.timeutils import UTC
from vigie.updates import UpdateCheck
from vigie.userdirs import data_dir, load_config, save_config, windows_program
from vigie.watch import FOLLOWED_FORMATS, FileSource, Source, Watcher, describe

PREFERRED_PORT = 47731  # the same port each launch keeps the theme the user picked
MAX_JSON = 64 * 1024
MAX_UPLOAD = 1024**3  # per file
MAX_UPLOAD_FILES = 5000
MAX_DRAIN = 16 * 1024 * 1024  # a refused body up to this size is read away so the 413 gets through
IDLE_TIMEOUT = 300.0  # seconds without any request before the server stops
RECENT_LIMIT = 20
CODE_LIFETIME = 120.0  # seconds a bootstrap code can wait to be opened
# Seconds a connection may wait on the other end, reading or writing: an event stream
# writes at least every STREAM_PING seconds, well within it.
REQUEST_TIMEOUT = 60.0
STREAM_PING = 15.0
# What a refused program may send before its answer (Handler._refuse): the head of one
# request, read for the two headers that choose the answer, and no more.
REFUSED_HEAD = 8 * 1024
REFUSED_TIMEOUT = 5.0
# Set to 1, the app answers every program of this computer on Linux, as it does on macOS
# and Windows (any_local_user): for a browser that reaches it through a program of another
# user, on a computer no one else uses.
ANY_LOCAL_USER = "VIGIE_UI_ANY_LOCAL_USER"
# The page the browser is opened on, on macOS and Windows (App.launch_page): it sends the
# browser on to the app's address, with its code, and needs neither the network nor a script.
LAUNCH_PAGE = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={url}"><title>Vigie</title></head>
<body><p><a href="{url}">{address}</a></p></body></html>
"""
# What a program the app refuses gets when it asks for a page (Handler._refuse): why, and
# what to do, without a script, a link or anything to fetch.
REFUSED_PAGE = """<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Vigie</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:42rem;margin:3rem auto;padding:0 1rem}}
code{{font-size:.95em;overflow-wrap:anywhere}}</style></head>
<body><h1>{title}</h1><p>{reason}</p><p>{help}</p></body></html>
"""
# What the pages showing log content may do, as an iframe of the app and on their own: run
# their script, open links in new tabs (outside the sandbox), download exports and print.
# Never allow-same-origin: they get an origin of their own, without the app's token.
SANDBOX = "allow-scripts allow-popups allow-popups-to-escape-sandbox allow-downloads allow-modals"
REPORT_ID = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
# Questions answered at once: a local model serves one or two, more would only queue.
ASKING = threading.BoundedSemaphore(2)


class _Slot:
    """One place taken in a semaphore, given back once however many times it is called."""

    def __init__(self, semaphore: threading.BoundedSemaphore) -> None:
        self._semaphore, self._lock, self._held = semaphore, threading.Lock(), True

    def __call__(self) -> None:
        with self._lock:
            if self._held:
                self._held = False
                self._semaphore.release()


TOKEN_ID = re.compile(r"^[0-9a-f]{24}$")
# Requests a browser makes without the header: page loads, and the event streams of jobs.
DOCUMENT = re.compile(
    r"^/(?:|reports/[^/]+/[^/]+|assess/[^/]+|watches/[^/]+/[^/]+|api/(?:analyses|watches)/[^/]+/events)$"
)
WATCH_REPORT = re.compile(r"^/watches/([0-9a-f]{24})/report\.html$")
# Added by the app to the pages it frames: the theme comes from the address the app gave
# (?theme=) and from the app's messages, which only the parent window may send; the
# language follows the app's the same way. The app's guided tour cannot read these pages
# either: it asks them, by message, about the parts it lights, with CSS selectors only
# ("find", "rects", "scroll", "click" among TOUR_CLICKS, "state"), and they tell it when
# they scroll. In a frame, links that leave the page open in a new tab, so that the frame
# never shows another site, which could then post to the app.
FRAMED_SCRIPT = b"""<script>
(function () {
  var root = document.documentElement;
  var asked = /[?&]theme=(light|dark)(?:&|$)/.exec(location.search);
  if (asked) { root.setAttribute("data-theme", asked[1]); }
  var framed = window.parent !== window;
  function toApp(message) { window.parent.postMessage(message, location.origin); }

  // ---- The guided tour of the app ----
  // What the tour may click: an alert's "why" button, a stage of the attack path (it opens
  // the drawer), the drawer's close button.
  var TOUR_CLICKS = ".card .why, #chain-list .node, #drawer-close";
  // The bars the page may keep at its top when scrolled: the report's toolbar, the
  // assessment's menu. Only these are looked at: the first question costs as little on a
  // report of a hundred thousand elements as on a short one, well within the tour's second.
  var BARS = "#toolbar, body > .masthead";
  var followed = false;
  function selector(value) {
    return typeof value === "string" && value.length > 0 && value.length <= 200;
  }
  function first(value) {
    try { return document.querySelector(value); } catch (e) { return null; }
  }
  function box(el) {
    if (!el) { return null; }
    var r = el.getBoundingClientRect();
    return {
      left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height
    };
  }
  function shown(el) { var r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0; }
  // The height of the bars the page keeps at its top when scrolled, so that the tour does
  // not bring a part under them.
  function barsHeight() {
    var most = 0;
    Array.prototype.forEach.call(document.querySelectorAll(BARS), function (el) {
      var style = getComputedStyle(el);
      var top = parseFloat(style.top);
      var h = el.offsetHeight;
      var stuck = style.position === "sticky" || style.position === "fixed";
      if (stuck && top <= 8 && h && h < innerHeight / 3 && el.getClientRects().length) {
        most = Math.max(most, h + top);
      }
    });
    return most;
  }
  function tour(data) {
    var op = data.op;
    if (typeof data.id !== "number" || (op !== "scroll" && !selector(data.selector))) { return; }
    var el = op === "scroll" ? null : first(data.selector);
    var reply = { type: "vigie-tour-reply", id: data.id };
    if (op === "find") {
      reply.found = !!el;
      reply.visible = !!el && shown(el);
    } else if (op === "rects") {
      var extra = data.extra === undefined ? [] : data.extra;
      if (!Array.isArray(extra) || extra.length > 8 || !extra.every(selector)) { return; }
      reply.found = !!el;
      reply.visible = !!el && shown(el);
      reply.rect = box(el);
      reply.extra = extra.map(function (value) { return box(first(value)); });
      reply.sticky = barsHeight();
    } else if (op === "scroll") {
      if (typeof data.by !== "number" || !isFinite(data.by)) { return; }
      window.scrollBy({
        top: Math.max(-1e6, Math.min(1e6, data.by)),
        behavior: data.behavior === "smooth" ? "smooth" : "auto"
      });
    } else if (op === "click") {
      reply.clicked = !!el && el.matches(TOUR_CLICKS);
      if (reply.clicked) {
        // The focus stays in the tour's dialog: what the click opens does not take it (a
        // sandboxed page may not take it without the user's action anyway).
        var focus = HTMLElement.prototype.focus;
        HTMLElement.prototype.focus = function () {};
        try { el.click(); } finally { HTMLElement.prototype.focus = focus; }
      }
    } else if (op === "state") {
      reply.found = !!el;
      if (el) {
        reply.hidden = el.hidden === true;
        reply.expanded = el.getAttribute("aria-expanded") === "true";
        reply.elementId = el.id;
      }
    } else {
      return;
    }
    followed = true;
    toApp(reply);
  }
  // Once the tour has asked, the page tells it when it scrolls, at most once a frame.
  var queued = false;
  function moved() {
    if (!framed || !followed || queued) { return; }
    queued = true;
    requestAnimationFrame(function () { queued = false; toApp({ type: "vigie-tour-scroll" }); });
  }
  window.addEventListener("scroll", moved, { passive: true });
  window.addEventListener("resize", moved);

  window.addEventListener("message", function (event) {
    var data = event.data;
    if (!framed || !data) { return; }
    if (event.source !== window.parent || event.origin !== location.origin) { return; }
    if (data.type === "vigie-tour") { tour(data); return; }
    if (data.type !== "vigie-theme") { return; }
    if (data.theme === "light" || data.theme === "dark") {
      root.setAttribute("data-theme", data.theme);
    }
    // en, fr, or a language a pack adds (pt-BR): VigieI18n takes only the page's own.
    var code = /^[a-z]{2,3}(?:-[A-Z]{2})?$/;
    var lang = typeof data.lang === "string" && code.test(data.lang) ? data.lang : null;
    if (lang && window.VigieI18n) {
      window.VigieI18n.set(lang, data.sources === "fr" ? "fr" : "en", true);
    }
  });

  // ---- Links ----
  // In a frame, a link that leaves the page opens in a new tab, out of the sandbox and
  // without an opener: the frame keeps this page. Places in the page and downloads stay.
  document.addEventListener("click", function (event) {
    var target = event.target;
    var link = framed && target && target.closest ? target.closest("a[href], area[href]") : null;
    if (!link || link.hasAttribute("download")) { return; }
    var href = link.getAttribute("href");
    var url;
    try { url = new URL(href, location.href); } catch (e) { return; }
    var page = location.href.split("#")[0];
    if (href.indexOf("#") >= 0 && url.href.split("#")[0] === page) { return; }
    link.setAttribute("target", "_blank");
    link.setAttribute("rel", "noopener noreferrer");
  }, true);
})();
</script>
"""


# The CSP source of FRAMED_SCRIPT, for the pages whose policy lists their scripts' hashes.
FRAMED_HASH = (
    b"'sha256-"
    + base64.b64encode(
        hashlib.sha256(FRAMED_SCRIPT.split(b"<script>", 1)[1].rsplit(b"</script>", 1)[0]).digest()
    )
    + b"'"
)


class HTTPError(Exception):
    """An error for the page: ``code`` names its text in the app's catalog (vigie/i18n)."""

    def __init__(
        self,
        status: HTTPStatus,
        message: str,
        code: str | None = None,
        args: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.text_args = args or {}  # not "args": Exception keeps its message there

    def payload(self) -> dict[str, Any]:
        data: dict[str, Any] = {"error": str(self)}
        if self.code:
            data["code"] = self.code
            data["args"] = self.text_args
        return data


# --- Jobs: an analysis, or a watch, publishing events to the page ------------------


class Channel:
    """Events of one job, kept so a page that connects late (or again) gets them all."""

    def __init__(self, keep: int = 2000) -> None:
        self.events: list[tuple[int, str, dict[str, Any]]] = []
        self.finished = False
        self._next = 0
        self._keep = keep
        self._cond = threading.Condition()

    def emit(self, kind: str, data: dict[str, Any], *, final: bool = False) -> None:
        with self._cond:
            self.events.append((self._next, kind, data))
            self._next += 1
            # A long watch keeps its latest events only (the page holds the rest).
            if len(self.events) > self._keep:
                del self.events[: len(self.events) - self._keep]
            self.finished = self.finished or final
            self._cond.notify_all()

    def since(self, seq: int, timeout: float) -> tuple[list[tuple[int, str, dict[str, Any]]], bool]:
        with self._cond:
            if not any(event[0] >= seq for event in self.events) and not self.finished:
                self._cond.wait(timeout)
            return [event for event in self.events if event[0] >= seq], self.finished


class Analysis:
    """One analysis run by the app, in a thread."""

    def __init__(self, app: App, source: dict[str, Any]) -> None:
        self.app = app
        self.id = new_report_id()
        self.source = source
        self.channel = Channel()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        source = self.source
        path: Path = source["path"]
        last_match = [0.0]

        def progress(stage: str, **details: Any) -> None:
            if stage == "match":
                now = time.monotonic()
                if details["done"] < details["total"] and now - last_match[0] < 0.1:
                    return  # a few updates a second are enough for the page
                last_match[0] = now
            if "path" in details:  # a file name, from a folder of logs: every character shows
                details["path"] = visible(details["path"], one_line=True)
            self.channel.emit("progress", {"stage": stage, **details})

        try:
            started = time.monotonic()
            ruleset = self.app.ruleset()
            self.channel.emit("progress", {"stage": "start", "rules": rule_count(ruleset)})
            result = analyze(path, rules=ruleset, year=source.get("year"), progress=progress)
            # The app writes no JSON report and has no --all-alerts: the page says so.
            report = build_report(result, generated_at=datetime.now(UTC), elsewhere="app")
            folder = private_dir(self.app.reports_dir / self.id)
            # In the language of the app when the analysis started, as the page showed it.
            lang = source.get("lang") or self.app.lang()
            html = render_html(report, lang=lang, pack=self.app.pack)
            write_text(folder / "report.html", html, errors="backslashreplace")
            # What a question asked from the report is answered from (see _ask).
            write_text(folder / "agent.json", json.dumps(agent_facts(report)))
            # The techniques of its alerts, for an assessment crossed with them (_assessment).
            write_text(folder / "observed.json", json.dumps(observed_techniques(report.alerts)))
            entry = {
                "id": self.id,
                "label": visible(source["label"], one_line=True),
                "kind": source["kind"],
                "demo": source.get("demo", ""),
                "version": __version__,
                "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "events": report.event_count,
                "files": len(report.files),
                "skipped": len(report.skipped),
                "alerts": report.alert_count,
                "counts": report.level_counts,
                "hidden": sum(report.hidden_by_level.values()),
                "first": timestamp(report.first_event) if report.first_event else None,
                "last": timestamp(report.last_event) if report.last_event else None,
                "seconds": round(time.monotonic() - started, 2),
                "top": [
                    {"level": s.rule.level, "title": s.rule.title, "count": s.alert_count}
                    for s in report.rules[:3]
                ],
            }
            self.app.recent.add(entry)
            outcome = ("done", entry)
        except Exception as exc:  # the page must hear about any failure
            outcome = ("failed", friendly_error(exc))
        # The uploaded copies are not needed any more: the report holds the evidence.
        if source.get("upload"):
            self.app.uploads.discard(source["upload"])
        self.channel.emit(*outcome, final=True)


class WatchSession:
    """Logs followed for the app's Watch tab, in a thread, until stopped."""

    def __init__(self, app: App, paths: list[Path], label: str, lang: str = "en") -> None:
        self.app = app
        self.id = secrets.token_hex(12)
        self.label = label
        self.channel = Channel()
        self.paused = False
        self.stopped = threading.Event()
        self.folder = Path(tempfile.mkdtemp(prefix="vigie-watch-", dir=app.temp_root))
        self.report_path = self.folder / "report.html"
        sources: list[Source] = [FileSource(path, detect_format(path) or "") for path in paths]
        self.watcher = Watcher(
            sources,
            app.ruleset(),
            self.report_path,
            notify_level=None,
            refresh=5,
            out=_Discard(),
            notifier=lambda title, message: None,
            lang=lang,
            pack=app.pack,
            elsewhere="app",
        )
        self.started = time.monotonic()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self) -> None:
        watcher = self.watcher
        threshold = LEVELS.index(watcher.min_level)
        rates: list[tuple[float, int]] = []
        try:
            watcher.write_report(live=True)
            while not self.stopped.is_set():
                count = 0
                if not self.paused:
                    before = watcher.event_count
                    for alert in watcher.step():
                        if alert.rule.severity >= threshold:
                            self.channel.emit("alert", self.alert_data(alert))
                    count = watcher.event_count - before
                    watcher.update_report()
                now = time.monotonic()
                rates = [(t, n) for t, n in rates if now - t <= 10] + [(now, count)]
                span = max(1.0, now - rates[0][0]) if len(rates) > 1 else 1.0
                shown = [a for a in watcher.alerts if a.rule.severity >= threshold]
                self.channel.emit(
                    "status",
                    {
                        "sources": len(watcher.sources),
                        "events": watcher.event_count,
                        "rate": round(sum(n for _, n in rates) / span, 1),
                        "alerts": len(shown),
                        "counts": {
                            level: sum(1 for a in shown if a.rule.level == level)
                            for level in reversed(LEVELS[threshold:])
                        },
                        "paused": self.paused,
                        "seconds": int(now - self.started),
                    },
                )
                self.stopped.wait(1.0)
        except Exception as exc:
            self.channel.emit("failed", friendly_error(exc))
        finally:
            for source in watcher.sources:
                with contextlib.suppress(Exception):
                    source.close()
            with contextlib.suppress(Exception):
                watcher.write_report(live=False)
            self.channel.emit("stopped", {"events": watcher.event_count}, final=True)

    def alert_data(self, alert: Any) -> dict[str, Any]:
        techniques = [
            technique.id
            for framework in (default_attack_data(), default_atlas_data())
            for technique in framework.map_tags(alert.rule.tags).techniques
        ]
        return {
            "level": alert.rule.level,
            "title": alert.rule.title,
            "time": timestamp(alert.last_seen),
            "techniques": techniques,
            "what": describe(alert)[:400],
        }


class _Discard:
    def write(self, text: str) -> int:
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


# --- Stores ------------------------------------------------------------------------


class Recent:
    """The latest analyses made in the app, in ``recent.json`` next to their reports."""

    def __init__(self, folder: Path) -> None:
        self.file = folder / "recent.json"
        self.folder = folder
        self._lock = threading.Lock()

    def load(self) -> list[dict[str, Any]]:
        try:
            data = json.loads(self.file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        if not isinstance(data, list):
            return []
        entries = []
        for entry in data:
            if isinstance(entry, dict) and REPORT_ID.match(str(entry.get("id", ""))):
                if isinstance(entry.get("label"), str):
                    # Earlier versions kept the name of the logs as it came (Analysis.run).
                    entry["label"] = visible(entry["label"], one_line=True)
                entries.append(entry)
        return entries

    def add(self, entry: dict[str, Any]) -> None:
        with self._lock:
            entries = [entry, *[e for e in self.load() if e["id"] != entry["id"]]]
            for old in entries[RECENT_LIMIT:]:
                shutil.rmtree(self.folder / old["id"], ignore_errors=True)
            self._write(entries[:RECENT_LIMIT])

    def remove(self, report_id: str) -> bool:
        with self._lock:
            entries = self.load()
            kept = [e for e in entries if e["id"] != report_id]
            if len(kept) == len(entries):
                return False
            shutil.rmtree(self.folder / report_id, ignore_errors=True)
            self._write(kept)
            return True

    def get(self, report_id: str) -> dict[str, Any] | None:
        return next((e for e in self.load() if e["id"] == report_id), None)

    def _write(self, entries: list[dict[str, Any]]) -> None:
        private_dir(self.folder)
        write_text(self.file, json.dumps(entries, indent=1) + "\n")


class Uploads:
    """Copies of the files the browser sends, each set in its own private folder."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._lock = threading.Lock()
        self._sets: dict[str, dict[str, Any]] = {}

    def new(self) -> str:
        upload_id = secrets.token_hex(12)
        folder = self.root / upload_id
        folder.mkdir(mode=0o700)
        with self._lock:
            self._sets[upload_id] = {"folder": folder, "files": 0, "names": []}
        return upload_id

    def folder(self, upload_id: str) -> Path:
        with self._lock:
            entry = self._sets.get(upload_id)
        if entry is None:
            raise HTTPError(HTTPStatus.NOT_FOUND, "unknown upload")
        return entry["folder"]

    def add_file(self, upload_id: str, relative: str) -> Path:
        folder = self.folder(upload_id)
        parts = [part for part in relative.replace("\\", "/").split("/") if part not in ("", ".")]
        if not parts or any(part == ".." or ":" in part or "\x00" in part for part in parts):
            raise HTTPError(HTTPStatus.BAD_REQUEST, "invalid file name")
        target = folder.joinpath(*parts)
        if folder.resolve() not in target.resolve().parents:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "invalid file name")
        with self._lock:
            entry = self._sets[upload_id]
            if entry["files"] >= MAX_UPLOAD_FILES:
                raise HTTPError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too many files", "app.err.too_many"
                )
            entry["files"] += 1
            entry["names"].append("/".join(parts))
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def names(self, upload_id: str) -> list[str]:
        with self._lock:
            return list(self._sets.get(upload_id, {}).get("names", []))

    def discard(self, upload_id: str) -> None:
        with self._lock:
            entry = self._sets.pop(upload_id, None)
        if entry:
            shutil.rmtree(entry["folder"], ignore_errors=True)


# --- The app -------------------------------------------------------------------------


class App:
    """State shared by the request handlers of one ``vigie ui`` run."""

    def __init__(
        self,
        *,
        token: str | None = None,
        session: str | None = None,
        reports_dir: Path | None = None,
        idle_timeout: float = IDLE_TIMEOUT,
        opener: Callable[[str], Any] = webbrowser.open,
        reveal: Callable[[Path], Any] | None = None,
        updates: UpdateCheck | None = None,
        pack: Pack | None = None,
        say: Callable[[str], None] | None = None,
    ) -> None:
        self.token = token or secrets.token_urlsafe(32)  # the API's, in X-Vigie-Token
        self.session = session or secrets.token_urlsafe(32)  # the cookie's: pages only
        self._codes: dict[str, float] = {}  # bootstrap code -> when it expires (monotonic)
        self.launch: Path | None = None  # the page the browser was opened on (launch_page)
        self.pack = pack
        # Reports hold evidence: Vigie's data folder is for the user only (0700), even
        # when an earlier version made it readable by others.
        self.reports_dir = reports_dir or private_dir(data_dir(), tighten=True) / "reports"
        self.temp_root = Path(tempfile.mkdtemp(prefix="vigie-ui-"))
        os.chmod(self.temp_root, 0o700)
        self.uploads = Uploads(self.temp_root)
        self.recent = Recent(self.reports_dir)
        self.analyses: dict[str, Analysis] = {}
        self.watches: dict[str, WatchSession] = {}
        self.idle_timeout = idle_timeout
        self.last_seen = time.monotonic()
        self.opener = opener
        self.reveal = reveal or reveal_in_file_manager
        self.updates = updates or UpdateCheck()
        self.say = say or _say  # the terminal, or app.log for the programs without one
        self._warned: set[str] = set()
        self._warned_lock = threading.Lock()
        # On Linux, why the app answers every program of the machine (any_local_user), or
        # None: it answers only those of its user (Handler._peer_refusal).
        self.any_local_user = any_local_user()
        self.port = 0
        self._ruleset: RuleSet | None = None
        self._lock = threading.Lock()
        loader = ChoiceLoader(
            [PackageLoader("vigie.ui", "templates"), PackageLoader("vigie.report", "templates")]
        )
        self.templates = Environment(loader=loader, autoescape=True, undefined=StrictUndefined)

    def ruleset(self) -> RuleSet:
        with self._lock:
            if self._ruleset is None:
                self._ruleset = load_rules(RULES_DIR)
            return self._ruleset

    def touch(self) -> None:
        self.last_seen = time.monotonic()

    def warn_once(self, kind: str, text: str) -> None:
        """Print ``text`` the first time a problem of this ``kind`` comes up: a program that
        keeps connecting must not fill the log."""
        with self._warned_lock:
            if kind in self._warned:
                return
            self._warned.add(kind)
        self.say(text)

    @property
    def cookie(self) -> str:
        """Named after the port: two apps on this machine never take each other's cookie."""
        return f"vigie-{self.port}"

    def new_code(self, lifetime: float = CODE_LIFETIME) -> str:
        """A bootstrap code for the address to open: good once, for ``lifetime`` seconds."""
        code = secrets.token_urlsafe(24)
        now = time.monotonic()
        with self._lock:
            self._codes = {c: end for c, end in self._codes.items() if end > now}
            self._codes[code] = now + lifetime
        return code

    def redeem(self, code: str) -> bool:
        """Whether ``code`` is a bootstrap code still good; it is burned either way."""
        # Compared as bytes: compare_digest refuses a str with characters past ASCII.
        given = code.encode("utf-8", "backslashreplace")
        with self._lock:
            found = next((c for c in self._codes if hmac.compare_digest(c.encode(), given)), None)
            end = self._codes.pop(found, 0.0) if found is not None else 0.0
        return end > time.monotonic()

    def launch_page(self, url: str) -> Path:
        """A page that sends the browser on to ``url``, to open the browser on (macOS and
        Windows).

        Opening the browser on ``url`` itself would put its code in the arguments of the
        browser and of the programs that start it, which other users of the machine may be
        able to read. The page is readable by the user only, in Vigie's private data folder,
        and is removed once a code is used and when the app stops. Not on Linux, where a
        browser installed as a snap cannot read hidden folders such as ``~/.local/share``:
        there the app answers only the user's programs (:meth:`Handler._peer_refusal`).
        """
        page = private_dir(data_dir(), tighten=True) / f"open-{self.port}.html"
        address = f"http://127.0.0.1:{self.port}/"
        write_text(page, LAUNCH_PAGE.format(url=escape(url), address=escape(address)))
        self.launch = page
        return page

    def forget_launch(self) -> None:
        """Remove the page the browser was opened on: its code is used, or the app stops."""
        page, self.launch = self.launch, None
        if page is not None:
            with contextlib.suppress(OSError):
                page.unlink()

    def idle(self) -> bool:
        return time.monotonic() - self.last_seen > self.idle_timeout

    def settings(self) -> dict[str, Any]:
        """The app's settings kept in config.json: language, MITRE texts, tour seen."""
        config = load_config()
        lang = normalize_lang(config.get("lang"), self.pack_langs())
        return {
            "lang": lang,
            "sources": "fr" if config.get("sources") == "fr" else "en",
            "tour_seen": config.get("tour_seen") is True,
        }

    def save_settings(self, changes: dict[str, Any]) -> dict[str, Any]:
        kept: dict[str, Any] = {}
        if "lang" in changes:
            lang = normalize_lang(changes["lang"], self.pack_langs())
            if lang is None:
                known = ", ".join((*LANGS, *self.pack_langs()))
                raise HTTPError(HTTPStatus.BAD_REQUEST, f"lang must be one of {known}")
            kept["lang"] = lang
        if "sources" in changes:
            if changes["sources"] not in ("en", "fr"):
                raise HTTPError(HTTPStatus.BAD_REQUEST, "sources must be en or fr")
            kept["sources"] = changes["sources"]
        if "tour_seen" in changes:
            if not isinstance(changes["tour_seen"], bool):
                raise HTTPError(HTTPStatus.BAD_REQUEST, "tour_seen must be true or false")
            kept["tour_seen"] = changes["tour_seen"]
        if kept:
            # A settings folder that cannot be written: the page keeps its own copy.
            with contextlib.suppress(OSError):
                save_config(kept)
        return {**self.settings(), **kept}

    def pack_langs(self) -> tuple[str, ...]:
        """The languages the pack adds to Vigie's."""
        return tuple(code for code in (self.pack.locales if self.pack else {}) if code not in LANGS)

    def lang(self, accept: str = "") -> str:
        """The language the pages are written in: the one chosen, else the pack's, else the
        browser's."""
        chosen = self.settings()["lang"]
        if chosen:
            return chosen
        if self.pack and self.pack.lang:
            return self.pack.lang
        for part in accept.split(","):
            lang = normalize_lang(part.split(";")[0], self.pack_langs())
            if lang:
                return lang
        return "en"

    def page(self, accept_language: str = "", *, with_token: bool) -> str:
        """The app's page; it carries the token only when it answers a bootstrap code."""
        icon = (ICONS_DIR / "vigie.svg").read_text(encoding="utf-8")
        texts = Texts(
            self.lang(accept_language), ("common", "glossary", "app", "tour"), **texts_of(self.pack)
        )
        template = self.templates.get_template("app.html.j2")
        return template.render(
            token=self.token if with_token else "",
            sandbox=SANDBOX,
            max_upload=MAX_UPLOAD,
            version=__version__,
            rules=rule_count(self.ruleset()),
            platform=sys.platform,
            favicon="data:image/svg+xml," + _url_quote(icon),
            tour_seen=self.settings()["tour_seen"],
            sources=self.settings()["sources"],
            **template_values(self.pack),
            **texts.globals(),
        )

    def close(self) -> None:
        for session in list(self.watches.values()):
            session.stopped.set()
        for session in list(self.watches.values()):
            session.thread.join(timeout=5)
        shutil.rmtree(self.temp_root, ignore_errors=True)
        self.forget_launch()


def rule_count(ruleset: RuleSet) -> int:
    return len(ruleset.detections) + len(ruleset.correlations)


def new_report_id() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)


def friendly_error(exc: Exception) -> dict[str, Any]:
    """What the page shows when an analysis or a watch fails: a message and its text key.

    File names and messages come from a folder of logs: every character of them shows.
    """
    if isinstance(exc, FileNotFoundError):
        path = visible(exc.filename or exc, one_line=True)
        return {
            "message": f"Vigie could not find {path}.",
            "code": "app.err.not_found",
            "args": {"path": path},
        }
    if isinstance(exc, PermissionError):
        path = visible(exc.filename or "this file", one_line=True)
        return {
            "message": f"Vigie is not allowed to read {path}.",
            "code": "app.err.not_allowed",
            "args": {"path": path},
        }
    detail = visible(exc, one_line=True)
    return {
        "message": f"The analysis stopped: {detail}",
        "code": "app.err.stopped",
        "args": {"detail": detail},
    }


def reveal_in_file_manager(path: Path) -> None:
    """Show ``path`` in Finder, Explorer or the Linux file manager."""
    if sys.platform == "darwin":
        command = ["open", "-R", str(path)]
    elif sys.platform == "win32":
        # By its full path: a bare name is looked for in the current folder first.
        command = [windows_program("explorer.exe"), f"/select,{path}"]
    else:
        command = ["xdg-open", str(path.parent)]
    subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _url_quote(text: str) -> str:
    return quote(" ".join(text.split()), safe=" =:/,'")


def followable(path: Path) -> list[Path]:
    """Log files ``vigie watch`` can follow: the file itself, or those in a folder."""
    candidates = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    found = []
    for candidate in candidates[:2000]:
        if candidate.suffix.lower() == ".gz" or any(
            part.startswith(".") for part in candidate.parts[-1:]
        ):
            continue
        try:
            if detect_format(candidate) in FOLLOWED_FORMATS:
                found.append(candidate)
        except OSError:
            continue
    return found


# --- Who is at the other end of a connection (Linux) ----------------------------------

# The sockets of the app's network namespace. /proc/net is a link to it that a /proc
# mounted with subset=pid (as some sandboxes and containers mount it) does not show.
PROC_NET = Path("/proc/self/net")
# Where the user's browser runs outside this Linux, and reaches the app through a relay of
# the system, which belongs to root or is not in this Linux at all.
WSL_MARKERS = ("/proc/sys/fs/binfmt_misc/WSLInterop", "/proc/sys/fs/binfmt_misc/WSLInterop-late")
CROSTINI_MARKERS = ("/opt/google/cros-containers", "/dev/.cros_milestone")
# Printed when the app starts and answers every program of the machine.
ANY_LOCAL_USER_WARNINGS = {
    "asked": f"{ANY_LOCAL_USER}=1 is set: the app answers every program of this computer, "
    "whatever user runs it, that has its address, its cookie or its token. Leave it unset on "
    "a computer that other people use.",
    "wsl": "Vigie runs under WSL, where a browser of Windows reaches the app through a relay "
    "of the system: it cannot tell the users of this Linux apart, and answers every program "
    "that has its address, its cookie or its token.",
    "crostini": "Vigie runs in the Linux of a Chromebook, where the browser of ChromeOS "
    "reaches the app through a relay of the system: it cannot tell the users of this Linux "
    "apart, and answers every program that has its address, its cookie or its token.",
}


def any_local_user(
    environ: dict[str, str] | None = None,
    *,
    exists: Callable[[str], bool] = os.path.exists,
    release: str | None = None,
) -> str | None:
    """Why the app answers every program of the machine on Linux, or None when it answers
    only those of its user (:meth:`Handler._peer_refusal`).

    ``"asked"`` when ``VIGIE_UI_ANY_LOCAL_USER`` is 1. ``"wsl"`` under WSL: a browser of
    Windows reaches the app through the relay of WSL, a program of root, or from outside
    the Linux altogether, where its socket is in no table. ``"crostini"`` in the Linux of a
    Chromebook, whose browser comes through the port forwarder of the container.
    """
    env = os.environ if environ is None else environ
    if env.get(ANY_LOCAL_USER, "").strip() == "1":
        return "asked"
    release = platform.uname().release if release is None else release
    if "microsoft" in release.lower() or any(exists(path) for path in WSL_MARKERS):
        return "wsl"
    if any(exists(path) for path in CROSTINI_MARKERS):
        return "crostini"
    return None


def proc_address(host: str, port: int, *, six: bool = False, byteorder: str = sys.byteorder) -> str:
    """``host:port`` (IPv4) as the ``tcp`` table of /proc writes it, or ``tcp6`` with ``six``.

    The kernel keeps an address in network order and prints each of its 32-bit words as a
    number of the machine's byte order: 127.0.0.1 is ``0100007F`` on x86 and ARM, and
    ``7F000001`` on a big-endian machine. The port is a plain number. An IPv6 socket that
    reaches an IPv4 address holds it as ``::ffff:a.b.c.d``.
    """
    packed = ipaddress.IPv4Address(host).packed
    if six:
        packed = bytes(10) + b"\xff\xff" + packed
    words = (int.from_bytes(packed[i : i + 4], byteorder) for i in range(0, len(packed), 4))
    return "".join(f"{word:08X}" for word in words) + f":{port:04X}"


def owner_in(lines: Iterable[str], local: str, remote: str) -> int | None:
    """The uid of the socket of a ``tcp`` table of /proc bound to ``local`` and connected
    to ``remote`` (both as :func:`proc_address` writes them), or None.

    The columns are ``sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout
    inode``. A socket its program has closed, waiting for its last packets, has no inode
    (and shows uid 0): it belongs to nobody, and is passed over.
    """
    for line in lines:
        fields = line.split()
        if (
            len(fields) > 9
            and fields[1].upper() == local
            and fields[2].upper() == remote
            and fields[9] != "0"
        ):
            return int(fields[7])
    return None


def socket_owner(local: tuple[str, int], remote: tuple[str, int]) -> int | None:
    """The uid of the user whose program holds the TCP socket of this machine bound to
    ``local`` and connected to ``remote``, or None when ``/proc/self/net/tcp`` and ``tcp6``
    list no such socket. Read afresh at each call, and only as far as that socket.

    Raises OSError when ``/proc/self/net/tcp`` cannot be read (``tcp6`` is missing on a
    kernel without IPv6), and ValueError on an address that is not IPv4.
    """
    for name, six in (("tcp", False), ("tcp6", True)):
        want = (proc_address(*local, six=six), proc_address(*remote, six=six))
        try:
            with open(PROC_NET / name, encoding="ascii", errors="replace") as lines:
                owner = owner_in(lines, *want)
        except FileNotFoundError:
            if not six:
                raise
            continue
        if owner is not None:
            return owner
    return None


# --- HTTP ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "Vigie"
    sys_version = ""
    app: App  # set on the subclass made by make_server
    # On every read and write of the socket (StreamRequestHandler.setup): a program that
    # stops sending or reading holds a thread for a minute at most.
    timeout = REQUEST_TIMEOUT
    # Whether the program at the other end may talk to the app (None) or not (the answer it
    # gets): looked up once the connection is accepted, before any of it is read, as one
    # handler serves one connection, which keeps its owner.
    peer_refusal: HTTPError | None = None

    def setup(self) -> None:
        super().setup()
        self.peer_refusal = self._peer_refusal()

    def handle(self) -> None:
        if self.peer_refusal is None:
            super().handle()
        else:
            self._refuse(self.peer_refusal)

    # Routing ------------------------------------------------------------------------

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        self._serve("POST")

    def do_PUT(self) -> None:
        self._serve("PUT")

    def do_DELETE(self) -> None:
        self._serve("DELETE")

    def _serve(self, method: str) -> None:
        try:
            url = urlsplit(self.path)
            self._check_host()
            if method == "GET" and url.path == "/" and "code" in parse_qs(url.query):
                self._bootstrap(parse_qs(url.query)["code"][0])
                return
            watch = WATCH_REPORT.match(url.path) if method == "GET" else None
            if not (watch and watch.group(1) in self.app.watches):
                # The live report of a watch is opened, and reloads itself, from a sandboxed
                # tab that the cookie does not follow: its address, with the 96 random bits
                # of the watch, is the key. Everything else needs the token or the cookie.
                self._check_token(method, url.path)
            self.app.touch()
            self._route(method, url.path)
        except HTTPError as exc:
            self._send_json(exc.payload(), exc.status)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _route(self, method: str, path: str) -> None:
        app = self.app
        parts = [unquote(part) for part in path.strip("/").split("/")] if path != "/" else []
        if method == "GET" and not parts:
            page = app.page(self.headers.get("Accept-Language") or "", with_token=False)
            self._send(page.encode("utf-8"), "text/html; charset=utf-8", page=True)
        elif method == "GET" and parts == ["api", "state"]:
            self._send_json(
                {
                    "version": __version__,
                    "platform": sys.platform,
                    "recent": app.recent.load(),
                    "reports": str(app.reports_dir),
                    "watches": [
                        {"id": w.id, "label": w.label, "running": not w.stopped.is_set()}
                        for w in app.watches.values()
                    ],
                }
            )
        elif method == "GET" and parts == ["api", "settings"]:
            self._send_json(app.settings())
        elif method == "PUT" and parts == ["api", "settings"]:
            self._send_json(app.save_settings(self._read_json()))
        elif method == "GET" and parts == ["api", "update"]:
            self._send_json(app.updates.state())
        elif method == "PUT" and parts == ["api", "update"]:
            enabled = self._read_json().get("enabled")
            if not isinstance(enabled, bool):
                raise HTTPError(HTTPStatus.BAD_REQUEST, "enabled must be true or false")
            try:
                app.updates.set_enabled(enabled)
            except OSError as exc:
                raise HTTPError(
                    HTTPStatus.INTERNAL_SERVER_ERROR, "the setting could not be saved"
                ) from exc
            self._send_json(app.updates.state())
        elif method == "POST" and parts == ["api", "heartbeat"]:
            self._read_json()
            self._send_json({"ok": True})
        elif method == "POST" and parts == ["api", "uploads"]:
            self._read_json()
            self._send_json({"id": app.uploads.new()}, HTTPStatus.CREATED)
        elif method == "PUT" and len(parts) >= 4 and parts[:2] == ["api", "uploads"]:
            self._receive_file(parts[2], "/".join(parts[3:]))
        elif method == "POST" and parts == ["api", "analyses"]:
            self._start_analysis(self._read_json())
        elif method == "GET" and len(parts) == 4 and parts[:2] == ["api", "analyses"]:
            if parts[3] != "events":
                raise HTTPError(HTTPStatus.NOT_FOUND, "not found")
            analysis = app.analyses.get(parts[2])
            if analysis is None:
                raise HTTPError(HTTPStatus.NOT_FOUND, "unknown analysis")
            self._stream(analysis.channel)
        elif method == "GET" and parts == ["assess", "assessment.html"]:
            self._send(self._assessment(None), "text/html; charset=utf-8", report=True)
        elif method == "GET" and len(parts) == 3 and parts[0] == "reports":
            if parts[2] == "assessment.html":
                body = self._assessment(parts[1])
                self._send(body, "text/html; charset=utf-8", report=True)
                return
            if parts[2] != "report.html":
                raise HTTPError(HTTPStatus.NOT_FOUND, "not found")
            self._send_file(self._report_file(parts[1]))
        elif method == "POST" and len(parts) == 4 and parts[:2] == ["api", "reports"]:
            body = self._read_json()
            report = self._report_file(parts[2])
            if parts[3] == "ask":
                self._send_json(self._ask(report.with_name("agent.json"), body))
                return
            if parts[3] == "open":
                app.opener(report.resolve().as_uri())
            elif parts[3] == "reveal":
                app.reveal(report)
            else:
                raise HTTPError(HTTPStatus.NOT_FOUND, "not found")
            self._send_json({"ok": True})
        elif method == "DELETE" and len(parts) == 3 and parts[:2] == ["api", "reports"]:
            if not REPORT_ID.match(parts[2]) or not app.recent.remove(parts[2]):
                raise HTTPError(HTTPStatus.NOT_FOUND, "unknown report")
            self._send_json({"ok": True})
        elif method == "POST" and parts == ["api", "watches"]:
            self._start_watch(self._read_json())
        elif len(parts) >= 3 and parts[:2] == ["api", "watches"]:
            self._watch_action(method, parts[2], parts[3:])
        elif method == "GET" and len(parts) == 3 and parts[0] == "watches":
            session = app.watches.get(parts[1])
            if session is None or parts[2] != "report.html":
                raise HTTPError(HTTPStatus.NOT_FOUND, "not found")
            self._send_file(session.report_path)
        else:
            raise HTTPError(HTTPStatus.NOT_FOUND, "not found")

    # Security -------------------------------------------------------------------------

    def _refuse(self, refusal: HTTPError) -> None:
        """Answer a program the app refuses, then close the connection.

        Closing without a word would leave a browser behind a relay (sudo, a container run
        as root) on an empty page, with no way to learn why. So the head of the request is
        read, but only that: at most REFUSED_HEAD bytes within REFUSED_TIMEOUT seconds in
        all, by the app itself rather than the HTTP parser, and only two headers of it are
        looked at, to choose the answer (Accept: a page or JSON; Accept-Language). Its path,
        code, cookie and token are never looked at, and the answer is the same for all.
        """
        self.close_connection = True
        head = self._read_head().replace(b"\r\n", b"\n").split(b"\n\n")[0]
        lines = head.decode("latin-1").split("\n")[1:]  # the headers, not what follows
        fields = {}
        for line in lines:
            name, colon, value = line.partition(":")
            if colon:
                fields.setdefault(name.strip().lower(), value.strip())
        # What _send needs to answer: the request line is not taken from the program.
        self.request_version, self.requestline, self.command = "HTTP/1.0", "", ""
        with contextlib.suppress(OSError):
            self.connection.settimeout(REFUSED_TIMEOUT)
            if "text/html" in fields.get("accept", ""):
                lang = normalize_lang(fields.get("accept-language", "").split(",")[0].split(";")[0])
                page = refused_page(refusal, lang or "en")
                self._send(
                    page.encode(), "text/html; charset=utf-8", status=refusal.status, refused=True
                )
            else:
                self._send_json(refusal.payload(), refusal.status)

    def _read_head(self) -> bytes:
        """The head of the request of a refused program, as much of it as came in time."""
        deadline = time.monotonic() + REFUSED_TIMEOUT
        head = b""
        while b"\r\n\r\n" not in head and b"\n\n" not in head and len(head) < REFUSED_HEAD:
            first, newline, _ = head.partition(b"\n")
            if newline and not first.split(b" ")[-1].startswith(b"HTTP/"):
                break  # a request of HTTP/0.9, a line without headers
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                self.connection.settimeout(left)
                chunk = self.connection.recv(REFUSED_HEAD - len(head))
            except OSError:
                break
            if not chunk:
                break
            head += chunk
        return head

    def _peer_refusal(self) -> HTTPError | None:
        """On Linux, the answer for a program at the other end that does not run as the
        user of the app; None for one that does.

        Every user of the machine can connect to 127.0.0.1, and read the arguments of every
        process (``/proc/<pid>/cmdline``), those of the browser opened on the address with
        its code included. The owner of the client's socket, which the kernel lists in
        ``/proc/self/net/tcp``, must be the user the app runs as: the code, the cookie and the
        token are then no use to another user. When that cannot be checked, the connection
        is refused. Elsewhere, None: the browser is opened on a private page instead
        (:meth:`App.launch_page`). None too when the app answers every local program
        (:func:`any_local_user`: under WSL, on a Chromebook, or when asked).
        """
        if sys.platform != "linux" or self.app.any_local_user:
            return None
        unknown = HTTPError(
            HTTPStatus.FORBIDDEN,
            "Vigie answers only the programs of the user who started it, and could not check "
            "which user this request comes from",
            "app.err.unknown_user",
        )
        try:
            # The client's socket is bound to its address and connected to ours.
            owner = socket_owner(self.client_address[:2], self.connection.getsockname()[:2])
        except (OSError, ValueError) as exc:
            self.app.warn_once(
                "unreadable",
                f"Vigie refused a connection: it could not read {PROC_NET / 'tcp'} to check "
                f"which user opened it ({exc}).",
            )
            return unknown
        if owner is None:
            self.app.warn_once(
                "not listed",
                f"Vigie refused a connection: {PROC_NET / 'tcp'} does not list its socket, so "
                "it could not check which user opened it.",
            )
            return unknown
        if owner != os.geteuid():
            self.app.warn_once(
                f"uid {owner}",
                f"Vigie refused a connection from a program of another user (uid {owner}): "
                "it answers only the programs of the user who started it.",
            )
            return HTTPError(
                HTTPStatus.FORBIDDEN,
                "Vigie answers only the programs of the user who started it, and this request "
                "comes from a program of another user",
                "app.err.other_user",
            )
        return None

    def _check_host(self) -> None:
        host = (self.headers.get("Host") or "").lower()
        allowed = {f"127.0.0.1:{self.app.port}", f"localhost:{self.app.port}"}
        if host not in allowed:
            raise HTTPError(HTTPStatus.FORBIDDEN, "this server only answers to 127.0.0.1")

    def _check_token(self, method: str, path: str) -> None:
        """The token in the header, for anything; the session cookie, for page loads and
        event streams only (browsers send cookies of 127.0.0.1 to every port of it)."""
        header = self.headers.get("X-Vigie-Token")
        if header is not None:
            if not hmac.compare_digest(header.encode(), self.app.token.encode()):
                raise HTTPError(HTTPStatus.FORBIDDEN, "missing or wrong token")
        elif not (method == "GET" and DOCUMENT.match(path) and self._has_session()):
            raise HTTPError(HTTPStatus.FORBIDDEN, "missing or wrong token")
        origin = self.headers.get("Origin")
        port = self.app.port
        if origin and origin not in {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}:
            raise HTTPError(HTTPStatus.FORBIDDEN, "cross-origin request")

    def _has_session(self) -> bool:
        """Whether a cookie named after the app holds its session. Any server on 127.0.0.1
        can set a cookie of that name (with a longer path, the browser sends it first), so
        each one is looked at."""
        session = self.app.session.encode()
        found = False
        for header in self.headers.get_all("Cookie") or []:
            for part in header.split(";"):
                name, _, value = part.strip().partition("=")
                if name == self.app.cookie:
                    found |= hmac.compare_digest(value.encode(), session)
        return found

    def _bootstrap(self, code: str) -> None:
        """The address the browser opened: its code, good once, gives the page with the
        token and sets the session cookie."""
        if not self.app.redeem(code):
            if self._has_session():  # opened again in a browser already in: no new token
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Location", "/")
                self._common_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            raise HTTPError(
                HTTPStatus.FORBIDDEN,
                "this link was already used or has expired: open Vigie again from its icon, "
                "or run vigie ui",
            )
        self.app.touch()
        self.app.forget_launch()  # its code is used, or the printed one was: it is no use now
        accept = self.headers.get("Accept-Language") or ""
        body = self.app.page(accept, with_token=True).encode("utf-8")
        cookie = f"{self.app.cookie}={self.app.session}; HttpOnly; SameSite=Strict; Path=/"
        self._send(body, "text/html; charset=utf-8", page=True, cookie=cookie)

    def _length(self, limit: int) -> int:
        if self.headers.get("Transfer-Encoding"):
            raise HTTPError(HTTPStatus.LENGTH_REQUIRED, "send a Content-Length")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError as exc:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "bad Content-Length") from exc
        if length < 0:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "bad Content-Length")
        if length > limit:
            self._discard(length)
            raise HTTPError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large")
        return length

    def _discard(self, length: int) -> None:
        """Reads away the body of a refused request. Closing on an unread body resets the
        connection (on Windows, or once the body outgrows the socket buffers) and the client
        never sees the error."""
        self.close_connection = True
        if length <= MAX_DRAIN:
            while length > 0:
                chunk = self.rfile.read(min(length, 1024 * 1024))
                if not chunk:
                    break
                length -= len(chunk)

    def _read_json(self) -> dict[str, Any]:
        length = self._length(MAX_JSON)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw or b"{}")
        except ValueError as exc:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "invalid JSON") from exc
        if not isinstance(data, dict):
            raise HTTPError(HTTPStatus.BAD_REQUEST, "expected a JSON object")
        return data

    # Actions ------------------------------------------------------------------------

    def _receive_file(self, upload_id: str, relative: str) -> None:
        length = self._length(MAX_UPLOAD)
        try:
            if not TOKEN_ID.match(upload_id):
                raise HTTPError(HTTPStatus.NOT_FOUND, "unknown upload")
            target = self.app.uploads.add_file(upload_id, relative)
            handle = target.open("wb")
        except HTTPError:
            self._discard(length)
            raise
        except OSError as exc:  # "a" then "a/b.log" or the other way round, a name too long
            self._discard(length)
            raise HTTPError(HTTPStatus.BAD_REQUEST, "cannot store this file name") from exc
        remaining = length
        with handle:
            while remaining:
                chunk = self.rfile.read(min(remaining, 1 << 20))
                if not chunk:
                    raise HTTPError(HTTPStatus.BAD_REQUEST, "upload cut short")
                handle.write(chunk)
                remaining -= len(chunk)
        modified = self.headers.get("X-Last-Modified")
        if modified and modified.isdigit():  # keeps the year guess of classic syslog files right
            seconds = int(modified) / 1000
            with contextlib.suppress(OSError, ValueError, OverflowError):
                os.utime(target, (seconds, seconds))
        self._send_json({"ok": True}, HTTPStatus.CREATED)

    def _start_analysis(self, body: dict[str, Any]) -> None:
        app = self.app
        kind = body.get("source")
        if kind == "sample":
            sector = str(body.get("sector") or "")
            try:
                demo = demo_for(sector)
            except KeyError as exc:
                raise HTTPError(HTTPStatus.BAD_REQUEST, f"unknown example {sector!r}") from exc
            source = {
                "kind": "sample",
                "path": demo.logs,
                "year": demo.year,
                "demo": demo.key,
                "label": demo.label,
            }
        elif kind == "upload":
            upload_id = str(body.get("upload", ""))
            folder = app.uploads.folder(upload_id) if TOKEN_ID.match(upload_id) else None
            if folder is None:
                raise HTTPError(HTTPStatus.NOT_FOUND, "unknown upload")
            names = app.uploads.names(upload_id)
            if not names:
                raise HTTPError(HTTPStatus.BAD_REQUEST, "no file was uploaded")
            label = str(body.get("label") or names[0])[:200]
            source = {"kind": "upload", "path": folder, "upload": upload_id, "label": label}
        elif kind == "path":
            text = str(body.get("path", "")).strip().strip('"')
            if not text:
                raise HTTPError(
                    HTTPStatus.BAD_REQUEST,
                    "type the path of a log file or folder",
                    "app.err.type_path",
                )
            path = Path(os.path.expanduser(text))
            if not path.exists():
                raise HTTPError(
                    HTTPStatus.BAD_REQUEST,
                    f"nothing at {path}",
                    "app.err.nothing_at",
                    {"path": str(path)},
                )
            source = {"kind": "path", "path": path, "label": str(path)}
        else:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "unknown source")
        source["lang"] = app.lang(self.headers.get("Accept-Language") or "")
        analysis = Analysis(app, source)
        app.analyses[analysis.id] = analysis
        analysis.thread.start()
        self._send_json({"id": analysis.id}, HTTPStatus.CREATED)

    def _start_watch(self, body: dict[str, Any]) -> None:
        text = str(body.get("path", "")).strip().strip('"')
        if not text:
            raise HTTPError(
                HTTPStatus.BAD_REQUEST,
                "type the path of a log file or folder",
                "app.err.type_watch",
            )
        path = Path(os.path.expanduser(text))
        if not path.exists():
            raise HTTPError(
                HTTPStatus.BAD_REQUEST,
                f"nothing at {path}",
                "app.err.nothing_at",
                {"path": str(path)},
            )
        files = followable(path)
        if not files:
            raise HTTPError(
                HTTPStatus.BAD_REQUEST,
                "no log Vigie can follow there: watch follows auth.log files, macOS unified "
                "log exports (.ndjson) and AI agent logs (JSON Lines)",
                "app.err.no_followable",
            )
        lang = self.app.lang(self.headers.get("Accept-Language") or "")
        label = visible(path, one_line=True)  # the page shows it: every character visible
        session = WatchSession(self.app, files, label, lang)
        self.app.watches[session.id] = session
        session.thread.start()
        self._send_json(
            {"id": session.id, "files": [visible(f, one_line=True) for f in files], "label": label},
            HTTPStatus.CREATED,
        )

    def _watch_action(self, method: str, watch_id: str, rest: list[str]) -> None:
        session = self.app.watches.get(watch_id)
        if session is None:
            raise HTTPError(HTTPStatus.NOT_FOUND, "unknown watch")
        if method == "GET" and rest == ["events"]:
            self._stream(session.channel)
        elif method == "POST" and rest == ["pause"]:
            session.paused = bool(self._read_json().get("paused", True))
            self._send_json({"paused": session.paused})
        elif method == "POST" and rest == ["stop"]:
            self._read_json()
            session.stopped.set()
            self._send_json({"ok": True})
        else:
            raise HTTPError(HTTPStatus.NOT_FOUND, "not found")

    def _ask(self, facts_file: Path, body: dict[str, Any]) -> dict[str, Any]:
        """Answer a question about one alert of a report, with a language model.

        The request names the alert and carries the question, nothing else: the events
        come from the file written next to the report, the provider and its address from
        the environment of the app.
        """
        question, anchor = body.get("question"), body.get("alert")
        if not isinstance(question, str) or not question.strip():
            raise HTTPError(HTTPStatus.BAD_REQUEST, "ask a question")
        if len(question) > agent.MAX_QUESTION:
            raise HTTPError(HTTPStatus.BAD_REQUEST, "this question is too long")
        if not facts_file.is_file():
            raise HTTPError(
                HTTPStatus.NOT_FOUND, "this report was made before questions: analyze again"
            )
        try:
            facts = json.loads(facts_file.read_text(encoding="utf-8"))[anchor]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise HTTPError(
                HTTPStatus.NOT_FOUND, "this alert maps to no MITRE ATLAS technique"
            ) from exc
        atlas = default_atlas_data()
        if not ASKING.acquire(blocking=False):
            raise HTTPError(
                HTTPStatus.TOO_MANY_REQUESTS, "other questions are being answered: try again"
            )
        slot, keep = _Slot(ASKING), False
        try:
            # The slot is given back when the exchange is really over, not at the deadline:
            # an exchange given up there goes on in the background and still counts.
            answer = agent.ask(
                question,
                finished=slot,
                atlas=atlas,
                contexts=[
                    context
                    for key in facts["techniques"]
                    if (context := technique_context(atlas, key)) is not None
                ],
                alert=agent.AlertFacts(
                    facts["title"], facts["level"], facts["description"], tuple(facts["events"])
                ),
            )
        except agent.AgentTimeout as exc:
            keep = True  # the exchange in the background gives the slot back when it ends
            raise HTTPError(HTTPStatus.BAD_GATEWAY, str(exc)[:500]) from exc
        except agent.AgentError as exc:
            raise HTTPError(HTTPStatus.BAD_GATEWAY, str(exc)[:500]) from exc
        except Exception as exc:  # a provider answering in an unforeseen way
            raise HTTPError(HTTPStatus.BAD_GATEWAY, "the provider failed to answer") from exc
        finally:
            if not keep:
                slot()
        return {
            "text": answer.text,
            "provider": answer.provider,
            "model": answer.model,
            "atlas_version": atlas.version,
            "citations": [vars(citation) for citation in answer.citations],
            "warnings": list(answer.warnings),
            # The same warnings as codes, for the page to show in its language.
            "warning_codes": list(answer.warning_codes),
        }

    def _assessment(self, report_id: str | None) -> bytes:
        """The assessment page, crossed with a report's alerts when one is named.

        The page of an example comes answered with the example's questionnaire and its threat
        profile; otherwise it opens on the generic questionnaire, unanswered. Answers are
        given in the page and stay there: the page imports and exports them itself, so
        nothing about the assessment is stored by the app.
        """
        observed: dict[str, int] = {}
        entry: dict[str, Any] | None = None
        if report_id is not None:
            report = self._report_file(report_id)
            entry = self.app.recent.get(report_id)
            observed_file = report.with_name("observed.json")
            if not observed_file.is_file():
                raise HTTPError(
                    HTTPStatus.NOT_FOUND,
                    "this report was made before Vigie 0.6: analyze again",
                    "app.err.old_report",
                )
            try:
                data = json.loads(observed_file.read_text(encoding="utf-8"))
                observed = {str(k): int(v) for k, v in data.items()}
            except (OSError, ValueError, TypeError, AttributeError) as exc:
                raise HTTPError(
                    HTTPStatus.NOT_FOUND,
                    "the observations of this report cannot be read: analyze again",
                    "app.err.old_report",
                ) from exc
        questionnaire = questionnaires.generic()
        knowledge = default_knowledge()
        profile = None
        if entry and entry.get("kind") == "sample":
            # An example this version does not know (a report kept from another version):
            # the generic one.
            demo = DEMOS.get(entry.get("demo") or "") or demo_for("")
            questionnaire = questionnaires.load(demo.assessment)
            questionnaire.title = demo.title
            if demo.sector:
                profile = knowledge.profile(demo.sector)
        ruleset = self.app.ruleset()
        rules = [*ruleset.detections, *ruleset.correlations]
        detection = detection_of(rules, (default_attack_data(), default_atlas_data()))
        result = assess(
            questionnaire,
            knowledge,
            observed=observed,
            profile=profile,
            detection=detection,
            detection_source=f"the {len(rules)} detection rules shipped with Vigie",
        )
        lang = self.app.lang(self.headers.get("Accept-Language") or "")
        return render_assessment(result, lang=lang, pack=self.app.pack, mode="app").encode("utf-8")

    def _report_file(self, report_id: str) -> Path:
        if not REPORT_ID.match(report_id) or self.app.recent.get(report_id) is None:
            raise HTTPError(HTTPStatus.NOT_FOUND, "unknown report", "app.err.report_gone")
        path = self.app.reports_dir / report_id / "report.html"
        if not path.is_file():
            raise HTTPError(HTTPStatus.NOT_FOUND, "the report file is gone", "app.err.report_gone")
        return path

    # Responses ----------------------------------------------------------------------

    def _stream(self, channel: Channel) -> None:
        """Server-Sent Events: every event of the channel, then the new ones as they come."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self._common_headers()
        self.end_headers()
        seq = 0
        while True:
            events, finished = channel.since(seq, timeout=STREAM_PING)
            for number, kind, data in events:
                payload = json.dumps(data, ensure_ascii=False)
                self.wfile.write(f"id: {number}\nevent: {kind}\ndata: {payload}\n\n".encode())
                seq = number + 1
            if not events:
                self.wfile.write(b": still here\n\n")
            self.wfile.flush()
            self.app.touch()
            if finished and not channel.since(seq, timeout=0)[0]:
                return

    def _send_file(self, path: Path) -> None:
        self._send(path.read_bytes(), "text/html; charset=utf-8", report=True)

    @staticmethod
    def _framed(body: bytes) -> bytes:
        """A report or assessment page with the script that takes the app's theme. A page
        that allows only its own scripts, by their hashes (the assessment), allows it too."""
        body = body.replace(b"</head>", FRAMED_SCRIPT + b"</head>", 1)
        return body.replace(b"script-src 'sha256-", b"script-src " + FRAMED_HASH + b" 'sha256-", 1)

    def _send_json(self, data: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._send(json.dumps(data).encode(), "application/json", status=status)

    def _send(
        self,
        body: bytes,
        content_type: str,
        *,
        status: HTTPStatus = HTTPStatus.OK,
        page: bool = False,
        report: bool = False,
        cookie: str | None = None,
        refused: bool = False,
    ) -> None:
        if report:
            body = self._framed(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._common_headers()
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if page:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src data: 'self'; connect-src 'self'; frame-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.send_header("X-Frame-Options", "DENY")
        elif report:
            # Log content and third-party questionnaires: sandboxed wherever the page is
            # opened (in the app's iframe or in a tab of its own), an origin of its own,
            # nothing to fetch. It asks the app for what it needs (postMessage).
            self.send_header(
                "Content-Security-Policy",
                f"sandbox {SANDBOX}; default-src 'none'; script-src 'unsafe-inline'; "
                "style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; "
                "base-uri 'none'; form-action 'none'",
            )
            self.send_header("X-Frame-Options", "SAMEORIGIN")
        elif refused:
            # The page a refused program gets: text and its style, nothing else.
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                "base-uri 'none'; form-action 'none'",
            )
            self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def _common_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")

    def log_message(self, format: str, *args: Any) -> None:
        pass  # requests are not logged: their paths can name the files being analyzed


def refused_page(refusal: HTTPError, lang: str) -> str:
    """The page of a refused program (:data:`REFUSED_PAGE`): why, and how to get in."""
    reason = text(refusal.code or "app.err.unknown_user", lang)
    return REFUSED_PAGE.format(
        lang=lang,
        title=escape(text("app.refused.title", lang)),
        reason=escape(reason),
        help=text("app.refused.help_html", lang, variable=ANY_LOCAL_USER),
    )


class Server(ThreadingHTTPServer):
    daemon_threads = True
    # Reopening the app right after closing it gets the same port back (TIME_WAIT). Not on
    # Windows, where SO_REUSEADDR would let another program bind the same port.
    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        # HTTPServer.server_bind looks up the host's full name, a reverse DNS query
        # that can take half a minute on some Macs and networks before the app
        # answers. The app never uses that name: bind without it.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def _say(text: str) -> None:
    """Print at once: the installers keep this output in their log (pythonw has no stdout)."""
    if sys.stdout is not None:
        print(text, flush=True)


def make_server(app: App, port: int = 0) -> Server:
    """Bind to 127.0.0.1 on ``port`` (0: any free port); the app learns the port it got."""
    handler = type("AppHandler", (Handler,), {"app": app})
    server = Server(("127.0.0.1", port), handler)
    app.port = server.server_address[1]
    return server


def bind(app: App, port: int | None = None) -> Server:
    if port is not None:
        return make_server(app, port)
    try:
        return make_server(app, PREFERRED_PORT)
    except OSError:
        return make_server(app, 0)


def serve(
    *,
    port: int | None = None,
    open_browser: bool = True,
    say: Callable[[str], None] | None = None,
    idle_timeout: float = IDLE_TIMEOUT,
    pack: Pack | None = None,
) -> int:
    """Run the app until Ctrl-C or until no page has checked in for ``idle_timeout`` seconds."""
    say = say or _say
    app = App(idle_timeout=idle_timeout, pack=pack, say=say)
    server = bind(app, port)
    # A bootstrap code, not the token: this address is printed (in the terminal, or in
    # app.log and install.log) and kept in the history, and is useless once opened.
    url = f"http://127.0.0.1:{app.port}/?code={app.new_code()}"

    def watchdog() -> None:
        while True:
            time.sleep(5)
            if app.idle():
                server.shutdown()
                return

    threading.Thread(target=watchdog, daemon=True).start()
    say(f"Vigie is running at {url}")
    say("Keep this window open while you use it; stop it with Ctrl-C.")
    if sys.platform == "linux" and app.any_local_user:
        say(ANY_LOCAL_USER_WARNINGS[app.any_local_user])
    if open_browser:
        address: str | None = url
        if sys.platform != "linux":
            # On a page that sends the browser on to the address: never the code itself in
            # the arguments of the browser (App.launch_page). On Linux, the code there is
            # no use to another user: the app answers only the user's programs. Under WSL
            # and on a Chromebook, where it answers them all, the browser runs outside this
            # Linux and could not read a page of its folders: it gets the address too.
            try:
                # Its real path: Python installed as a Store app writes AppData files elsewhere.
                address = app.launch_page(url).resolve().as_uri()
                # The system opens it with the program for .html files, which is not always
                # a browser.
                say(
                    "If an editor shows a page instead of the app, open the address above in "
                    "your browser (it works once, within two minutes)."
                )
            except OSError as exc:
                address = None
                say(f"The browser was not opened ({exc}): open the address above.")
        if address is not None:
            # From a thread: a browser slow to start (a cold Safari takes seconds) must not
            # keep the app from answering.
            threading.Thread(target=app.opener, args=(address,), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        app.close()
    say("Vigie stopped.")
    return 0
