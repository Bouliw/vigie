"""The app in a real browser: its session, and the sandboxed pages that show log content.

The report and the assessment run in sandboxed frames, in an origin of their own
without the app's token, cookies or storage; the live report of a watch runs
sandboxed in a tab of its own. These tests check, in Chrome, that every feature
of those pages still works that way: the theme, questions to the model, copy
buttons, links, exports, and the live reload. They need Playwright and Chrome
and are skipped without them.
"""

import json
import os
import re
import shutil
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

import flood_logs

sync_api = pytest.importorskip("playwright.sync_api")

from vigie.packs import load_pack  # noqa: E402
from vigie.ui import server as ui  # noqa: E402
from vigie.updates import UpdateCheck  # noqa: E402

CHROME = os.environ.get("VIGIE_TEST_CHROME") or shutil.which("google-chrome")
pytestmark = pytest.mark.skipif(not CHROME, reason="needs Chrome (or VIGIE_TEST_CHROME)")
FIXTURES = Path(__file__).parent / "fixtures"
EXAMPLE_PACK = Path(__file__).parent.parent / "examples" / "pack"
# Nothing leaves this machine, not even a connection Chrome opens ahead of a link it expects
# to be followed, which no route sees: Chrome goes through no proxy and resolves no name.
OFFLINE = ["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=CHROME, args=["--no-sandbox", *OFFLINE]
        )
        yield browser
        browser.close()


@pytest.fixture
def app(request, tmp_path, monkeypatch):
    """The app; with the example pack where a test asks for it (indirect "pack")."""
    monkeypatch.setenv("VIGIE_CONFIG_DIR", str(tmp_path / "config"))
    opened = []
    pack = load_pack(EXAMPLE_PACK) if getattr(request, "param", None) == "pack" else None
    app = ui.App(
        reports_dir=tmp_path / "reports",
        opener=opened.append,
        reveal=lambda path: None,
        updates=UpdateCheck(environ={"VIGIE_NO_UPDATE_CHECK": "1"}),
        pack=pack,
    )
    server = ui.make_server(app, 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield app
    server.shutdown()
    server.server_close()
    thread.join()
    app.close()


@pytest.fixture
def page(browser, app):
    context = browser.new_context()
    origin = f"http://127.0.0.1:{app.port}"
    context.grant_permissions(["clipboard-read", "clipboard-write"], origin=origin)
    outside = []

    def route(route):
        request = route.request
        url = urlsplit(request.url)
        if url.scheme in ("data", "blob", "about") or url.netloc == f"127.0.0.1:{app.port}":
            route.continue_()
            return
        outside.append((request.resource_type, request.url))
        # A link to MITRE that a test follows opens a stand-in page; anything else fails.
        if url.scheme == "https" and request.is_navigation_request():
            route.fulfill(body="elsewhere")
        else:
            route.abort()

    context.route("**/*", route)
    page = context.new_page()
    page.goto(f"{origin}/?code={app.new_code()}")
    page.wait_for_selector("#home-title")
    yield page
    context.close()
    # The only requests for elsewhere were the links the tests followed.
    assert all(kind == "document" and url.startswith("https://") for kind, url in outside), outside


def until(target, expression, timeout=30.0):
    """Wait for ``expression`` to be true in a page or frame. (Playwright's wait_for_function
    evaluates a string in the page, which the pages' policy refuses: no eval.)"""
    deadline = time.monotonic() + timeout
    while not target.evaluate(expression):
        assert time.monotonic() < deadline, expression
        time.sleep(0.05)


def frame_at(page, part):
    for _ in range(200):
        for frame in page.frames:
            if part in frame.url:
                frame.wait_for_load_state()
                return frame
        page.wait_for_timeout(50)
    raise AssertionError(f"no frame at {part}")


def test_the_app_opens_from_its_code_then_forgets_it(page, app):
    origin = f"http://127.0.0.1:{app.port}"
    assert page.url == f"{origin}/"  # the code is gone from the address and the history
    assert page.evaluate("localStorage.getItem('vigie-token')") == app.token
    assert page.evaluate("document.querySelector('meta[name=\"vigie-token\"]')") is None
    token = "{headers: {'X-Vigie-Token': localStorage.getItem('vigie-token')}}"
    assert page.evaluate(f"fetch('/api/state', {token}).then(r => r.status)") == 200
    # A reload, then another tab: the page has no token, the app takes it from storage.
    page.reload()
    page.wait_for_selector("#home-title")
    other = page.context.new_page()
    other.goto(f"{origin}/")
    other.wait_for_selector("#check-updates:not([disabled]), #check-updates[disabled]")
    assert other.evaluate("localStorage.getItem('vigie-token')") == app.token
    # The cookie alone does not open the API.
    assert other.evaluate("fetch('/api/state').then(r => r.status)") == 403


def test_the_browser_opened_on_its_launch_page_reaches_the_app(browser, app, tmp_path, monkeypatch):
    # vigie ui opens the browser on a private page that sends it on to the address with the
    # code: never the code itself in the arguments of the browser.
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    origin = f"http://127.0.0.1:{app.port}"
    launch = app.launch_page(f"{origin}/?code={app.new_code()}")
    context = browser.new_context()
    try:
        page = context.new_page()
        page.goto(launch.as_uri())
        page.wait_for_selector("#home-title")
        assert page.url == f"{origin}/"
        assert page.evaluate("localStorage.getItem('vigie-token')") == app.token
        assert not launch.exists()
    finally:
        context.close()


def test_the_report_runs_sandboxed_with_all_its_features(page, app, monkeypatch):
    questions = []

    def fake(question, **kwargs):
        questions.append(question)
        text, citations = ui.agent.verify(
            f"About {kwargs['alert'].title}: apply AML.M0024.", kwargs["atlas"]
        )
        return ui.agent.Answer(text, "local", "stub-model", citations)

    monkeypatch.setattr(ui.agent, "ask", fake)
    page.click("#sample")
    until(page, "/^#\\/report\\//.test(location.hash)", timeout=60)
    report = frame_at(page, "/reports/")
    assert "?theme=" in report.url
    # An origin of its own: no app token, no parent page, no storage.
    assert report.evaluate("self.origin") == "null"
    for reach in ("parent.document.title", "localStorage.length", "document.cookie"):
        tried = f"(() => {{ try {{ {reach}; return 'open'; }} catch (e) {{ return 'blocked'; }}"
        tried += " })()"
        assert report.evaluate(tried) == "blocked", reach
    assert app.token not in report.content()
    # The theme follows the app's switch.
    before = page.evaluate("document.documentElement.getAttribute('data-theme') || ''")
    page.click("#theme")
    after = page.evaluate("document.documentElement.getAttribute('data-theme')")
    assert after != before
    until(report, f"document.documentElement.getAttribute('data-theme') === '{after}'")
    # A question about an alert goes through the app and comes back.
    card = report.locator(".card:has([data-ask])").first
    card.locator(".why").click()
    box = card.locator("[data-ask]")
    box.wait_for(state="visible")
    box.locator("input").fill("How do I fix it?")
    box.locator(".ask-send").click()
    answer = box.locator(".ask-a")
    answer.wait_for(timeout=30_000)
    assert "apply AML.M0024" in answer.inner_text()
    assert box.locator(".id-ok").first.inner_text() == "AML.M0024"
    # The answer comes back on the port the question brought; a question without one is
    # never sent to the model.
    alert = card.get_attribute("id")
    asked = len(questions)
    report.evaluate(
        "alert => parent.postMessage({type: 'vigie-ask', alert: alert, question: 'And?'},"
        " location.origin)",
        alert,
    )
    reply = report.evaluate(
        "alert => new Promise(resolve => { const channel = new MessageChannel();"
        " channel.port1.onmessage = event => resolve(event.data);"
        " parent.postMessage({type: 'vigie-ask', alert: alert, question: 'Why?'},"
        " location.origin, [channel.port2]); })",
        alert,
    )
    assert reply["type"] == "vigie-answer" and reply["ok"] is True
    page.wait_for_timeout(300)
    assert questions[asked:] == ["Why?"]
    # A copy button writes the clipboard.
    copy = card.locator(".tech-head .copy").first
    copy.click()
    copied = ""
    for _ in range(30):  # the write is asynchronous
        copied = page.evaluate("navigator.clipboard.readText()")
        if copied:
            break
        page.wait_for_timeout(100)
    assert re.fullmatch(r"(T|AML\.T)\d{4}(\.\d{3})?", copied)
    # A link of the page opens in a tab of its own, even without a target: the frame keeps
    # the report, so no other site ever runs in the app's frame, where it could post to it.
    link = card.locator(".tech-head a.idref").first
    assert link.get_attribute("target") is None
    with page.context.expect_page() as other:
        link.click()
    other.value.wait_for_load_state()
    assert other.value.url.startswith("https://")
    assert other.value.evaluate("window.opener") is None
    assert "/report.html" in report.url and report.evaluate("!!document.querySelector('.card')")
    other.value.close()
    # A place in the page stays in the frame.
    pages = len(page.context.pages)
    card.locator('a[href^="#ctx-"]').first.click()
    until(report, "location.hash.startsWith('#ctx-')")
    assert len(page.context.pages) == pages and "/report.html" in report.url
    # "Read more" in a technique's popover opens MITRE in a tab of its own, out of the sandbox.
    card.locator("[data-technique]").first.click()
    more = report.locator("#popover a[target=_blank]")
    more.wait_for(state="visible")
    with page.context.expect_page() as popup:
        more.click()
    popup.value.wait_for_load_state()
    assert popup.value.url.startswith("https://")
    assert popup.value.evaluate("self.origin") == re.match(r"https://[^/]+", popup.value.url)[0]
    # The area of an image map leaves for a new tab like a link; a download stays where it is.
    clicked = report.evaluate(
        """() => {
          const map = document.createElement("map");
          map.name = "test-map";
          map.innerHTML = '<area shape="rect" coords="0,0,9,9" href="https://atlas.mitre.org/">';
          const save = document.createElement("a");
          save.href = "data:text/plain,evidence";
          save.download = "evidence.txt";
          document.body.append(map, save);
          const seen = [];
          for (const el of [map.querySelector("area"), save]) {
            el.addEventListener("click", event => event.preventDefault());
            el.click();
            seen.push([el.getAttribute("target"), el.getAttribute("rel")]);
          }
          return seen;
        }"""
    )
    assert clicked == [["_blank", "noopener noreferrer"], [None, None]]


def test_the_search_of_a_report_finds_a_source_without_a_card(page, app, tmp_path):
    """A flooded rule's sources are all listed in the report of the app, and its search box
    finds one that has no card: the attacker hidden among 30 others."""
    folder = tmp_path / "flooded"
    folder.mkdir()
    (folder / "auth.log").write_text(flood_logs.lost_in_the_middle(), encoding="utf-8")
    page.fill("#path", str(folder))
    page.click("#path-form button[type=submit]")
    until(page, "/^#\\/report\\//.test(location.hash)", timeout=60)
    report = frame_at(page, "/reports/")
    report.wait_for_selector(".sources-card")
    assert "The app has no way to show every alert" in report.text_content("#grouped")
    report.fill("#q", flood_logs.ATTACKER)
    # No card of alerts matches: the list of sources does, and the count says so.
    until(
        report,
        "document.querySelector('#count').textContent === "
        "'Showing 0 of 25 cards, and 1 source found in the lists of sources'",
    )
    listing = report.locator(".sources-card")
    assert listing.is_visible()
    listing.locator(".why").click()
    rows = listing.locator("table.sources tbody tr")
    until(report, "document.querySelectorAll('table.sources tbody tr:not([hidden])').length === 1")
    shown = [rows.nth(i) for i in range(rows.count()) if rows.nth(i).is_visible()]
    assert len(shown) == 1 and flood_logs.ATTACKER in shown[0].text_content()
    assert "none" in shown[0].text_content()  # no card of its own
    # A search for the rule keeps every row of its list.
    report.fill("#q", "brute force")
    until(report, "document.querySelectorAll('table.sources tbody tr:not([hidden])').length === 31")


def test_the_assessment_runs_sandboxed_and_exports(page, app):
    page.click('a[data-tab="assess"]')
    assess = frame_at(page, "/assess/assessment.html")
    assert assess.evaluate("self.origin") == "null"
    theme = page.evaluate("document.documentElement.getAttribute('data-theme') || 'light'")
    page.click("#theme")
    flipped = "dark" if theme == "light" else "light"
    until(assess, f"document.documentElement.getAttribute('data-theme') === '{flipped}'")
    assess.click("#export-btn")
    with page.expect_download() as download:
        assess.click('[data-export="csv"]')
    assert download.value.suggested_filename.endswith(".csv")


ACCENT = "getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()"


@pytest.mark.parametrize("app", ["pack"], indirect=True)
def test_a_pack_dresses_the_sandboxed_assessment_and_its_client_report(page, app):
    """With a pack, the app and the sandboxed assessment page wear its theme, its texts
    follow the app's language into the frame, and the client report downloads from the
    frame, which may not submit a form."""
    if page.locator("#welcome").is_visible():
        page.click("#welcome-skip")
    accent = page.evaluate(ACCENT)
    assert accent == "#0f766e"
    page.click('a[data-tab="assess"]')
    assess = frame_at(page, "/assess/assessment.html")
    assess.wait_for_selector("#pack-bar:not([hidden])")
    assert assess.evaluate(ACCENT) == accent
    assert assess.text_content("#pack-name") == "Example pack 1.0.0"
    # The app's language reaches the frame, with the pack's own words in it.
    page.click("#lang-btn")
    page.check('#lang-panel input[name="vigie-lang"][value="fr"]')
    page.keyboard.press("Escape")
    until(assess, "document.documentElement.lang === 'fr'")
    assert assess.text_content("#pack-name") == "Pack d'exemple 1.0.0"
    assess.click("#presets-btn")
    assert "Robustesse face aux attaques" in assess.text_content("#drawer-body")
    assess.click("#drawer-body .preset >> nth=1")
    until(assess, "document.getElementById('drawer').hidden")
    assert assess.text_content("#q-title") == "Entretien court (exemple)"
    for kind, suffix in (("report-pptx", ".pptx"), ("report-pdf", ".pdf")):
        assess.click("#export-btn")
        assess.click(f'[data-export="{kind}"]')
        assess.fill("dialog.report-dialog input[name=client]", "Client")
        with page.expect_download() as download:
            assess.press("dialog.report-dialog input[name=client]", "Enter")
        assert download.value.suggested_filename.endswith(suffix)


def test_the_live_report_of_a_watch_reloads_sandboxed(page, app, tmp_path):
    log = tmp_path / "agent.jsonl"
    shutil.copy(FIXTURES / "agentlog" / "agent_benign.jsonl", log)
    page.click('a[data-tab="watch"]')
    page.fill("#watch-path", str(tmp_path))
    page.click("#watch-form button[type=submit]")
    page.wait_for_selector("#watching:not([hidden])")
    with log.open("a", encoding="utf-8") as handle:
        handle.write((FIXTURES / "agentlog" / "agent_jailbreak.jsonl").read_text("utf-8"))
    page.wait_for_selector("#feed li", timeout=30_000)
    loads = []
    with page.context.expect_page() as popup:
        page.click("#w-report")
    live = popup.value
    live.on("response", lambda r: loads.append(r.status) if "/watches/" in r.url else None)
    live.wait_for_selector(".card")
    assert live.evaluate("self.origin") == "null"
    theme = page.evaluate("document.documentElement.getAttribute('data-theme') || ''")
    if theme:
        assert live.evaluate("document.documentElement.getAttribute('data-theme')") == theme
    # A filter set before the page reloads itself is still set after (kept in window.name).
    chip = live.locator(".chip-sev:not(:disabled)").first
    level = chip.get_attribute("data-level")
    chip.click()
    deadline = time.monotonic() + 30
    while len(loads) < 1 and time.monotonic() < deadline:
        live.wait_for_timeout(250)
    assert loads and all(status == 200 for status in loads), loads
    live.wait_for_selector(f'.chip-sev[data-level="{level}"][aria-pressed="true"]')
    state = json.loads(live.evaluate("window.name"))
    assert any(key.startswith("vigie:/watches/") for key in state)
