"""The app in a real browser, for the guided tour and the accessibility audit.

These tests need Playwright for Python and Chrome (or the Chromium Playwright installs):

    pip install playwright && python -m playwright install chromium   # or use Google Chrome

They are skipped when neither is there. The audit also needs axe-core: set VIGIE_AXE to the
path of axe.min.js (the CI downloads a pinned copy); without it, only the audit is skipped.
Every page must stay offline: a request to any host other than the app fails the test.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sync_api = pytest.importorskip("playwright.sync_api")

from vigie.ui.server import App, make_server  # noqa: E402

TOKEN = "browser-token-" + "x" * 32
CHANNEL = os.environ.get("VIGIE_BROWSER_CHANNEL", "chrome")
# Not even a connection Chrome opens ahead of a link it expects to be followed, which no
# route sees, leaves the machine: Chrome goes through no proxy and resolves no name.
OFFLINE = ["--no-proxy-server", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]


def pytest_collection_modifyitems(items):
    for item in items:
        item.add_marker(pytest.mark.browser)


@pytest.fixture(scope="session")
def browser():
    with sync_api.sync_playwright() as playwright:
        launched = None
        for options in ({"channel": CHANNEL}, {}):
            try:
                launched = playwright.chromium.launch(args=OFFLINE, **options)
                break
            except Exception:  # no such browser on this machine
                continue
        if launched is None:
            pytest.skip("no Chrome or Chromium for Playwright")
        yield launched
        launched.close()


@pytest.fixture
def app(tmp_path):
    app = App(token=TOKEN, reports_dir=tmp_path / "reports", opener=lambda url: None)
    server = make_server(app, 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield app
    server.shutdown()
    server.server_close()
    thread.join()
    app.close()


class Session:
    """A page of the app, with what it logged and what it tried to reach."""

    def __init__(self, page, app):
        self.page = page
        self.app = app
        self.errors: list[str] = []
        self.outside: list[str] = []

    def open(self, wait_welcome: bool = True):
        # As the app opens itself: once, from a one-time code (see ui/server.py).
        self.page.goto(f"http://127.0.0.1:{self.app.port}/?code={self.app.new_code()}")
        self.page.wait_for_function("() => window.VigieApp && window.VigieTour")
        if wait_welcome:
            self.page.wait_for_timeout(450)  # the welcome dialog opens after a short pause
        return self.page


@pytest.fixture
def session(browser, app, request):
    options = {
        "viewport": {"width": 1280, "height": 860},
        "locale": "en-US",
        "reduced_motion": "reduce",
        "color_scheme": "light",
    }
    options.update(getattr(request, "param", {}))
    context = browser.new_context(**options)
    page = context.new_page()
    page.set_default_timeout(15000)
    run = Session(page, app)
    allowed = {f"127.0.0.1:{app.port}"}

    def route(route):
        url = urlsplit(route.request.url)
        if url.scheme in ("data", "blob", "about") or url.netloc in allowed:
            route.continue_()
        else:
            run.outside.append(route.request.url)
            route.abort()

    context.route("**/*", route)
    page.on("console", lambda m: run.errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: run.errors.append(str(e)))
    yield run
    context.close()
    assert run.outside == [], "the pages must stay offline"
    assert run.errors == [], "no script error"


@pytest.fixture(scope="session")
def axe() -> str | None:
    """axe-core's script, from VIGIE_AXE, or None."""
    path = os.environ.get("VIGIE_AXE")
    if not path or not Path(path).is_file():
        return None
    return Path(path).read_text(encoding="utf-8")
