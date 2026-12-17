"""New versions: what is read from GitHub's answer, how often it is asked, and the app's routes."""

import http.client
import json
import threading

import pytest

from vigie import updates
from vigie.ui.server import App, make_server
from vigie.updates import UpdateCheck
from vigie.userdirs import load_config

TOKEN = "test-token-" + "x" * 32
SESSION = "test-session-" + "y" * 32


def request(app, method, path, body=None, *, token=TOKEN, cookie=None):
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    sent = {"Host": f"127.0.0.1:{app.port}"}
    if token:
        sent["X-Vigie-Token"] = token
    if cookie:
        sent["Cookie"] = f"{app.cookie}={cookie}"
    connection.request(
        method, path, body=json.dumps(body).encode() if body is not None else None, headers=sent
    )
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response, data


@pytest.fixture(autouse=True)
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIE_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv(updates.ENV_OFF, raising=False)
    return tmp_path / "config"


class Fetch:
    """A GitHub that answers ``latest`` and counts the questions."""

    def __init__(self, latest="0.8.0"):
        self.latest = latest
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return self.latest


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


# --- What is read from the answer -------------------------------------------------------


@pytest.mark.parametrize(
    ("tag", "version"),
    [
        ("v0.8.0", "0.8.0"),
        ("0.8.0", "0.8.0"),
        ("v1.2", "1.2"),
        ("v1.2.3.4", "1.2.3.4"),
        ("v0.8.0-beta", None),
        ("v0.8.0\n", None),
        ("v0.8.0/../../x", None),
        ("v0.8.0@evil.example", None),
        ("v\u0661.\u0662", None),  # digits of another script
        ("v1.2.3.4.5", None),
        ("nightly", None),
        ("", None),
        (8, None),
        (None, None),
    ],
)
def test_only_plain_version_numbers_are_read(tag, version):
    assert updates.version_from_tag(tag) == version


def test_only_published_releases_count():
    def answer(**release):
        return json.dumps(release).encode()

    assert updates.version_from_release(answer(tag_name="v0.8.0", draft=False)) == "0.8.0"
    assert updates.version_from_release(answer(tag_name="v0.8.0", prerelease=True)) is None
    assert updates.version_from_release(answer(tag_name="v0.8.0", draft=True)) is None
    assert updates.version_from_release(answer(message="Not Found")) is None
    assert updates.version_from_release(b"[1, 2]") is None
    assert updates.version_from_release(b"<html>captive portal</html>") is None


def test_versions_compare_number_by_number():
    assert updates.is_newer("0.8.0", "0.7.0")
    assert updates.is_newer("0.10.0", "0.9.9")
    assert updates.is_newer("1.0", "0.99.0")
    assert not updates.is_newer("1.0", "1.0.0")
    assert not updates.is_newer("0.7.0", "0.7.0")
    assert not updates.is_newer("0.6.9", "0.7.0")


def test_the_page_is_built_here_on_github():
    assert updates.release_page("0.8.0") == "https://github.com/Bouliw/vigie/releases/tag/v0.8.0"
    with pytest.raises(ValueError):
        updates.release_page("0.8.0@evil.example")


def test_a_large_answer_is_not_read(monkeypatch):
    class Answer:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size):
            return b" " * size

    monkeypatch.setattr(updates.urllib.request, "urlopen", lambda *a, **k: Answer())
    assert updates.fetch_latest() is None


def test_offline_is_quiet(monkeypatch):
    def offline(*_args, **_kwargs):
        raise OSError("network unreachable")

    monkeypatch.setattr(updates.urllib.request, "urlopen", offline)
    assert updates.fetch_latest() is None


def test_the_question_names_vigie_and_nothing_else(monkeypatch):
    sent = {}

    class Answer:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size):
            return json.dumps({"tag_name": "v9.0.0"}).encode()

    def urlopen(request, timeout, context):
        sent.update(url=request.full_url, headers=dict(request.header_items()), data=request.data)
        sent.update(timeout=timeout, verifies=context.verify_mode)
        return Answer()

    monkeypatch.setattr(updates.urllib.request, "urlopen", urlopen)
    assert updates.fetch_latest() == "9.0.0"
    assert sent["url"] == "https://api.github.com/repos/Bouliw/vigie/releases/latest"
    assert sent["data"] is None
    assert set(sent["headers"]) == {"Accept", "User-agent"}
    assert sent["timeout"] <= 10
    assert sent["verifies"] == updates.ssl.CERT_REQUIRED


# --- How often it is asked ----------------------------------------------------------------


def test_asks_once_a_day():
    fetch, clock = Fetch(), Clock()
    check = UpdateCheck(fetch=fetch, now=clock, current="0.7.0")
    assert check.newer() == "0.8.0"
    clock.now += 3600
    assert check.newer() == "0.8.0"
    assert fetch.calls == 1
    clock.now += updates.INTERVAL
    fetch.latest = "0.9.0"
    assert check.newer() == "0.9.0"
    assert fetch.calls == 2


def test_offline_waits_an_hour_before_asking_again():
    fetch, clock = Fetch(latest=None), Clock()
    check = UpdateCheck(fetch=fetch, now=clock, current="0.7.0")
    assert check.newer() is None
    clock.now += 600
    assert check.newer() is None
    assert fetch.calls == 1
    clock.now += updates.RETRY_AFTER
    fetch.latest = "0.8.0"
    assert check.newer() == "0.8.0"
    assert fetch.calls == 2


def test_a_slow_github_does_not_hold_the_page():
    release = threading.Event()

    def slow():
        release.wait(5)
        return "0.8.0"

    check = UpdateCheck(fetch=slow, now=Clock(), current="0.7.0", wait=0.05)
    assert check.newer() is None  # the page goes on without the answer
    assert check.newer() is None  # and a second page does not start a second question
    release.set()
    asking = check._asking
    if asking is not None:
        asking.join(5)
    assert check.newer() == "0.8.0"  # the answer is there for the next page


def test_the_answer_is_kept_in_memory_when_settings_cannot_be_written(monkeypatch):
    def unwritable(_changes):
        raise OSError("read-only")

    monkeypatch.setattr(updates, "save_config", unwritable)
    fetch = Fetch()
    check = UpdateCheck(fetch=fetch, now=Clock(), current="0.7.0")
    assert check.newer() == "0.8.0"
    assert check.newer() == "0.8.0"
    assert fetch.calls == 1


def test_a_deeply_nested_answer_is_refused():
    assert updates.version_from_release(b"[" * 200_000) is None


def test_macos_falls_back_on_the_system_certificates(monkeypatch, tmp_path):
    loaded = []

    class Context:
        def get_ca_certs(self):
            return []

        def load_verify_locations(self, cafile):
            loaded.append(cafile)

    bundle = tmp_path / "cert.pem"
    bundle.write_text("certificates", encoding="utf-8")
    monkeypatch.setattr(updates.ssl, "create_default_context", Context)
    monkeypatch.setattr(updates, "MACOS_CERTS", bundle)
    monkeypatch.setattr(updates.sys, "platform", "darwin")
    updates.ssl_context()
    assert loaded == [str(bundle)]
    monkeypatch.setattr(updates.sys, "platform", "linux")
    updates.ssl_context()
    assert loaded == [str(bundle)]  # elsewhere the system's own store is used as is


def test_a_clock_set_back_asks_again():
    fetch, clock = Fetch(), Clock()
    check = UpdateCheck(fetch=fetch, now=clock, current="0.7.0")
    check.newer()
    clock.now -= 3600
    check.newer()
    assert fetch.calls == 2


def test_nothing_shown_when_this_is_the_latest():
    check = UpdateCheck(fetch=Fetch("0.7.0"), now=Clock(), current="0.7.0")
    assert check.newer() is None
    assert check.state()["available"] is None


def test_a_tampered_settings_file_is_not_trusted(config):
    config.mkdir(parents=True)
    (config / "config.json").write_text(
        json.dumps({"update_checked": 1_800_000_000.0, "update_latest": "9.9.9/../evil"}),
        encoding="utf-8",
    )
    fetch = Fetch()
    check = UpdateCheck(fetch=fetch, now=Clock(1_800_000_100.0), current="0.7.0")
    assert check.newer() is None  # kept for a day, but not a version number
    assert fetch.calls == 0


def test_turned_off_asks_nothing():
    fetch = Fetch()
    check = UpdateCheck(fetch=fetch, now=Clock(), current="0.7.0")
    check.set_enabled(False)
    assert load_config()["check_updates"] is False
    assert check.state() == {
        "enabled": False,
        "managed": False,
        "current": "0.7.0",
        "available": None,
    }
    assert fetch.calls == 0


@pytest.mark.parametrize(("value", "off"), [("1", True), ("yes", True), ("0", False), ("", False)])
def test_the_machine_can_turn_it_off(value, off):
    fetch = Fetch()
    check = UpdateCheck(fetch=fetch, now=Clock(), current="0.7.0", environ={updates.ENV_OFF: value})
    state = check.state()
    assert state["managed"] is off
    assert state["enabled"] is not off
    check.set_enabled(True)  # the user cannot turn back on what the machine turned off
    assert check.enabled() is not off
    assert fetch.calls == (0 if off else 1)


# --- The app -------------------------------------------------------------------------------


@pytest.fixture
def app(tmp_path):
    fetch = Fetch()
    app = App(
        token=TOKEN,
        session=SESSION,
        reports_dir=tmp_path / "reports",
        opener=lambda url: None,
        updates=UpdateCheck(fetch=fetch, now=Clock(), current="0.7.0", environ={}),
    )
    app.fetch = fetch
    server = make_server(app, 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield app
    server.shutdown()
    server.server_close()
    thread.join()
    app.close()


def test_the_app_says_what_is_new(app):
    response, body = request(app, "GET", "/api/update")
    assert response.status == 200
    assert json.loads(body) == {
        "enabled": True,
        "managed": False,
        "current": "0.7.0",
        "available": {
            "version": "0.8.0",
            "page": "https://github.com/Bouliw/vigie/releases/tag/v0.8.0",
        },
    }


def test_the_app_needs_the_token(app):
    response, _ = request(app, "GET", "/api/update", token=None)
    assert response.status == 403
    response, _ = request(app, "GET", "/api/update", token=None, cookie=SESSION)
    assert response.status == 403  # the cookie opens pages, not the API
    response, _ = request(app, "PUT", "/api/update", {"enabled": False}, token=None, cookie=SESSION)
    assert response.status == 403
    assert load_config().get("check_updates") is None


def test_the_box_turns_it_off_and_on(app):
    response, body = request(app, "PUT", "/api/update", {"enabled": False})
    assert response.status == 200
    assert json.loads(body)["enabled"] is False
    assert json.loads(body)["available"] is None
    assert app.fetch.calls == 0
    response, body = request(app, "PUT", "/api/update", {"enabled": True})
    assert json.loads(body)["available"]["version"] == "0.8.0"
    assert app.fetch.calls == 1


@pytest.mark.parametrize("body", [{}, {"enabled": "no"}, {"enabled": 0}, {"enabled": None}])
def test_the_box_takes_true_or_false(app, body):
    response, _ = request(app, "PUT", "/api/update", body)
    assert response.status == 400


def test_the_page_has_the_box_and_the_banner(app):
    _response, body = request(app, "GET", "/", token=None, cookie=SESSION)
    page = body.decode()
    assert 'id="check-updates"' in page
    assert 'id="update"' in page and 'rel="noopener noreferrer"' in page
    assert "Your logs never leave this computer." in page
