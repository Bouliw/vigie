"""The local app (``vigie ui``): who may talk to it, what it accepts, and a full analysis."""

import http.client
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import url2pathname

import pytest

import flood_logs
from vigie.ui import server as ui
from vigie.ui.server import App, Recent, make_server

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent
TOKEN = "test-token-" + "x" * 32
SESSION = "test-session-" + "y" * 32  # the cookie's value: never the token


@pytest.fixture
def app(tmp_path):
    opened, revealed = [], []
    app = App(
        token=TOKEN,
        session=SESSION,
        reports_dir=tmp_path / "reports",
        opener=opened.append,
        reveal=revealed.append,
    )
    app.opened, app.revealed = opened, revealed
    app.any_local_user = None  # the check of Linux runs, whatever machine runs the tests
    server = make_server(app, 0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    yield app
    server.shutdown()
    server.server_close()
    thread.join()
    app.close()


def request(app, method, path, body=None, *, token=TOKEN, cookie=None, host=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    sent = {"Host": host or f"127.0.0.1:{app.port}"}
    if token:
        sent["X-Vigie-Token"] = token
    if cookie:
        sent["Cookie"] = f"{app.cookie}={cookie}"
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    sent.update(headers or {})
    connection.request(method, path, body=body, headers=sent)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response, data


class EventStream:
    """The Server-Sent Events of ``path``, read on one connection as they arrive."""

    def __init__(self, app, path, timeout=30):
        self.timeout = timeout
        self.connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=timeout)
        headers = {"Host": f"127.0.0.1:{app.port}", "Cookie": f"{app.cookie}={SESSION}"}
        self.connection.request("GET", path, headers=headers)
        self.response = self.connection.getresponse()
        assert self.response.status == 200
        assert self.response.getheader("Content-Type").startswith("text/event-stream")
        self.kind = None

    def until(self, wanted):
        """The events read until one named in ``wanted`` arrives (or the timeout)."""
        received = []
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            line = self.response.readline().decode().rstrip("\n")
            if line.startswith("event: "):
                self.kind = line[7:]
            elif line.startswith("data: "):
                received.append((self.kind, json.loads(line[6:])))
                if self.kind in wanted:
                    break
        return received

    def close(self):
        self.connection.close()


def events(app, path, until, timeout=30):
    """Read Server-Sent Events from ``path`` until an event named in ``until`` arrives."""
    stream = EventStream(app, path, timeout)
    try:
        return stream.until(until)
    finally:
        stream.close()


# --- Who may talk to it ---------------------------------------------------------------


def test_every_request_needs_the_token(app):
    response, _ = request(app, "GET", "/", token=None)
    assert response.status == 403
    response, _ = request(app, "GET", "/api/state", token="wrong")
    assert response.status == 403
    response, body = request(app, "GET", "/api/state")
    assert response.status == 200
    assert json.loads(body)["version"]


def test_the_cookie_opens_pages_and_streams_never_the_api(app):
    # Browsers send the cookies of 127.0.0.1 to every port: another local server can log it.
    # On its own it opens the pages, which hold no token, and the event streams.
    response, page = request(app, "GET", "/", token=None, cookie=SESSION)
    assert response.status == 200 and b'name="vigie-token" content=""' in page
    assert TOKEN.encode() not in page and SESSION.encode() not in page
    for method, path in (("GET", "/api/state"), ("GET", "/api/update"), ("POST", "/api/uploads")):
        assert request(app, method, path, {}, token=None, cookie=SESSION)[0].status == 403
    assert request(app, "GET", "/", token=None, cookie=TOKEN)[0].status == 403
    assert request(app, "GET", "/api/state", token=SESSION)[0].status == 403
    _, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    job = json.loads(body)["id"]
    assert events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][0] == "done"


def test_a_cookie_of_the_same_name_from_another_server_does_not_lock_the_app_out(app):
    # Any server on 127.0.0.1 can set a cookie named after the app; with a longer path, the
    # browser sends it first.
    for header in (
        f"{app.cookie}=planted; {app.cookie}={SESSION}",
        f"{app.cookie}={SESSION}; {app.cookie}=planted",
        f"other=1; {app.cookie}=; {app.cookie}={SESSION}",
    ):
        response, _ = request(app, "GET", "/", token=None, headers={"Cookie": header})
        assert response.status == 200, header
    for header in (
        f"{app.cookie}=planted; {app.cookie}={TOKEN}",
        f"vigie-1={SESSION}",
        f"{app.cookie}x={SESSION}",
    ):
        response, _ = request(app, "GET", "/", token=None, headers={"Cookie": header})
        assert response.status == 403, header


def test_changes_need_the_header_not_only_the_cookie(app):
    # A page of another site can make the browser send the cookie, never this header.
    for method, path in (
        ("POST", "/api/analyses"),
        ("PUT", "/api/settings"),
        ("POST", "/api/watches"),
        ("POST", "/api/uploads"),
        ("POST", "/api/reports/20260101-000000-abcdef/open"),
        ("DELETE", "/api/reports/20260101-000000-abcdef"),
    ):
        # No body: refused before it is read, and a body left unread resets the connection.
        response, _ = request(app, method, path, token=None, cookie=SESSION)
        assert response.status == 403, path
    assert app.analyses == {} and app.watches == {} and app.opened == []
    # The header itself, sent from another origin or from a sandboxed page (Origin: null),
    # is refused too.
    for origin in ("https://evil.example", "null", "http://127.0.0.1:1"):
        response, _ = request(
            app, "POST", "/api/heartbeat", cookie=SESSION, headers={"Origin": origin}
        )
        assert response.status == 403, origin
    for origin in (f"http://localhost:{app.port}", f"http://127.0.0.1:{app.port}"):
        response, _ = request(app, "POST", "/api/heartbeat", {}, headers={"Origin": origin})
        assert response.status == 200, origin


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "evil.example:{port}",
        "127.0.0.1:1",
        "",
        "192.168.1.5:{port}",
        "127.0.0.1.evil.example:{port}",
        "127.0.0.1:{port}.evil.example",
        "localhost.:{port}",
        "[::1]:{port}",
    ],
)
def test_other_host_names_are_refused(app, host):
    # DNS rebinding: a name of the attacker's now resolves to 127.0.0.1, so its page talks
    # to the app as its own origin; the Host header still names it.
    sent = host.format(port=app.port) or " "
    code = app.new_code()
    for path, kwargs in (
        ("/api/state", {}),
        ("/", {"token": None, "cookie": SESSION}),
        (f"/?code={code}", {"token": None}),
    ):
        response, page = request(app, "GET", path, host=sent, **kwargs)
        assert response.status == 403, path
        assert TOKEN.encode() not in page and response.getheader("Set-Cookie") is None
    assert app.redeem(code)  # refused before the code was looked at: still good


def test_localhost_is_accepted(app):
    for host in (f"localhost:{app.port}", f"LOCALHOST:{app.port}", f"127.0.0.1:{app.port}"):
        assert request(app, "GET", "/api/state", host=host)[0].status == 200, host
    response, page = request(
        app, "GET", f"/?code={app.new_code()}", token=None, host=f"localhost:{app.port}"
    )
    assert response.status == 200 and f'content="{TOKEN}"'.encode() in page


def test_no_cors_headers_ever(app):
    _, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done"})[-1][1]
    code = app.new_code()
    asked = (
        ("GET", "/api/state", {}),
        ("POST", "/api/heartbeat", {}),
        ("OPTIONS", "/api/state", {"Access-Control-Request-Method": "POST"}),
        ("GET", "/api/nothing", {}),
        ("GET", f"/?code={code}", None),
        ("GET", "/", None),
        ("GET", f"/api/analyses/{job}/events", None),
        ("GET", f"/reports/{entry['id']}/report.html", None),
        ("GET", "/assess/assessment.html", None),
    )
    for origin in (f"http://127.0.0.1:{app.port}", "https://evil.example", "null"):
        for method, path, extra in asked:
            # None: as a browser loads a page, with the cookie and without the header.
            token, cookie = (None, SESSION) if extra is None else (TOKEN, None)
            headers = {"Origin": origin, **(extra or {})}
            body = {} if method == "POST" else None  # a body left unread resets the connection
            response, _ = request(
                app, method, path, body, token=token, cookie=cookie, headers=headers
            )
            sent = [name for name, _ in response.getheaders()]
            assert not [n for n in sent if n.lower().startswith("access-control")], (origin, path)


def test_pages_are_protected(app):
    for response, body in (
        request(app, "GET", "/", token=None, cookie=SESSION),
        request(app, "GET", f"/?code={app.new_code()}", token=None),
    ):
        assert response.status == 200
        policy = response.getheader("Content-Security-Policy")
        assert "frame-ancestors 'none'" in policy and "default-src 'none'" in policy
        assert response.getheader("X-Frame-Options") == "DENY"
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("X-Content-Type-Options") == "nosniff"
        assert response.getheader("Referrer-Policy") == "no-referrer"
        assert b"Drop log files or a folder here" in body
    # Nothing the app answers is kept by a cache, a refusal of a used code included.
    for response, _ in (
        request(app, "GET", "/api/state"),
        request(app, "GET", "/?code=used", token=None),
    ):
        assert response.getheader("Cache-Control") == "no-store"


def test_the_opened_address_carries_a_code_good_once(app):
    code = app.new_code()
    response, page = request(app, "GET", f"/?code={code}", token=None)
    assert response.status == 200
    # The page that answers the code is the only one that carries the token.
    assert f'name="vigie-token" content="{TOKEN}"'.encode() in page
    cookie = response.getheader("Set-Cookie")
    assert cookie == f"vigie-{app.port}={SESSION}; HttpOnly; SameSite=Strict; Path=/"
    assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
    # Used: the same address gives nothing, but sends a browser already in to the app.
    response, page = request(app, "GET", f"/?code={code}", token=None)
    assert response.status == 403 and TOKEN.encode() not in page
    assert "already used or has expired" in json.loads(page)["error"]
    response, page = request(app, "GET", f"/?code={code}", token=None, cookie=SESSION)
    assert response.status == 303 and response.getheader("Location") == "/"
    assert TOKEN.encode() not in page and response.getheader("Set-Cookie") is None
    # Expired, unknown, or the token itself: refused.
    stale = app.new_code(lifetime=-1)
    for wrong in (stale, "nope", TOKEN, SESSION):
        assert request(app, "GET", f"/?code={wrong}", token=None)[0].status == 403


def page_uri(data, app):
    return (data / f"open-{app.port}.html").resolve().as_uri()


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_serve_prints_a_code_and_opens_the_browser_on_a_private_page(
    monkeypatch, tmp_path, platform
):
    """On macOS and Windows, the code never shows in the arguments of a process, which other
    users may be able to read: the browser is opened on a private page that sends it on."""
    monkeypatch.setattr(ui.sys, "platform", platform)
    data = tmp_path / "data"
    monkeypatch.setenv("VIGIE_DATA_DIR", str(data))
    said, opened, apps, pages, read = [], [], [], [], threading.Event()
    # The app stops at its first idle check, once the browser has read its page.
    monkeypatch.setattr(ui.time, "sleep", lambda _seconds: read.wait(5))

    def browser(address):
        opened.append(address)
        page = Path(url2pathname(urlsplit(address).path))
        pages.append((page, page.read_text(encoding="utf-8"), page.stat().st_mode))
        read.set()

    class Recorded(ui.App):
        def __init__(self, **kwargs):
            super().__init__(opener=browser, **kwargs)
            apps.append(self)

    monkeypatch.setattr(ui, "App", Recorded)
    ui.serve(port=0, say=said.append, idle_timeout=0)
    assert read.is_set()
    (app,) = apps
    url = said[0].removeprefix("Vigie is running at ")
    assert url.startswith(f"http://127.0.0.1:{app.port}/?code=")
    assert app.token not in " ".join(said) and app.session not in " ".join(said)
    # The system opens the page with its program for .html files, which may be an editor.
    assert said[2].startswith("If an editor shows a page instead of the app, open the address")
    (address,) = opened
    assert address == page_uri(data, app) and url.split("code=")[1] not in address
    (page, html, mode) = pages[0]
    assert page == (data / f"open-{app.port}.html").resolve()
    assert f'<meta http-equiv="refresh" content="0;url={url}">' in html
    assert "<script" not in html and app.token not in html
    if os.name != "nt":
        assert stat.S_IMODE(mode) == 0o600 and stat.S_IMODE(data.stat().st_mode) == 0o700
    assert not page.exists()  # removed when the app stopped


def test_serve_opens_the_browser_on_the_code_itself_on_linux(monkeypatch, tmp_path):
    """A browser installed as a snap cannot read Vigie's data folder, which is hidden: on
    Linux the browser is opened on the address, whose code is no use to another user (the
    app answers only the programs of its own user)."""
    monkeypatch.setattr(ui.sys, "platform", "linux")
    data = tmp_path / "data"
    monkeypatch.setenv("VIGIE_DATA_DIR", str(data))
    said, opened, called = [], [], threading.Event()
    monkeypatch.setattr(ui.time, "sleep", lambda _seconds: called.wait(5))

    def browser(address):
        opened.append(address)
        called.set()

    class Recorded(ui.App):
        def __init__(self, **kwargs):
            super().__init__(opener=browser, **kwargs)

    monkeypatch.setattr(ui, "App", Recorded)
    ui.serve(port=0, say=said.append, idle_timeout=0)
    assert called.is_set()
    url = said[0].removeprefix("Vigie is running at ")
    assert opened == [url] and "/?code=" in url
    assert not list(data.glob("open-*")) and not any("editor" in line for line in said)


def test_the_page_the_browser_opens_on_is_removed_once_the_code_is_used(app, tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    code = app.new_code()
    page = app.launch_page(f"http://127.0.0.1:{app.port}/?code={code}")
    assert page.is_file()
    assert request(app, "GET", "/?code=nope", token=None)[0].status == 403
    assert page.is_file()  # a wrong code changes nothing
    assert request(app, "GET", f"/?code={code}", token=None)[0].status == 200
    assert not page.exists() and app.launch is None


def test_a_code_with_any_characters_is_refused_cleanly(app):
    # compare_digest refuses a str with characters past ASCII: the code is compared as bytes,
    # and the connection gets its answer instead of a traceback in the log.
    code = app.new_code()
    for wrong in ("%C3%A9", "%E2%80%AE", "%FF", "%00", "a" * 300):
        response, page = request(app, "GET", f"/?code={wrong}", token=None)
        assert response.status == 403
        assert "already used or has expired" in json.loads(page)["error"]
    assert app.redeem(code)


# On Linux every user of the machine can connect to 127.0.0.1, and read the address with its
# code in the arguments of the browser: the app answers only the programs of its own user.
# socket_owner is replaced to play the other user; the real one runs in every other test.
needs_uids = pytest.mark.skipif(sys.platform == "win32", reason="no os.geteuid on Windows")


def other_user(monkeypatch, owner):
    """Play the check of Linux, with ``owner`` (a uid, None, or an exception) as the owner
    of every connection; returns the addresses looked up, one pair per connection."""
    looked_up = []

    def socket_owner(local, remote):
        looked_up.append((local, remote))
        if isinstance(owner, Exception):
            raise owner
        return owner

    monkeypatch.setattr(ui.sys, "platform", "linux")
    monkeypatch.setattr(ui, "socket_owner", socket_owner)
    return looked_up


@needs_uids
def test_a_program_of_another_user_gets_nothing_not_even_the_code(app, monkeypatch):
    said = []
    app.say = said.append
    other_user(monkeypatch, os.geteuid() + 1)
    code = app.new_code()
    for method, path, token, cookie in (
        ("GET", f"/?code={code}", None, None),
        ("GET", "/api/state", TOKEN, None),
        ("POST", "/api/analyses", TOKEN, None),
        ("GET", "/", None, SESSION),
        ("OPTIONS", "/", None, None),
    ):
        response, body = request(app, method, path, token=token, cookie=cookie)
        assert response.status == 403, (method, path)
        assert response.getheader("Set-Cookie") is None and TOKEN.encode() not in body
        assert json.loads(body)["code"] == "app.err.other_user"
    assert not app.analyses
    # One line in the log, however many connections were refused; the code is still good.
    assert said == [
        f"Vigie refused a connection from a program of another user (uid {os.geteuid() + 1}): "
        "it answers only the programs of the user who started it."
    ]
    other_user(monkeypatch, os.geteuid())
    response, page = request(app, "GET", f"/?code={code}", token=None)
    assert response.status == 200 and TOKEN.encode() in page


@needs_uids
@pytest.mark.parametrize(
    ("owner", "logged"),
    [
        (None, "does not list its socket"),
        (PermissionError(13, "Permission denied"), "could not read /proc/self/net/tcp"),
        (FileNotFoundError(2, "No such file or directory"), "could not read /proc/self/net/tcp"),
    ],
)
def test_a_connection_whose_owner_cannot_be_checked_is_refused(app, monkeypatch, owner, logged):
    said = []
    app.say = said.append
    other_user(monkeypatch, owner)
    for _ in range(3):
        response, body = request(app, "GET", "/api/state")
        assert response.status == 403 and json.loads(body)["code"] == "app.err.unknown_user"
    (line,) = said
    assert line.startswith("Vigie refused a connection") and logged in line


@needs_uids
def test_a_connection_is_checked_once_with_the_address_of_its_socket(app, monkeypatch):
    looked_up = other_user(monkeypatch, os.geteuid())
    # The app speaks HTTP/1.0, one request per connection. A connection kept alive is still
    # looked up once: its owner cannot change.
    monkeypatch.setattr(ui.Handler, "protocol_version", "HTTP/1.1")
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=30)
    connection.connect()
    client = connection.sock.getsockname()[:2]
    headers = {"Host": f"127.0.0.1:{app.port}", "X-Vigie-Token": TOKEN}
    for _ in range(3):
        connection.request("GET", "/api/state", headers=headers)
        response = connection.getresponse()
        response.read()
        assert response.status == 200
        assert connection.sock is not None  # the same connection
    connection.close()
    # The client's socket: bound to its own address, connected to the app's.
    assert looked_up == [(client, ("127.0.0.1", app.port))]


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc/self/net/tcp")
def test_socket_owner_finds_the_user_of_a_connection_and_no_one_for_a_closed_one():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        server = listener.getsockname()
        client = socket.create_connection(server)
        accepted, _ = listener.accept()
        with accepted, client:
            local = client.getsockname()
            assert ui.socket_owner(local, server) == os.geteuid()
            client.close()  # waiting for its last packets, it belongs to nobody
            assert ui.socket_owner(local, server) is None


@pytest.mark.skipif(
    sys.platform != "linux" or not Path("/proc/self/net/tcp6").exists(), reason="needs IPv6"
)
def test_socket_owner_finds_an_ipv6_socket_that_reaches_the_app_over_ipv4():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        server = listener.getsockname()
        with socket.socket(socket.AF_INET6) as client:
            try:
                client.connect(("::ffff:127.0.0.1", server[1]))
            except OSError:
                pytest.skip("no IPv4-mapped addresses here")
            accepted, peer = listener.accept()
            with accepted:
                assert ui.socket_owner(peer, server) == os.geteuid()


# The tables of a little-endian machine where the app listens on 127.0.0.1:47731 (BA73), as
# uid 1000. Port 51234 (C822): a program of uid 1001, with the app's end of that connection
# just below it; 51232 (C820): a closed connection; 51236 (C824): an IPv6 socket of uid 1002.
PROC_NET_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:BA73 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41871 1 0000000000000000 100 0 0 10 0
   1: 0100007F:C820 0100007F:BA73 06 00000000:00000000 03:00001224 00000000     0        0 0 3 0000000000000000
   2: 0100007F:C822 0100007F:BA73 01 00000000:00000000 00:00000000 00000000  1001        0 52113 1 0000000000000000 20 4 30 10 -1
   3: 0100007F:BA73 0100007F:C822 01 00000000:00000000 00:00000000 00000000  1000        0 52114 1 0000000000000000 20 4 31 10 -1
   4: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 18213 1 0000000000000000 100 0 0 10 5
"""  # noqa: E501
PROC_NET_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18304 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:C824 0000000000000000FFFF00000100007F:BA73 01 00000000:00000000 00:00000000 00000000  1002        0 52230 1 0000000000000000 20 4 30 10 -1
"""  # noqa: E501


def test_proc_net_tcp_is_read_as_the_kernel_writes_it():
    # Each 32-bit word of the address, in network order, printed as a number of the
    # machine's byte order; the port as a plain number.
    assert ui.proc_address("127.0.0.1", 47731, byteorder="little") == "0100007F:BA73"
    assert ui.proc_address("127.0.0.1", 47731, byteorder="big") == "7F000001:BA73"
    assert ui.proc_address("10.1.2.3", 80, byteorder="little") == "0302010A:0050"
    mapped = ui.proc_address("127.0.0.1", 51236, six=True, byteorder="little")
    assert mapped == "0000000000000000FFFF00000100007F:C824"
    big = ui.proc_address("127.0.0.1", 51236, six=True, byteorder="big")
    assert big == "00000000000000000000FFFF7F000001:C824"

    lines = PROC_NET_TCP.splitlines()
    app_end = ui.proc_address("127.0.0.1", 47731, byteorder="little")
    for port, owner in ((51234, 1001), (51232, None), (51236, None), (51299, None)):
        client = ui.proc_address("127.0.0.1", port, byteorder="little")
        assert ui.owner_in(lines, client, app_end) == owner, port
    # The app's own end of the connection, the other way round, is its own.
    client = ui.proc_address("127.0.0.1", 51234, byteorder="little")
    assert ui.owner_in(lines, app_end, client) == 1000
    assert ui.owner_in(["garbage", "", "  sl local"], client, app_end) is None


@pytest.mark.skipif(sys.byteorder != "little", reason="tables of a little-endian machine")
def test_socket_owner_reads_tcp_then_tcp6(monkeypatch, tmp_path):
    monkeypatch.setattr(ui, "PROC_NET", tmp_path)
    (tmp_path / "tcp").write_text(PROC_NET_TCP, encoding="ascii")
    app = ("127.0.0.1", 47731)
    assert ui.socket_owner(("127.0.0.1", 51234), app) == 1001
    assert ui.socket_owner(("127.0.0.1", 51236), app) is None  # no tcp6: no IPv6 sockets
    (tmp_path / "tcp6").write_text(PROC_NET_TCP6, encoding="ascii")
    assert ui.socket_owner(("127.0.0.1", 51236), app) == 1002
    assert ui.socket_owner(("127.0.0.1", 51232), app) is None
    with pytest.raises(ValueError):
        ui.socket_owner(("::1", 51236), app)
    (tmp_path / "tcp").unlink()
    with pytest.raises(OSError):
        ui.socket_owner(("127.0.0.1", 51234), app)


def test_the_tables_are_those_of_the_apps_own_namespace():
    # /proc/net is a link to /proc/self/net, which a /proc mounted with subset=pid hides.
    assert ui.PROC_NET.as_posix() == "/proc/self/net"


def raw(app, data, *, wait=10.0):
    """What the app answers to ``data`` sent as it is on a connection of its own."""
    with socket.create_connection(("127.0.0.1", app.port), timeout=wait) as connection:
        if data:
            connection.sendall(data)
        answer = b""
        while chunk := connection.recv(65536):
            answer += chunk
    return answer


def head_and_body(answer):
    head, _, body = answer.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}
    return lines[0], headers, body


@needs_uids
@pytest.mark.parametrize(
    ("owner", "code"),
    [(1, "app.err.other_user"), (None, "app.err.unknown_user")],
)
def test_a_refused_browser_gets_a_page_that_says_why_and_what_to_do(app, monkeypatch, owner, code):
    """A browser behind a relay of another user (sudo, a container run as root) learns why it
    gets nothing, and how to get in, in its language: a static page, without a script."""
    other_user(monkeypatch, None if owner is None else os.geteuid() + owner)
    for lang, words in (("fr-FR,fr;q=0.9,en;q=0.8", "Vigie a refusé"), ("de, en", "Vigie refused")):
        request_ = (
            f"GET /?code={app.new_code()} HTTP/1.1\r\nHost: 127.0.0.1:{app.port}\r\n"
            f"Accept: text/html,application/xhtml+xml\r\nAccept-Language: {lang}\r\n"
            f"Cookie: {app.cookie}={SESSION}\r\n\r\n"
        )
        status, headers, body = head_and_body(raw(app, request_.encode()))
        page = body.decode("utf-8")
        assert status.split()[1] == "403" and words in page
        assert headers["content-type"] == "text/html; charset=utf-8"
        assert headers["content-security-policy"].startswith("default-src 'none'; style-src")
        assert headers["x-frame-options"] == "DENY" and headers["cache-control"] == "no-store"
        assert headers["x-content-type-options"] == "nosniff" and "set-cookie" not in headers
        assert "<script" not in page and "href" not in page and "src=" not in page
        reason = ui.text(code, lang[:2] if lang.startswith("fr") else "en")
        assert ui.escape(reason) in page
        assert "<code>VIGIE_UI_ANY_LOCAL_USER=1 vigie ui</code>" in page
        assert TOKEN not in page and SESSION not in page
    # A program that does not ask for a page gets the error as JSON, as before.
    status, headers, body = head_and_body(raw(app, b"GET /api/state HTTP/1.0\r\n\r\n"))
    assert status.split()[1] == "403" and json.loads(body)["code"] == code


@needs_uids
def test_the_user_is_looked_up_before_anything_is_read(app, monkeypatch):
    """At once, from the connection: a refused program is answered after a few seconds at
    most, even if it sends nothing, and only the head of its request is ever read."""
    looked_up = other_user(monkeypatch, os.geteuid() + 1)
    monkeypatch.setattr(ui, "REFUSED_TIMEOUT", 0.3)
    with socket.create_connection(("127.0.0.1", app.port), timeout=10) as connection:
        deadline = time.monotonic() + 5
        while not looked_up and time.monotonic() < deadline:
            time.sleep(0.01)
        assert looked_up  # nothing sent yet
        started = time.monotonic()
        answer = b""
        while chunk := connection.recv(65536):
            answer += chunk
    assert time.monotonic() - started < 5
    assert json.loads(head_and_body(answer)[2])["code"] == "app.err.other_user"
    # A request line of any length is not parsed: the answer is the same. Nor is a body: a
    # header there does not count.
    status, _, body = head_and_body(raw(app, b"X" * 4000 + b"\r\n\r\n"))
    assert status.split()[1] == "403" and json.loads(body)["code"] == "app.err.other_user"
    sent = b"POST / HTTP/1.0\r\nContent-Length: 19\r\n\r\nAccept: text/html\r\n"
    status, headers, body = head_and_body(raw(app, sent))
    assert headers["content-type"] == "application/json" and json.loads(body)["code"]
    # A request of HTTP/0.9, a line alone, gets its answer at once.
    monkeypatch.setattr(ui, "REFUSED_TIMEOUT", 10.0)
    started = time.monotonic()
    assert b"app.err.other_user" in raw(app, b"GET /\r\n")
    assert time.monotonic() - started < 5


def test_a_silent_connection_is_closed_and_event_streams_go_on(app, monkeypatch):
    monkeypatch.setattr(ui.Handler, "timeout", 0.5)
    monkeypatch.setattr(ui, "STREAM_PING", 0.1)
    started = time.monotonic()
    with socket.create_connection(("127.0.0.1", app.port), timeout=10) as connection:
        assert connection.recv(1) == b""  # closed by the app, which got no request
    assert time.monotonic() - started < 5
    # A stream outlives the timeout: it writes more often than that.
    analysis = ui.Analysis(app, {"kind": "sample", "path": Path("."), "label": "x"})
    app.analyses[analysis.id] = analysis
    stream = EventStream(app, f"/api/analyses/{analysis.id}/events", timeout=10)
    try:
        pings = 0
        while pings < 15:  # 1.5 s of pings, three times the timeout
            assert stream.response.readline() != b""
            pings += 1
        analysis.channel.emit("done", {"id": analysis.id}, final=True)
        assert stream.until({"done"}) == [("done", {"id": analysis.id})]
    finally:
        stream.close()


@pytest.mark.skipif(
    sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="plays another user with os.setuid: Linux, as root",
)
def test_a_program_of_another_real_user_is_refused(app):
    """The check itself, with no stand-in: a program of uid 12345 connects to the app."""
    code = app.new_code()
    program = f"""
import json, socket
answers = []
for accept in ("application/json", "text/html"):
    with socket.create_connection(("127.0.0.1", {app.port}), timeout=10) as connection:
        connection.sendall(
            b"GET /?code={code} HTTP/1.1\\r\\nHost: 127.0.0.1:{app.port}\\r\\n"
            + b"Accept: " + accept.encode() + b"\\r\\n\\r\\n"
        )
        answer = b""
        while chunk := connection.recv(65536):
            answer += chunk
    answers.append(answer.decode("utf-8", "replace"))
print(json.dumps(answers))
"""
    done = subprocess.run(
        [sys.executable, "-I", "-c", program],
        user=12345,
        group=12345,
        cwd="/",
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    as_json, as_page = json.loads(done.stdout)
    assert as_json.startswith("HTTP/1.0 403") and '"code": "app.err.other_user"' in as_json
    assert as_page.startswith("HTTP/1.0 403") and "Vigie refused this connection" in as_page
    assert TOKEN not in as_json + as_page
    # The code is still good for the user.
    response, page = request(app, "GET", f"/?code={code}", token=None)
    assert response.status == 200 and TOKEN.encode() in page


def test_the_app_answers_every_local_program_under_wsl_on_a_chromebook_or_when_asked():
    nothing = {"exists": lambda path: False, "release": "6.8.0-generic"}
    assert ui.any_local_user({}, **nothing) is None
    assert ui.any_local_user({"VIGIE_UI_ANY_LOCAL_USER": "1"}, **nothing) == "asked"
    assert ui.any_local_user({"VIGIE_UI_ANY_LOCAL_USER": "0"}, **nothing) is None
    wsl2 = "5.15.167.4-microsoft-standard-WSL2"
    assert ui.any_local_user({}, exists=lambda path: False, release=wsl2) == "wsl"
    for marker, reason in (
        ("/proc/sys/fs/binfmt_misc/WSLInterop", "wsl"),
        ("/proc/sys/fs/binfmt_misc/WSLInterop-late", "wsl"),
        ("/opt/google/cros-containers", "crostini"),
    ):
        found = ui.any_local_user({}, exists=lambda path, m=marker: path == m, release="6.6")
        assert found == reason, marker


@needs_uids
def test_where_every_local_program_is_answered_none_is_refused(app, monkeypatch):
    looked_up = other_user(monkeypatch, os.geteuid() + 1)
    app.any_local_user = "wsl"
    assert request(app, "GET", "/api/state")[0].status == 200
    assert looked_up == []


@pytest.mark.parametrize("reason", ["asked", "wsl", "crostini"])
def test_serve_says_when_it_answers_every_local_program(monkeypatch, tmp_path, reason):
    """It says so when it starts; the browser gets the address, which a browser outside this
    Linux (Windows, ChromeOS) can open, where it could not read a page of its folders."""
    monkeypatch.setattr(ui.sys, "platform", "linux")
    monkeypatch.setattr(ui, "any_local_user", lambda: reason)
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path / "data"))
    said, opened, called = [], [], threading.Event()
    monkeypatch.setattr(ui.time, "sleep", lambda _seconds: called.wait(5))

    class Recorded(ui.App):
        def __init__(self, **kwargs):
            super().__init__(opener=lambda url: (opened.append(url), called.set()), **kwargs)

    monkeypatch.setattr(ui, "App", Recorded)
    ui.serve(port=0, say=said.append, idle_timeout=0)
    assert ui.ANY_LOCAL_USER_WARNINGS[reason] in said
    assert opened == [said[0].removeprefix("Vigie is running at ")]


def test_pages_showing_log_content_are_sandboxed(app):
    """Reports and assessments run in an origin of their own, wherever they are opened: an
    escaping slip in them could not reach the app's token, cookie, storage or API."""
    _, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    entry = events(app, f"/api/analyses/{json.loads(body)['id']}/events", until={"done"})[-1][1]
    for path in (
        f"/reports/{entry['id']}/report.html",
        f"/reports/{entry['id']}/assessment.html",
        "/assess/assessment.html",
    ):
        response, page = request(app, "GET", path, token=None, cookie=SESSION)
        policy = response.getheader("Content-Security-Policy")
        assert policy.startswith(f"sandbox {ui.SANDBOX};"), path
        assert "allow-same-origin" not in policy and "connect-src" not in policy
        assert "frame-ancestors 'self'" in policy and "default-src 'none'" in policy
        assert response.getheader("X-Frame-Options") == "SAMEORIGIN"
        # The script that takes the app's theme, added in the head, before any content.
        head = page.split(b"</head>")[0]
        assert ui.FRAMED_SCRIPT in head and b"event.source !== window.parent" in head
        assert TOKEN.encode() not in page and SESSION.encode() not in page
    _, page = request(app, "GET", "/")
    frames = re.findall(rb"<iframe [^>]*>", page)
    assert len(frames) == 2
    for frame in frames:
        assert f'sandbox="{ui.SANDBOX}"'.encode() in frame and b"allow-same-origin" not in frame


def test_the_report_asks_the_app_and_never_reads_its_page():
    source = (ROOT / "src" / "vigie" / "report" / "templates" / "_report.js.j2").read_text()
    assert "parent.document" not in source and "X-Vigie-Token" not in source
    assert "fetch(" not in source
    # Questions go to the parent at the page's own address, each with a port of a channel of
    # its own; the answer comes back on that port, the app's other messages from the parent.
    assert 'postMessage({ type: "vigie-ask"' in source
    assert "location.origin, [channel.port2]);" in source
    assert "channel.port1.onmessage" in source and "pending[" not in source
    assert "event.source !== window.parent || event.origin !== location.origin" in source
    app_js = (ROOT / "src" / "vigie" / "ui" / "templates" / "_app.js.j2").read_text()
    assert "contentDocument" not in app_js
    assert 'event.source !== frame.contentWindow || event.origin !== "null"' in app_js
    # The answer goes on the port that came with the question, never to the frame's window.
    assert "event.ports.length === 1" in app_js and "port.postMessage(message)" in app_js
    assert "asker" not in app_js


def test_the_tour_asks_the_frames_and_never_reads_them():
    tour_js = (ROOT / "src" / "vigie" / "ui" / "templates" / "_tour.js.j2").read_text()
    for reach in ("contentDocument", "contentWindow.document", ".document.", "frameDoc"):
        assert reach not in tour_js, reach
    # Replies count only from the two frames, and only for a question the tour asked them.
    assert 'type: "vigie-tour"' in tour_js
    assert "event.source === f.contentWindow" in tour_js and 'event.origin !== "null"' in tour_js
    assert "wanted.frame !== from" in tour_js
    assert "setTimeout(function () { delete waiting[n]; resolve(null); }, 1000)" in tour_js
    # The page answers its parent only, at the app's address, and clicks from its own list.
    script = ui.FRAMED_SCRIPT.decode("ascii")
    assert "event.source !== window.parent || event.origin !== location.origin" in script
    assert "window.parent.postMessage(message, location.origin)" in script
    assert 'var TOUR_CLICKS = ".card .why, #chain-list .node, #drawer-close";' in script
    assert "el.matches(TOUR_CLICKS)" in script and "value.length <= 200" in script
    # Its bars are found among a few parts the page has, never by the style of every element.
    assert 'var BARS = "#toolbar, body > .masthead";' in script and "body *" not in script
    for code in ("eval(", "Function(", "innerHTML", "insertAdjacentHTML", "textContent"):
        assert code not in script, code


# --- What it accepts -----------------------------------------------------------------


@pytest.mark.parametrize("size", [ui.MAX_JSON + 1, 4 * 1024 * 1024])
def test_json_bodies_have_a_size_limit(app, size):
    # The 413 must reach a client that is still sending: closing on an unread body resets the
    # connection (on Windows, or anywhere once the body outgrows the socket buffers)
    for _ in range(3):
        response, _ = request(app, "POST", "/api/heartbeat", b"{" + b" " * size + b"}")
        assert response.status == 413


def test_a_body_too_big_to_read_away_is_refused_without_waiting_for_it(app):
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=10)
    connection.putrequest("POST", "/api/heartbeat", skip_host=True)
    connection.putheader("Host", f"127.0.0.1:{app.port}")
    connection.putheader("X-Vigie-Token", TOKEN)
    connection.putheader("Content-Length", str(ui.MAX_DRAIN + 1))
    connection.endheaders()  # and no body: reading it away would wait until the timeout
    assert connection.getresponse().status == 413
    connection.close()


def test_the_page_knows_the_upload_limit(app, monkeypatch):
    # The page refuses a bigger file itself: past MAX_DRAIN the 413 is lost in a dropped connection
    monkeypatch.setattr(ui, "MAX_UPLOAD", 12345)
    _, body = request(app, "GET", "/")
    assert b'<meta name="vigie-max-upload" content="12345">' in body


def test_uploads_have_a_size_limit(app, monkeypatch):
    monkeypatch.setattr(ui, "MAX_UPLOAD", 10)
    _, body = request(app, "POST", "/api/uploads", {})
    upload = json.loads(body)["id"]
    response, _ = request(app, "PUT", f"/api/uploads/{upload}/big.log", b"x" * 11)
    assert response.status == 413
    response, _ = request(app, "PUT", f"/api/uploads/{upload}/ok.log", b"x" * 10)
    assert response.status == 201


def test_bodies_need_a_length(app):
    connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=10)
    connection.putrequest("POST", "/api/heartbeat", skip_host=True)
    connection.putheader("Host", f"127.0.0.1:{app.port}")
    connection.putheader("X-Vigie-Token", TOKEN)
    connection.putheader("Transfer-Encoding", "chunked")
    connection.endheaders()
    connection.send(b"2\r\n{}\r\n0\r\n\r\n")
    assert connection.getresponse().status == 411
    connection.close()


@pytest.mark.parametrize(
    "name", ["../escape.log", "a/../../escape.log", "%2E%2E/escape.log", "C:x.log"]
)
def test_uploads_stay_in_their_folder(app, name):
    _, body = request(app, "POST", "/api/uploads", {})
    upload = json.loads(body)["id"]
    response, _ = request(app, "PUT", f"/api/uploads/{upload}/{name}", b"data")
    assert response.status == 400
    assert not list(app.temp_root.parent.glob("escape.log"))
    assert not list(app.temp_root.glob("escape.log"))


@pytest.mark.parametrize(
    ("first", "path", "status"),
    [
        (None, "{upload}/C:x.log", 400),
        ("{upload}/a", "{upload}/a/b.log", 400),
        ("{upload}/a/b.log", "{upload}/a", 400),
        (None, "{upload}/" + "x" * 300, 400),
        (None, "zzz/a.log", 404),
        (None, "{unknown}/a.log", 404),
    ],
)
def test_a_refused_upload_gets_its_answer(app, first, path, status):
    # Refused after the size check, the body is read away all the same so the error is not
    # lost in a reset connection
    _, body = request(app, "POST", "/api/uploads", {})
    ids = {"upload": json.loads(body)["id"], "unknown": "0" * 24}
    if first:
        assert request(app, "PUT", "/api/uploads/" + first.format(**ids), b"x")[0].status == 201
    for _ in range(3):
        response, _ = request(app, "PUT", "/api/uploads/" + path.format(**ids), b"x" * 4 * 2**20)
        assert response.status == status


def test_an_upload_past_the_file_count_gets_its_answer(app, monkeypatch):
    monkeypatch.setattr(ui, "MAX_UPLOAD_FILES", 0)
    _, body = request(app, "POST", "/api/uploads", {})
    url = f"/api/uploads/{json.loads(body)['id']}/a.log"
    assert request(app, "PUT", url, b"x" * 4 * 2**20)[0].status == 413


def test_reports_are_only_those_the_app_wrote(app, tmp_path):
    for path in (
        "/reports/../../etc/passwd",
        "/reports/20260101-000000-abcdef/report.html",
        "/reports/x/report.html",
        "/reports/20260101-000000-abcdef/assessment.html",
        "/assess/other.html",
        "/api/reports/x/open",
    ):
        method = "POST" if path.startswith("/api") else "GET"
        response, _ = request(app, method, path, {} if method == "POST" else None)
        assert response.status == 404, path


def test_unknown_sources_and_missing_paths(app, tmp_path):
    response, body = request(
        app, "POST", "/api/analyses", {"source": "path", "path": str(tmp_path / "no")}
    )
    assert response.status == 400 and "nothing at" in json.loads(body)["error"]
    response, _ = request(app, "POST", "/api/analyses", {"source": "url", "path": "http://x"})
    assert response.status == 400
    response, _ = request(app, "POST", "/api/analyses", {"source": "upload", "upload": "f" * 24})
    assert response.status == 404


# --- A full analysis through the API ---------------------------------------------------


def test_sample_analysis_end_to_end(app):
    response, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    assert response.status == 201
    job = json.loads(body)["id"]
    received = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})
    kinds = [kind for kind, _ in received]
    assert kinds[-1] == "done", received[-1]
    stages = [data["stage"] for kind, data in received if kind == "progress"]
    assert {"start", "file", "parsed", "match", "done"} <= set(stages)
    entry = received[-1][1]
    assert entry["label"] == "Sample logs"
    assert entry["events"] == 90 and entry["files"] == 9
    assert entry["counts"]["high"] > 0
    # The report is served, and listed in the recent analyses.
    response, html = request(
        app, "GET", f"/reports/{entry['id']}/report.html", token=None, cookie=SESSION
    )
    assert response.status == 200
    assert b"LLM Prompt Injection In Retrieved Content Or Tool Result" in html
    assert b"Poisoned MCP Tool Description" in html
    assert b"<h2>OWASP Top 10</h2>" in html and b"<dt>OWASP</dt>" in html
    assert response.getheader("X-Frame-Options") == "SAMEORIGIN"
    _, state = request(app, "GET", "/api/state")
    assert [e["id"] for e in json.loads(state)["recent"]] == [entry["id"]]
    # Open in the browser, and show in the folder, act on that file only.
    request(app, "POST", f"/api/reports/{entry['id']}/open", {})
    request(app, "POST", f"/api/reports/{entry['id']}/reveal", {})
    report = app.reports_dir / entry["id"] / "report.html"
    assert app.opened == [report.resolve().as_uri()]
    assert app.revealed == [report]
    # The assessment crossed with the alerts of that report, and the blank one.
    response, page = request(
        app, "GET", f"/reports/{entry['id']}/assessment.html", token=None, cookie=SESSION
    )
    assert response.status == 200
    assert response.getheader("X-Frame-Options") == "SAMEORIGIN"
    data = json.loads(page.split(b'id="vigie-data">')[1].split(b"</script>")[0])
    assert data["observed"] and all(isinstance(n, int) for n in data["observed"].values())
    assert b'id="observed"' in page
    response, page = request(app, "GET", "/assess/assessment.html", token=None, cookie=SESSION)
    assert response.status == 200
    data = json.loads(page.split(b'id="vigie-data">')[1].split(b"</script>")[0])
    assert data["observed"] == {} and len(data["controls"]) == 84
    # A late page gets the whole story again.
    assert events(app, f"/api/analyses/{job}/events", until={"done"})[-1][0] == "done"
    response, _ = request(app, "DELETE", f"/api/reports/{entry['id']}")
    assert response.status == 200 and not report.exists()


def test_uploaded_files_are_analyzed_then_deleted(app):
    _, body = request(app, "POST", "/api/uploads", {})
    upload = json.loads(body)["id"]
    data = (FIXTURES / "agentlog" / "agent_tool_abuse.jsonl").read_bytes()
    response, _ = request(
        app,
        "PUT",
        f"/api/uploads/{upload}/agent/tool%20abuse.jsonl",
        data,
        headers={"X-Last-Modified": "1700000000000"},
    )
    assert response.status == 201
    folder = app.temp_root / upload
    assert (folder / "agent" / "tool abuse.jsonl").read_bytes() == data
    assert int((folder / "agent" / "tool abuse.jsonl").stat().st_mtime) == 1700000000
    _, body = request(
        app, "POST", "/api/analyses", {"source": "upload", "upload": upload, "label": "agent"}
    )
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][1]
    assert entry["label"] == "agent" and entry["alerts"] >= 3
    assert not folder.exists()


def test_file_names_reach_the_page_with_every_character_visible(app):
    # A log named so that it reads backwards, with a zero-width space in it.
    name = "agent\u202egol.lnsj\u202c\u200b.jsonl"
    _, body = request(app, "POST", "/api/uploads", {})
    upload = json.loads(body)["id"]
    data = (FIXTURES / "agentlog" / "agent_tool_abuse.jsonl").read_bytes()
    response, _ = request(app, "PUT", f"/api/uploads/{upload}/{quote(name)}", data)
    assert response.status == 201
    _, body = request(
        app, "POST", "/api/analyses", {"source": "upload", "upload": upload, "label": name}
    )
    job = json.loads(body)["id"]
    received = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})
    shown = "agent<U+202E>gol.lnsj<U+202C><U+200B>.jsonl"
    paths = [event["path"] for kind, event in received if kind == "progress" and "path" in event]
    assert paths and all(path == shown for path in paths)
    kind, entry = received[-1]
    assert kind == "done" and entry["label"] == shown


def test_local_path_analysis(app):
    _, body = request(
        app,
        "POST",
        "/api/analyses",
        {"source": "path", "path": str(FIXTURES / "authlog" / "auth.log")},
    )
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][1]
    assert entry["kind"] == "path" and entry["events"] == 29


def test_the_app_says_what_its_cards_leave_out(app, tmp_path):
    """The app writes no report.json and has no --all-alerts: its pages list every source
    of a flooded rule, and say how to see every alert, outside the app."""
    folder = tmp_path / "flooded"
    folder.mkdir()
    (folder / "auth.log").write_text(flood_logs.lost_in_the_middle(), encoding="utf-8")
    _, body = request(app, "POST", "/api/analyses", {"source": "path", "path": str(folder)})
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][1]
    assert entry["alerts"] == 62
    html = (app.reports_dir / entry["id"] / "report.html").read_text(encoding="utf-8")
    assert f"<code>src_ip = {flood_logs.ATTACKER}</code>" in html
    assert "The app has no way to show every alert of these rules" in html
    assert "<code>vigie analyze LOGS --all-alerts</code>" in html
    alerts = html.split('id="alerts"')[1].split('id="timeline"')[0]
    assert "written next to this page" not in alerts and "No JSON report was" not in alerts
    # The live page of the app's Watch tab says the same.
    log = tmp_path / "followed" / "auth.log"
    log.parent.mkdir()
    log.write_text("", encoding="utf-8")
    session = ui.WatchSession(app, [log], "followed")
    with log.open("a", encoding="utf-8") as handle:
        handle.write(flood_logs.lost_in_the_middle())
    assert len(session.watcher.step()) == 62
    session.watcher.write_report(live=False)
    live = session.report_path.read_text(encoding="utf-8")
    assert "The app has no way to show every alert of these rules" in live
    assert f"<code>src_ip = {flood_logs.ATTACKER}</code>" in live


def test_watch_streams_alerts(app, tmp_path):
    log = tmp_path / "agent.jsonl"
    shutil.copy(FIXTURES / "agentlog" / "agent_benign.jsonl", log)
    response, body = request(app, "POST", "/api/watches", {"path": str(tmp_path)})
    assert response.status == 201, body
    watch = json.loads(body)
    assert watch["files"] == [str(log)]

    # Append only once the watch has read the log (its first status): no sleep to guess
    # how long that takes on a busy machine.
    stream = EventStream(app, f"/api/watches/{watch['id']}/events")
    try:
        before = stream.until({"status"})
        with log.open("a", encoding="utf-8") as handle:
            handle.write((FIXTURES / "agentlog" / "agent_jailbreak.jsonl").read_text("utf-8"))
        received = stream.until({"alert"})
    finally:
        stream.close()
    assert [kind for kind, _ in before][-1:] == ["status"]
    assert all(kind != "alert" for kind, _ in before)
    alert = received[-1][1]
    assert alert["title"] == "LLM Jailbreak Attempt" and alert["techniques"] == ["AML.T0054"]
    response, _ = request(
        app, "GET", f"/watches/{watch['id']}/report.html", token=None, cookie=SESSION
    )
    assert response.status == 200
    # The live report reloads itself from a sandboxed tab the cookie does not follow: its
    # address, with the watch's 96 random bits, is enough. No other address is.
    live = f"/watches/{watch['id']}/report.html?theme=dark"
    response, _ = request(app, "GET", live, token=None)
    assert response.status == 200
    assert "sandbox allow-scripts" in response.getheader("Content-Security-Policy")
    assert request(app, "GET", "/watches/" + "0" * 24 + "/report.html", token=None)[0].status == 403
    assert request(app, "GET", f"/api/watches/{watch['id']}/events", token=None)[0].status == 403
    _, body = request(app, "POST", f"/api/watches/{watch['id']}/pause", {"paused": True})
    assert json.loads(body) == {"paused": True}
    request(app, "POST", f"/api/watches/{watch['id']}/stop", {})
    assert events(app, f"/api/watches/{watch['id']}/events", until={"stopped"})[-1][0] == "stopped"


def test_watch_needs_a_followable_log(app, tmp_path):
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    response, body = request(app, "POST", "/api/watches", {"path": str(tmp_path)})
    assert response.status == 400 and "no log Vigie can follow" in json.loads(body)["error"]


# --- Lifetime ---------------------------------------------------------------------------


def test_stops_when_no_page_checks_in(tmp_path):
    app = App(reports_dir=tmp_path, idle_timeout=0.05)
    assert not app.idle()
    time.sleep(0.1)
    assert app.idle()
    app.touch()
    assert not app.idle()
    app.close()


def test_uploads_are_deleted_on_exit(tmp_path):
    app = App(reports_dir=tmp_path)
    upload = app.uploads.new()
    target = app.uploads.add_file(upload, "auth.log")
    target.write_text("x", encoding="utf-8")
    app.close()
    assert not app.temp_root.exists()


def test_serve_stops_when_idle(monkeypatch, tmp_path):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(ui.time, "sleep", lambda seconds: None)
    said = []
    assert ui.serve(port=0, open_browser=False, say=said.append, idle_timeout=0) == 0
    assert said[0].startswith("Vigie is running at http://127.0.0.1:")
    assert said[-1] == "Vigie stopped."


def test_binding_needs_no_name_lookup(monkeypatch, tmp_path):
    # A reverse DNS lookup of 127.0.0.1 can take half a minute on some networks.
    def no_lookup(*_args):
        raise AssertionError("the server looked up a host name")

    monkeypatch.setattr(socket, "getfqdn", no_lookup)
    app = App(reports_dir=tmp_path)
    server = make_server(app, 0)
    try:
        assert server.server_name == "127.0.0.1"
        assert server.server_port == app.port > 0
    finally:
        server.server_close()
        app.close()


def test_serve_does_not_wait_for_the_browser(monkeypatch, tmp_path):
    monkeypatch.setenv("VIGIE_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(ui.time, "sleep", lambda seconds: None)
    called, release, opened = threading.Event(), threading.Event(), []

    def slow_browser(url):
        opened.append(url)
        called.set()
        release.wait(10)

    class SlowBrowserApp(ui.App):
        def __init__(self, **kwargs):
            super().__init__(opener=slow_browser, **kwargs)

    monkeypatch.setattr(ui, "App", SlowBrowserApp)
    run = threading.Thread(
        target=ui.serve, kwargs={"port": 0, "say": lambda _text: None, "idle_timeout": 0}
    )
    run.start()
    try:
        run.join(5)
        assert not run.is_alive()  # the app served and stopped while the browser was starting
        assert called.wait(5)
        assert opened[0].startswith("http:" if sys.platform == "linux" else "file:")
    finally:
        release.set()


def test_recent_keeps_the_latest(tmp_path, monkeypatch):
    monkeypatch.setattr(ui, "RECENT_LIMIT", 2)
    recent = Recent(tmp_path)
    for n in range(3):
        report_id = f"20261029-10000{n}-abcdef"
        (tmp_path / report_id).mkdir()
        recent.add({"id": report_id})
    assert [e["id"] for e in recent.load()] == ["20261029-100002-abcdef", "20261029-100001-abcdef"]
    assert not (tmp_path / "20261029-100000-abcdef").exists()
    (tmp_path / "recent.json").write_text("not json", encoding="utf-8")
    assert recent.load() == []


def test_names_kept_by_earlier_versions_reach_the_page_with_every_character_visible(app):
    """Earlier versions wrote the name of the logs to recent.json as it came."""
    entry = {"id": "20261029-100000-abcdef", "label": "auth\u202egol.log\x1b[2J\nnext"}
    app.reports_dir.mkdir(parents=True, exist_ok=True)
    (app.reports_dir / "recent.json").write_text(json.dumps([entry]), encoding="utf-8")
    _, body = request(app, "GET", "/api/state")
    (shown,) = json.loads(body)["recent"]
    assert shown["label"] == "auth<U+202E>gol.log\\x1b[2J\\x0anext"


def test_a_question_about_an_alert_is_answered_from_what_the_app_kept(app, monkeypatch):
    _, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    entry = events(app, f"/api/analyses/{json.loads(body)['id']}/events", until={"done"})[-1][1]
    facts = json.loads((app.reports_dir / entry["id"] / "agent.json").read_text())
    anchor, alert = next(iter(facts.items()))
    assert alert["techniques"] and alert["events"]
    asked = []

    def fake(question, **kwargs):
        asked.append((question, kwargs))
        text, citations = ui.agent.verify("Apply AML.M0024, not AML.T9999.", kwargs["atlas"])
        return ui.agent.Answer(text, "local", "stub-model", citations)

    monkeypatch.setattr(ui.agent, "ask", fake)
    url = f"/api/reports/{entry['id']}/ask"
    sent = {"alert": anchor, "question": "How do I fix it?", "provider": "anthropic"}
    response, body = request(app, "POST", url, sent)
    reply = json.loads(body)
    assert response.status == 200 and reply["model"] == "stub-model"
    assert "AML.T9999 [unverified" in reply["text"]
    assert [(c["id"], c["known"]) for c in reply["citations"]] == [
        ("AML.M0024", True),
        ("AML.T9999", False),
    ]
    kwargs = asked[0][1]
    assert kwargs["alert"].events == tuple(alert["events"])
    assert [c.technique.id for c in kwargs["contexts"]] == alert["techniques"]
    assert "provider" not in kwargs  # the page does not choose where the events go

    for bad, status in (
        ({"alert": anchor, "question": ""}, 400),
        ({"alert": anchor, "question": "x" * 1001}, 400),
        ({"alert": "a-000000000000", "question": "why?"}, 404),
        ({"alert": ["x"], "question": "why?"}, 404),
    ):
        assert request(app, "POST", url, bad)[0].status == status, bad
    assert request(app, "POST", url, sent, token=None, cookie=SESSION)[0].status == 403

    def failing(question, **kwargs):
        raise ui.agent.AgentError("no local model answers")

    monkeypatch.setattr(ui.agent, "ask", failing)
    response, body = request(app, "POST", url, sent)
    assert response.status == 502 and json.loads(body)["error"] == "no local model answers"


def test_questions_are_few_at_a_time_and_failures_stay_quiet(app, monkeypatch):
    _, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    entry = events(app, f"/api/analyses/{json.loads(body)['id']}/events", until={"done"})[-1][1]
    facts_file = app.reports_dir / entry["id"] / "agent.json"
    sent = {"alert": next(iter(json.loads(facts_file.read_text()))), "question": "why?"}
    url = f"/api/reports/{entry['id']}/ask"

    def broken(question, **kwargs):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(ui.agent, "ask", broken)
    response, body = request(app, "POST", url, sent)
    assert response.status == 502 and "secret detail" not in body.decode()
    monkeypatch.setattr(ui, "ASKING", threading.BoundedSemaphore(1))
    assert ui.ASKING.acquire(blocking=False)
    assert request(app, "POST", url, sent)[0].status == 429
    ui.ASKING.release()
    facts_file.unlink()
    response, body = request(app, "POST", url, sent)
    assert response.status == 404 and "analyze again" in json.loads(body)["error"]


# --- Language, guided tour and the page's texts ------------------------------------------


def test_settings_start_empty_and_are_kept(app):
    response, body = request(app, "GET", "/api/settings")
    assert response.status == 200
    assert json.loads(body) == {"lang": None, "sources": "en", "tour_seen": False}
    response, body = request(
        app, "PUT", "/api/settings", {"lang": "fr", "sources": "fr", "tour_seen": True}
    )
    assert response.status == 200
    assert json.loads(body) == {"lang": "fr", "sources": "fr", "tour_seen": True}
    _, body = request(app, "GET", "/api/settings")
    assert json.loads(body)["lang"] == "fr"


@pytest.mark.parametrize(
    "change",
    [{"lang": "de"}, {"lang": 3}, {"sources": "es"}, {"tour_seen": "yes"}],
)
def test_settings_are_checked(app, change):
    response, body = request(app, "PUT", "/api/settings", change)
    assert response.status == 400
    assert json.loads(body)["error"]


def test_settings_need_the_header(app):
    response, _ = request(app, "PUT", "/api/settings", {"lang": "fr"}, token=None, cookie=TOKEN)
    assert response.status == 403


def test_the_page_speaks_the_browser_language_until_one_is_chosen(app):
    _, body = request(app, "GET", "/", headers={"Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8"})
    assert b'<html lang="fr"' in body
    assert "Déposez ici des fichiers de journaux ou un dossier".encode() in body
    _, body = request(app, "GET", "/", headers={"Accept-Language": "de-DE,es;q=0.5"})
    assert b'<html lang="en"' in body
    request(app, "PUT", "/api/settings", {"lang": "en"})
    _, body = request(app, "GET", "/", headers={"Accept-Language": "fr-FR"})
    assert b'<html lang="en"' in body


def test_the_page_offers_the_tour_until_it_was_seen(app):
    _, body = request(app, "GET", "/")
    catalog = json.loads(body.split(b'id="vigie-i18n">', 1)[1].split(b"</script>", 1)[0])
    assert catalog["tour_seen"] is False
    assert catalog["fr"]["tour.welcome.start"] == "Voir la visite"
    assert b'id="welcome"' in body and b'id="tour-start"' in body
    request(app, "PUT", "/api/settings", {"tour_seen": True})
    _, body = request(app, "GET", "/")
    catalog = json.loads(body.split(b'id="vigie-i18n">', 1)[1].split(b"</script>", 1)[0])
    assert catalog["tour_seen"] is True


def test_errors_name_their_text(app, tmp_path):
    missing = str(tmp_path / "no")
    response, body = request(app, "POST", "/api/analyses", {"source": "path", "path": missing})
    data = json.loads(body)
    assert response.status == 400
    assert data["code"] == "app.err.nothing_at" and data["args"] == {"path": missing}
    response, body = request(app, "POST", "/api/analyses", {"source": "path", "path": " "})
    assert json.loads(body)["code"] == "app.err.type_path"
    response, body = request(app, "GET", "/reports/20260101-000000-abcdef/report.html")
    assert response.status == 404
    response, body = request(app, "POST", "/api/analyses", {"source": "sample", "sector": "moon"})
    assert response.status == 400 and "unknown example" in json.loads(body)["error"]


def test_reports_and_watches_follow_the_page_language_and_the_pack(app, tmp_path):
    from vigie.packs import load_pack

    folder = tmp_path / "pack"
    folder.mkdir()
    (folder / "vigie-pack.json").write_text(
        '{"pack_format": 1, "id": "example", "name": "Example Corp", "theme": {"logo": "logo.svg"}}'
    )
    (folder / "logo.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><rect width="9"/></svg>'
    )
    app.pack = load_pack(folder)
    french = {"Accept-Language": "fr-FR,fr;q=0.9"}
    # An analysis started from a French page is written in French, with the pack.
    response, body = request(app, "POST", "/api/analyses", {"source": "sample"}, headers=french)
    assert response.status == 201
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][1]
    html = (app.reports_dir / entry["id"] / "report.html").read_text(encoding="utf-8")
    assert '<html lang="fr"' in html and 'alt="Example Corp"' in html
    # So is its assessment page.
    response, page = request(app, "GET", f"/reports/{entry['id']}/assessment.html", headers=french)
    assert response.status == 200
    assert b'<html lang="fr"' in page and b'alt="Example Corp"' in page
    # And the live report of a watch.
    log = tmp_path / "logs" / "agent.jsonl"
    log.parent.mkdir()
    shutil.copy(FIXTURES / "agentlog" / "agent_benign.jsonl", log)
    response, body = request(app, "POST", "/api/watches", {"path": str(log.parent)}, headers=french)
    assert response.status == 201, body
    watch = app.watches[json.loads(body)["id"]]
    assert watch.watcher.lang == "fr" and watch.watcher.pack is app.pack
    request(app, "POST", f"/api/watches/{watch.id}/stop", {})


def test_an_example_this_version_does_not_know_falls_back_to_the_generic_one(app):
    response, body = request(app, "POST", "/api/analyses", {"source": "sample"})
    job = json.loads(body)["id"]
    entry = events(app, f"/api/analyses/{job}/events", until={"done", "failed"})[-1][1]
    # As kept by another version of Vigie.
    kept = json.loads(app.recent.file.read_text(encoding="utf-8"))
    for item in kept:
        if item["id"] == entry["id"]:
            item["demo"] = "submarine"
    app.recent.file.write_text(json.dumps(kept), encoding="utf-8")
    response, page = request(app, "GET", f"/reports/{entry['id']}/assessment.html")
    assert response.status == 200
    assert b"Sample organization (demo)" in page
