"""Whether a newer Vigie is out: GitHub's latest release, asked at most once a day by the app.

Only the Vigie app (``vigie ui``) asks, when its page opens; the ``vigie`` commands never
do. The request is a plain GET of the public releases API: nothing about this computer or
its logs is sent, and nothing is downloaded or installed. Only the version number is read
from the answer, and only when it is plain digits and dots: the release page the app links
to is built from it, on github.com.

It is turned off from the app (the "Check for new versions" box, kept as ``check_updates``
in ``config.json``) or, for every user of a machine, with the ``VIGIE_NO_UPDATE_CHECK``
environment variable set to anything but ``0`` (networks that block GitHub, managed fleets).
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from vigie import __version__
from vigie.userdirs import load_config, save_config

LATEST = "https://api.github.com/repos/Bouliw/vigie/releases/latest"
RELEASES = "https://github.com/Bouliw/vigie/releases"
ENV_OFF = "VIGIE_NO_UPDATE_CHECK"
INTERVAL = 86_400.0  # seconds between two questions to GitHub
TIMEOUT = 8.0
MAX_ANSWER = 512 * 1024  # the answer is a few kilobytes; anything larger is not read
_VERSION = re.compile(r"v?([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})")
# Every macOS has this bundle of the system's root certificates. The standalone app falls
# back on it when the OpenSSL it carries finds none where it was built to look.
MACOS_CERTS = Path("/etc/ssl/cert.pem")


def version_from_tag(tag: object) -> str | None:
    """``"0.8.0"`` from ``"v0.8.0"`` or ``"0.8.0"``; None for anything else."""
    if not isinstance(tag, str):
        return None
    match = _VERSION.fullmatch(tag)
    return match.group(1) if match else None


def version_from_release(data: bytes) -> str | None:
    """The version of the release GitHub answered with, or None if it is not a published one."""
    try:
        release = json.loads(data)
    except ValueError:
        return None
    if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
        return None
    return version_from_tag(release.get("tag_name"))


def is_newer(version: str, current: str) -> bool:
    """Whether ``version`` comes after ``current``, number by number (0.10 after 0.9)."""

    def numbers(text: str) -> list[int]:
        return [int(part) if part.isascii() and part.isdigit() else 0 for part in text.split(".")]

    new, old = numbers(version), numbers(current)
    width = max(len(new), len(old))
    return new + [0] * (width - len(new)) > old + [0] * (width - len(old))


def release_page(version: str) -> str:
    """The page of a release, built here from its number (which must be a plain version)."""
    checked = version_from_tag(version)
    if checked is None:
        raise ValueError(f"not a version number: {version!r}")
    return f"{RELEASES}/tag/v{checked}"


def managed_off(environ: Mapping[str, str] | None = None) -> bool:
    """Whether the machine turned the check off for everyone (``VIGIE_NO_UPDATE_CHECK``)."""
    value = (os.environ if environ is None else environ).get(ENV_OFF, "")
    return value.strip() not in ("", "0")


def ssl_context() -> ssl.SSLContext:
    """Certificates checked as usual; on macOS, the system's bundle when Python found none."""
    context = ssl.create_default_context()
    if sys.platform == "darwin" and not context.get_ca_certs() and MACOS_CERTS.is_file():
        context.load_verify_locations(cafile=str(MACOS_CERTS))
    return context


def fetch_latest(timeout: float = TIMEOUT) -> str | None:
    """The latest published version on GitHub, or None when it cannot be known now."""
    request = urllib.request.Request(
        LATEST,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"Vigie/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl_context()) as answer:
            if answer.status != 200:
                return None
            data = answer.read(MAX_ANSWER + 1)
    except (OSError, ValueError, http.client.HTTPException):
        return None  # offline, blocked, slow, or not GitHub's answer: the next look tries again
    if len(data) > MAX_ANSWER:
        return None
    return version_from_release(data)


class UpdateCheck:
    """What the app shows about new versions. Safe to call from several request threads."""

    def __init__(
        self,
        *,
        fetch: Callable[[], str | None] = fetch_latest,
        now: Callable[[], float] = time.time,
        current: str = __version__,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.fetch = fetch
        self.now = now
        self.current = current
        self.environ = environ
        self._lock = threading.Lock()

    def managed(self) -> bool:
        return managed_off(self.environ)

    def enabled(self) -> bool:
        return not self.managed() and load_config().get("check_updates", True) is not False

    def set_enabled(self, on: bool) -> None:
        if not self.managed():
            save_config({"check_updates": bool(on)})

    def newer(self) -> str | None:
        """The newer version, from the answer kept for a day or from a new question."""
        with self._lock:  # one question at a time: the other requests wait for its answer
            config = load_config()
            latest = version_from_tag(config.get("update_latest"))
            checked = config.get("update_checked")
            elapsed = self.now() - checked if isinstance(checked, (int, float)) else None
            if elapsed is None or not 0 <= elapsed < INTERVAL:
                answer = self.fetch()
                if answer is not None:
                    latest = answer
                    # A settings folder that cannot be written: ask again next time.
                    with contextlib.suppress(OSError):
                        save_config({"update_checked": self.now(), "update_latest": answer})
        return latest if latest and is_newer(latest, self.current) else None

    def state(self) -> dict[str, Any]:
        """For the app: whether the check is on, whether the user can change it, what is new."""
        on = self.enabled()
        newer = self.newer() if on else None
        return {
            "enabled": on,
            "managed": self.managed(),
            "current": self.current,
            "available": {"version": newer, "page": release_page(newer)} if newer else None,
        }
