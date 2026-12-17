"""Bounded readers and safe writers for files that come from someone else.

Logs are written by whoever is being investigated, and questionnaires come from
third parties: Vigie reads both without trusting their size or their shape.
Every reader here stops at a stated limit with a :class:`LimitError` (a
``ValueError`` whose message is meant for the user), and never evaluates what it
reads:

* ZIP archives (Excel workbooks, zipped log exports): the number of entries is
  read from the end of the archive before :mod:`zipfile` builds its index, and
  each member is checked for its declared size and compression ratio, then read
  in chunks against the same limit;
* XML (the parts of a workbook): parsed as a stream with the standard library, a
  ``DOCTYPE`` (and with it any entity declaration) is refused before anything is
  expanded, the nesting depth is bounded, and only the records asked for (rows,
  shared strings) are built, one at a time;
* CSV and JSON: bounded field size, row count, width, nesting depth;
* log lines: a line longer than the limit is skipped, read away without being
  kept, and counted, so one hostile line costs neither memory nor the rest of
  the file.

On the way out, :func:`csv_text` writes CSV that a spreadsheet opens without
running anything: a cell that starts like a formula gets a leading single quote.
And :func:`visible` shows text from someone else as it is: control characters and
invisible or reordering characters become visible marks, never terminal escape
sequences or reversed text. :func:`write_text` writes a report or any other output
(:func:`open_private` as a stream, while it is rendered) through a new private file
renamed over the old one, so that a symbolic link planted in an output folder is
replaced, never followed (:func:`write_public` the same way, for the files of a
static site a web server reads); :func:`private_dir` makes the folders outputs go to, readable
by the user only, and refuses one that someone else could change or replace, as a
folder on its way that others may write to.
"""

from __future__ import annotations

import codecs
import contextlib
import csv
import errno
import io
import json
import os
import re
import secrets
import stat
import threading
import zipfile
import zlib
from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, BinaryIO
from xml.etree import ElementTree


class LimitError(ValueError):
    """An input goes past a limit, or is damaged: the message says which, for the user."""


class DamagedError(LimitError):
    """An input is not what it claims to be: cut short, corrupted, not well formed."""


def size_text(count: int) -> str:
    """``8 MiB``, ``64 KiB`` or ``512 bytes``."""
    for unit, size in (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)):
        if count >= size and count % size == 0:
            return f"{count // size} {unit}"
    return f"{count:,} bytes"


# --- CSV written by Vigie ---------------------------------------------------------------

# A spreadsheet runs a cell that starts with one of these as a formula (=, +, - and @, and
# tab or carriage return, which some of them skip before looking). The full-width forms are
# turned into their ASCII ones by some input methods.
FORMULA_START = frozenset("=+-@\t\r\uff1d\uff0b\uff0d\uff20")


def formula_like(text: str) -> bool:
    """Whether a spreadsheet could read ``text`` as a formula (leading spaces skipped)."""
    if not text:
        return False
    if text[0] in FORMULA_START:
        return True
    stripped = text.lstrip(" \t\r\n\u00a0")
    return bool(stripped) and stripped[0] in FORMULA_START


def safe_csv_cell(value: object) -> str:
    """A cell as Vigie writes it to CSV: a formula-like value gets a leading ``'``, and so
    does one that already starts with apostrophes before a formula, so that it reads back."""
    text = "" if value is None else str(value)
    return "'" + text if formula_like(text.lstrip("'")) else text


def restore_csv_cell(text: str) -> str:
    """The value :func:`safe_csv_cell` wrote: a CSV written by Vigie reads back unchanged."""
    if len(text) > 1 and text[0] == "'" and formula_like(text[1:].lstrip("'")):
        return text[1:]
    return text


_QUOTED = frozenset('",;\t\r\n')


def csv_text(rows: Iterable[Iterable[object]]) -> str:
    """CSV of ``rows``, comma-separated, every cell neutralized (:func:`safe_csv_cell`).

    A cell holding a comma, a quote, a line break, and also a semicolon or a tab, is
    quoted: a value such as ``a;=HYPERLINK(...)`` stays in one cell when a spreadsheet
    splits lines on semicolons, as it does in many locales.
    """
    lines = []
    for row in rows:
        cells = []
        for value in row:
            text = safe_csv_cell(value)
            if _QUOTED.intersection(text):
                text = '"' + text.replace('"', '""') + '"'
            cells.append(text)
        lines.append(",".join(cells) + "\n")
    return "".join(lines)


# --- Text shown to people ---------------------------------------------------------------

# Control characters, but for tab, line feed and carriage return: C0, DEL and C1. Written
# to a terminal, ESC (\x1b) and CSI (\x9b) start escape sequences that move the cursor,
# erase lines, retitle the window, make links or write the clipboard (OSC 52).
_CONTROLS = "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
# Characters that do not show, or that reorder the text around them, as the body of a
# regular expression class: the soft hyphen, the combining grapheme joiner, the Arabic
# letter mark, the Hangul fillers, the Khmer inherent vowels, the Mongolian variation
# selectors and vowel separator, zero-width characters and the left-to-right and
# right-to-left marks, the line and paragraph separators, the bidirectional embeddings,
# overrides and isolates, word joiners and invisible operators, deprecated format
# characters, variation selectors, the byte order mark, interlinear annotations, the
# shorthand format controls, musical formatting characters, and the whole plane-14 block
# of Unicode tags ("ASCII smuggling"), variation selectors of ideographs and the code
# points reserved around them, which no font draws. atlas/agent.py marks the same ones in
# what a model reads.
HIDDEN = (
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufffb\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0000-\U000e0fff"
)
_NOT_SHOWN = re.compile(f"[{_CONTROLS}{HIDDEN}]")
_NOT_SHOWN_ON_ONE_LINE = re.compile(f"[\n\r{_CONTROLS}{HIDDEN}]")
# A variation selector picks how the character before it is drawn: U+FE0F after an emoji
# shows it in color, U+FE0E as text. One of these two on a character is shown as it is,
# which leaves a hidden channel of one bit per character at most. A run of selectors, one
# with no character to draw, and every other selector (U+FE00 to U+FE0D, and those of
# ideographs from U+E0100, which can carry half a byte or a byte each) are marked.
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_KEPT_SELECTORS = "\ufe0e\ufe0f"


def visible(value: object, *, one_line: bool = False) -> str:
    """``value`` as text whose every character shows and none of which acts.

    A control character becomes ``\\x1b``, an invisible or reordering one ``<U+202E>``:
    the reader sees that something was there, and what, rather than a terminal running
    it or a page reversing the text around it. With ``one_line``, line feeds and carriage
    returns are shown too, so the text cannot pass for a line of its own. One U+FE0F or
    U+FE0E on a character, which draws it as an emoji or as text, is kept.
    """
    pattern = _NOT_SHOWN_ON_ONE_LINE if one_line else _NOT_SHOWN
    return pattern.sub(lambda match: _mark(match, pattern), str(value))


def _mark(match: re.Match[str], pattern: re.Pattern[str]) -> str:
    char, text, start = match.group(0), match.string, match.start()
    if char in _KEPT_SELECTORS and start and not _SELECTORS.match(text, start + 1):
        before = text[start - 1]
        if not before.isspace() and not pattern.match(before):
            return char  # one selector on a character: an emoji in color, or as text
    code = ord(char)
    return f"\\x{code:02x}" if code < 0xA0 else f"<U+{code:04X}>"  # controls end at U+009F


# --- Files written by Vigie -------------------------------------------------------------


class UnsafeFolder(OSError):
    """A folder Vigie would write to that someone else could change: the message says why."""


def private_dir(path: Path, *, tighten: bool = False) -> Path:
    """``path``, made if missing, with the folders it needs, readable by the user only.

    Each folder Vigie makes gets mode 0700, whatever the umask: on a shared machine
    with 0755 home folders, other users cannot list or read reports, evidence or logs.
    The folders that exist, from ``/`` down, must be safe (:func:`check_folder`), and a
    folder the user chose (``-o .``) keeps its rights. ``tighten`` takes group and other
    rights away from an existing folder instead of refusing it for them: for Vigie's own
    data and settings folders, which earlier versions made 0755 or 0775.

    Folders are made one at a time with :func:`os.mkdir`, which fails on anything already
    there, and the way is checked again from ``/`` before each one: a folder or a link
    that appears in between is checked like one that was there, and the mode of a new
    folder is set through a descriptor opened without following a link. A link of the
    user's own is followed: a missing folder it points to is made where it points.
    On Windows, none of this: folders inherit the rights of the folder they are in.
    """
    if os.name == "nt":
        path.mkdir(parents=True, exist_ok=True)
        return path
    for _ in range(_MAX_TRIES):
        real, missing = _walk(path, others_may_write=tighten)
        if not missing:
            if tighten:
                _make_private(real)
            return path
        new = real / missing[0]
        try:
            os.mkdir(new, 0o700)
        except FileExistsError:  # made in between: by someone else, or by another thread
            continue
        _make_private(new)  # mkdir's mode goes through the umask; 0700 is meant
    raise UnsafeFolder(f"the folders on the way to {path} kept changing while Vigie made them")


def check_folder(folder: Path, *, others_may_write: bool = False, shared: bool = False) -> None:
    """Refuse, with :class:`UnsafeFolder`, a folder someone else could change or replace.

    Every folder on the way to ``folder`` that exists is looked at, from ``/`` down, as
    OpenSSH does for its keys: each must belong to root or to the user, and others must
    not be allowed to write to it (they could rename what is in it and put a folder of
    their own in its place), unless it has the sticky bit, as ``/tmp`` has, which keeps
    them from renaming or deleting what they did not write. ``folder`` itself, when it
    exists, must be a folder of the user's own and, unless ``others_may_write``, not
    writable by others either. A symbolic link on the way, ``folder`` included, is
    followed when it belongs to the user or to root, and where it points is checked the
    same way; a link of anyone else is refused (made in a shared folder, it would send
    Vigie's files elsewhere). Linux distributions give each user a group of their own,
    with a umask of 002: a folder writable by that group only is the user's alone
    (:func:`_own_group`). With ``shared``, ``folder`` itself may belong to another user and
    others may write to it, as the document root of a web server does (``www-data``,
    2775): for files that hold nothing private, each written as a new file renamed into
    place, so that a link planted there is replaced and never followed; the folders on the
    way to it are checked all the same. Nothing is checked on Windows, where a folder
    inherits the rights of the one it is in.
    """
    if os.name != "nt":
        _walk(folder, others_may_write=others_may_write, shared=shared)


def public_dir(path: Path) -> Path:
    """``path``, made if missing with the folders it needs, for files everyone may read.

    The folders Vigie makes get mode 0755, whatever the umask, so that a web server that
    reads as a user of its own can open them; each is made in a folder checked as by
    :func:`check_folder` (never in one others can write to), and ``path`` itself, when it
    exists, may be shared (``shared``). On Windows, folders inherit their rights.
    """
    if os.name == "nt":
        path.mkdir(parents=True, exist_ok=True)
        return path
    for _ in range(_MAX_TRIES):
        real, missing = _walk(path, others_may_write=False, shared=True)
        if not missing:
            return path
        new = real / missing[0]
        try:
            os.mkdir(new, 0o700)
        except FileExistsError:  # made in between: by someone else, or by another thread
            continue
        _set_mode(new, 0o755)
    raise UnsafeFolder(f"the folders on the way to {path} kept changing while Vigie made them")


_MAX_LINKS = 40  # links followed on the way to a folder, as many as Linux follows
_MAX_TRIES = 100  # folders private_dir makes, each after a fresh walk


def _walk(path: Path, *, others_may_write: bool, shared: bool = False) -> tuple[Path, list[str]]:
    """Check the way to ``path`` one name at a time, as the system follows it.

    Returns the real path of the last folder that exists and the names still to make in
    it, or raises :class:`UnsafeFolder` at the first folder or link someone else could
    change. ``..`` is taken where the system takes it: after a link, from its target.
    """
    names = list(reversed(Path(os.path.join(os.getcwd(), path)).parts[1:]))
    real = Path("/")
    _check_above(real, os.lstat(real), path)
    links = 0
    while names:
        name = names.pop()
        if name in ("", "."):
            continue
        if name == "..":
            real = real.parent
            continue
        here = real / name
        try:
            info = os.lstat(here)
        except FileNotFoundError:
            return real, [name, *reversed(names)]
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in (0, os.geteuid()):
                raise UnsafeFolder(
                    f"{here} is a symbolic link of another user, who could make it point "
                    "elsewhere: Vigie follows only links of its own user or of root"
                )
            links += 1
            if links > _MAX_LINKS:
                raise UnsafeFolder(f"too many symbolic links on the way to {path}")
            target = Path(os.readlink(here))
            if target.is_absolute():
                real = Path("/")
                names.extend(reversed(target.parts[1:]))
            else:
                names.extend(reversed(target.parts))
            continue
        if not stat.S_ISDIR(info.st_mode):  # what the system would say, writing there
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(here))
        if any(rest not in ("", ".") for rest in names):
            _check_above(here, info, path)
        real = here
    _check_own(real, os.lstat(real), others_may_write=others_may_write, shared=shared)
    return real, []


def _check_above(folder: Path, info: os.stat_result, path: Path) -> None:
    """Refuse a folder on the way to ``path`` that someone else could change."""
    if info.st_uid not in (0, os.geteuid()):
        raise UnsafeFolder(
            f"{path} is inside {folder}, which belongs to another user: they could put a "
            "folder of their own in its place and change what Vigie writes there"
        )
    if _others_may_write(folder, info):
        raise UnsafeFolder(
            f"{path} is inside {folder}, which other users can write to: they could put a "
            "folder of their own in its place and change what Vigie writes there"
        )


def _check_own(
    folder: Path, info: os.stat_result, *, others_may_write: bool, shared: bool = False
) -> None:
    """Refuse a folder Vigie writes to that is not the user's alone (unless ``shared``)."""
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafeFolder(f"{folder} is not a folder")
    if shared:
        return
    if info.st_uid != os.geteuid():
        raise UnsafeFolder(
            f"{folder} belongs to another user, who could change what Vigie writes there"
        )
    if not others_may_write and _others_may_write(folder, info):
        raise UnsafeFolder(f"other users can write to {folder} and change what Vigie writes there")


def _others_may_write(folder: Path, info: os.stat_result) -> bool:
    """Whether users other than the owner of a folder may rename what is in it.

    Never with the sticky bit. Group write counts unless the group is the user's own; with
    an extended ACL on Linux, the group bits of the mode are the most that any named user
    or group gets, so there group write always counts. The ACLs of macOS do not show in
    the mode, and are not seen.
    """
    mode = info.st_mode
    if mode & stat.S_ISVTX:
        return False
    if mode & stat.S_IWOTH:
        return True
    return bool(mode & stat.S_IWGRP) and (_extended_acl(folder) or not _own_group(info))


# Errors that mean a folder has no ACL: no such attribute, or no attributes at all.
_NO_ACL = {
    getattr(errno, name)
    for name in ("ENODATA", "ENOATTR", "ENOTSUP", "EOPNOTSUPP", "ENOSYS")
    if hasattr(errno, name)
}


def _extended_acl(folder: Path) -> bool:
    """Whether a folder has a POSIX ACL beyond its mode, which Linux keeps as an attribute
    only then. One that cannot be read is taken as there."""
    if not hasattr(os, "getxattr"):
        return False
    try:
        os.getxattr(folder, "system.posix_acl_access", follow_symlinks=False)
    except OSError as exc:
        return exc.errno not in _NO_ACL
    return True


def _own_group(info: os.stat_result) -> bool:
    """Whether the group of a folder is the user's own: of the user's name, no one else in
    it, and no other account that has it as its primary group (``/etc/group`` does not
    list those among its members)."""
    import grp
    import pwd

    uid = os.geteuid()
    try:
        user = pwd.getpwuid(uid).pw_name
        group = grp.getgrgid(info.st_gid)
    except KeyError:  # a number with no name
        return False
    if group.gr_name != user or not set(group.gr_mem) <= {user}:
        return False
    return not any(entry.pw_gid == info.st_gid and entry.pw_uid != uid for entry in pwd.getpwall())


def _make_private(folder: Path) -> None:
    """Mode 0700 for a folder of the user, set without following a link put in its place."""
    _set_mode(folder, 0o700)


def _set_mode(folder: Path, mode: int) -> None:
    """``mode`` for a folder of the user, set without following a link put in its place."""
    if os.name == "nt":
        return
    handle = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(handle)
        if info.st_uid != os.geteuid():  # replaced in between by a folder of someone else
            raise UnsafeFolder(f"{folder} belongs to another user")
        if stat.S_IMODE(info.st_mode) != mode:
            os.fchmod(handle, mode)
    finally:
        os.close(handle)


# Flags of a new file only Vigie holds, as tempfile.mkstemp opens it: never through a link,
# not inherited by the programs Vigie starts, and with no line-end translation on Windows.
_NEW_FILE = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOINHERIT", 0)
    | getattr(os, "O_BINARY", 0)
)


def _new_file(path: Path) -> tuple[int, str]:
    """A new file of a random name next to ``path``, opened exclusively, mode 0600.

    Named from the folder as given, where tempfile.mkstemp would take ``..`` out of it by
    name: after a link the system takes ``..`` from where the link points, as the checks
    of :func:`check_folder` do.
    """
    for _ in range(100):
        name = os.path.join(path.parent, f".{path.name}.{secrets.token_hex(4)}.tmp")
        try:
            return os.open(name, _NEW_FILE, 0o600), name
        except FileExistsError:
            continue
    raise FileExistsError(errno.EEXIST, "no free name for a new file", str(path.parent))


@contextlib.contextmanager
def open_private(path: Path, *, errors: str = "strict") -> Iterator[IO[str]]:
    """A text stream in UTF-8 whose content takes the place of ``path`` once complete.

    The stream writes a new file with a random name in the same folder, opened
    exclusively and readable by its owner only (0600 outside Windows); when the block
    ends without error, the file takes the place of ``path`` with :func:`os.replace`.
    A ``path`` that is a symbolic link (planted in a shared output folder, pointing at
    ``~/.ssh/authorized_keys``) is replaced, its target untouched; a browser reloading
    the page never reads half a file; and a large report is written as it is rendered,
    never held as one string. On error the new file is removed and ``path`` is left
    as it was.
    """
    with _replacing(path, errors, None) as stream:
        yield stream


def write_text(path: Path, text: str, *, errors: str = "strict") -> None:
    """Write ``text`` to ``path`` through :func:`open_private`."""
    with open_private(path, errors=errors) as stream:
        stream.write(text)


PUBLIC_FILE = 0o644


def write_public(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` as :func:`write_text` does, a new file taking its place,
    but readable by everyone (0644, whatever the umask): for the files of a static site,
    which a web server reads as a user of its own, and which hold nothing private."""
    with _replacing(path, "strict", PUBLIC_FILE) as stream:
        stream.write(text)


@contextlib.contextmanager
def _replacing(path: Path, errors: str, mode: int | None) -> Iterator[IO[str]]:
    handle, name = _new_file(path)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", errors=errors) as stream:
            if mode is not None and os.name != "nt":
                os.fchmod(stream.fileno(), mode)
            yield stream
        os.replace(name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(name)
        raise


# --- Text and tables from someone else -------------------------------------------------

MAX_CSV_FIELD = 128 * 1024  # characters in one CSV field
MAX_TABLE_ROWS = 200_000  # rows of a CSV file or of a sheet, blank ones between data included
MAX_TABLE_COLUMNS = 16_384  # as many as Excel has (XFD)
_CSV_LOCK = threading.Lock()  # csv.field_size_limit is one setting for the whole process


def decode_text(data: bytes) -> str:
    """Text of a file in UTF-8 (with or without BOM), UTF-16 with BOM, or Windows-1252.

    A file that is not UTF-8 throughout is decoded line by line: UTF-8 where a line is,
    Windows-1252 elsewhere, so a few lines pasted from another program do not turn the
    accents of all the others into garbage. NUL characters are dropped.
    """
    if data.startswith(codecs.BOM_UTF8):
        text = data[len(codecs.BOM_UTF8) :].decode("utf-8", "replace")
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = data.decode("utf-16", "replace")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            parts = []
            for line in data.splitlines(keepends=True):
                try:
                    parts.append(line.decode("utf-8"))
                except UnicodeDecodeError:
                    parts.append(line.decode("cp1252", "replace"))
            text = "".join(parts)
    return text.replace("\x00", "")


def read_csv(
    text: str,
    dialect: Any = csv.excel,
    *,
    max_rows: int = MAX_TABLE_ROWS,
    max_columns: int = MAX_TABLE_COLUMNS,
    max_field: int = MAX_CSV_FIELD,
    restore: bool = True,
) -> list[list[str]]:
    """The rows of a CSV text, within limits; blank rows at the end are dropped.

    Blank rows between data rows are kept (as empty lists) so row numbers stay right.
    NUL characters are dropped. Cells written by :func:`csv_text` read back unchanged,
    unless ``restore`` is false: then every cell is as the file holds it.
    """
    rows: list[list[str]] = []
    blank = 0
    empty: list[str] = []
    with _CSV_LOCK:
        previous = csv.field_size_limit(max_field)
        try:
            reader = csv.reader(io.StringIO(text.replace("\x00", "")), dialect)
            try:
                for row in reader:
                    if len(row) > max_columns:
                        raise LimitError(
                            f"line {reader.line_num} has more than {max_columns:,} columns"
                        )
                    if not any(cell.strip() for cell in row):
                        blank += 1
                        continue
                    if len(rows) + blank >= max_rows:
                        raise LimitError(f"more than {max_rows:,} rows")
                    rows.extend([empty] * blank)
                    blank = 0
                    rows.append([restore_csv_cell(cell) for cell in row] if restore else row)
            except csv.Error as exc:
                if "field larger than field limit" in str(exc):
                    raise LimitError(
                        f"line {reader.line_num} has a field longer than {max_field:,} characters"
                    ) from exc
                raise LimitError(f"line {reader.line_num} is not valid CSV ({exc})") from exc
        finally:
            csv.field_size_limit(previous)
    return rows


MAX_JSON_DEPTH = 64
MAX_JSON_CONTAINERS = 500_000  # objects and arrays
MAX_JSON_ITEMS = 2_000_000  # roughly, the values in all arrays and objects


def load_json(text: str, *, max_chars: int, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """``json.loads`` within limits on size, nesting and number of values.

    A malformed text raises :class:`json.JSONDecodeError` as usual; a text past a limit
    raises :class:`LimitError` before it is parsed whenever that can be told by counting.
    """
    if len(text) > max_chars:
        raise LimitError(f"larger than {size_text(max_chars)}")
    # Counted in strings too, so these are upper bounds: cheap, and enough to refuse a
    # text that would turn into millions of Python objects.
    if text.count("{") + text.count("[") > MAX_JSON_CONTAINERS:
        raise LimitError(f"more than {MAX_JSON_CONTAINERS:,} objects and arrays")
    if text.count(",") > MAX_JSON_ITEMS:
        raise LimitError(f"more than {MAX_JSON_ITEMS:,} values")
    try:
        data = json.loads(text)
    except RecursionError as exc:
        raise LimitError(f"nested more than {max_depth} levels deep") from exc
    check_depth(data, max_depth)
    return data


def check_depth(data: Any, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Raise :class:`LimitError` if ``data`` nests lists and dicts deeper than ``max_depth``."""
    stack = [(data, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            children: Iterable[Any] = value.values()
        elif isinstance(value, list):
            children = value
        else:
            continue
        if depth > max_depth:
            raise LimitError(f"nested more than {max_depth} levels deep")
        stack.extend((child, depth + 1) for child in children)


# --- Lines of a log file ---------------------------------------------------------------

MAX_TEXT_LINE = 64 * 1024  # characters in a syslog line (rsyslog's default is 8 KiB)
MAX_JSON_LINE = 8 * 1024 * 1024  # characters in a JSON Lines record (an agent's whole context)


@dataclass
class Skipped:
    """Lines skipped for their length, counted to make one warning instead of one per line."""

    limit: int
    count: int = 0
    first: int = 0

    def add(self, lineno: int) -> None:
        self.count += 1
        self.first = self.first or lineno

    def warnings(self, name: str) -> list[str]:
        if not self.count:
            return []
        lines = "line" if self.count == 1 else "lines"
        return [
            f"{name}: {self.count:,} {lines} longer than {size_text(self.limit)} skipped "
            f"(first at line {self.first})"
        ]


def bounded_lines(handle: IO[str], skipped: Skipped) -> Iterator[tuple[int, str]]:
    """(line number, line) for each line of a text file, but those longer than the limit.

    A line too long is read away in pieces of the limit's size and never kept whole; it
    is counted in ``skipped``. Memory stays within the limit whatever the file holds.
    """
    limit = skipped.limit
    lineno = 0
    while True:
        line = handle.readline(limit + 1)
        if not line:
            return
        lineno += 1
        if len(line) > limit and not line.endswith("\n"):
            while True:
                rest = handle.readline(limit + 1)
                if not rest or rest.endswith("\n"):
                    break
            skipped.add(lineno)
            continue
        yield lineno, line


# --- ZIP archives ----------------------------------------------------------------------

MAX_RATIO = 200  # uncompressed size over compressed size, for a member over RATIO_FLOOR
RATIO_FLOOR = 1 << 20
_CD_ENTRY = 400  # bytes allowed per entry of the central directory (46 plus name and extras)
_CHUNK = 64 * 1024


_END = b"PK\x05\x06"  # end of central directory record: 22 bytes, then its comment
_END64_LOCATOR = b"PK\x06\x07"  # 20 bytes, right before the end record
_END64 = b"PK\x06\x06"  # ZIP64 end of central directory record: 56 bytes


def check_zip_directory(handle: BinaryIO, max_entries: int) -> None:
    """Refuse an archive with too many entries, before :mod:`zipfile` reads its index.

    The count and the size of the central directory come from the end-of-archive record
    and its ZIP64 form. :mod:`zipfile` takes the record that ends the file when there is
    one, else the last one it finds; then a ZIP64 record, whenever a locator sits right
    before the end record, at the place the locator gives or right before the locator.
    Every record it could take that way is read here (a copy of the signature inside the
    record's own fields, or a comment, cannot hide the real one), and the largest count
    decides. Without any record the file is left for :mod:`zipfile` to refuse.
    """
    handle.seek(0, io.SEEK_END)
    size = handle.tell()
    # The record and the longest comment, and one byte more: older releases of zipfile
    # search from 22 + 65,536 bytes before the end, newer ones (3.13, and recent patch
    # releases of earlier versions) from 22 + 65,535.
    start = max(0, size - (22 + (1 << 16)))
    handle.seek(start)
    tail = handle.read(size - start)
    ends = []
    position = tail.rfind(_END)
    while position >= 0:
        comment = int.from_bytes(tail[position + 20 : position + 22], "little")
        last = not ends
        if len(tail) - position >= 22 and (
            last or position == len(tail) - 22 or position + 22 + comment == len(tail)
        ):
            ends.append(position)
        position = tail.rfind(_END, 0, position)
    for position in ends:
        record = tail[position : position + 22]
        entries = int.from_bytes(record[10:12], "little")
        directory = int.from_bytes(record[12:16], "little")
        found64 = _zip64_counts(handle, start + position)
        if found64:  # zipfile then uses the ZIP64 counts, whatever the record says
            entries = max(count for count, _ in found64)
            directory = max(size for _, size in found64)
        if entries > max_entries or directory > max_entries * _CD_ENTRY:
            raise LimitError(f"the archive holds more than {max_entries:,} files")


def _zip64_counts(handle: BinaryIO, end: int) -> list[tuple[int, int]]:
    """Entry counts and directory sizes of the ZIP64 records :mod:`zipfile` could read for
    the end record at ``end``: at the offset its locator gives, and right before it."""
    if end < 20:
        return []
    handle.seek(end - 20)
    locator = handle.read(20)
    if locator[:4] != _END64_LOCATOR:
        return []
    found = []
    for place in {int.from_bytes(locator[8:16], "little"), end - 20 - 56}:
        if 0 <= place <= end - 20 - 56:
            handle.seek(place)
            record = handle.read(56)
            if record[:4] == _END64:
                entries = int.from_bytes(record[32:40], "little")
                found.append((entries, int.from_bytes(record[40:48], "little")))
    return found


def open_zip(source: bytes | BinaryIO, *, max_entries: int) -> zipfile.ZipFile:
    """A :class:`zipfile.ZipFile` on ``source`` once its index passed
    :func:`check_zip_directory`; :class:`zipfile.BadZipFile` if it is not an archive."""
    handle = io.BytesIO(source) if isinstance(source, bytes) else source
    check_zip_directory(handle, max_entries)
    handle.seek(0)
    return zipfile.ZipFile(handle)


def check_member(info: zipfile.ZipInfo, limit: int) -> None:
    """Refuse a member whose declared size passes ``limit`` or that is compressed like a bomb."""
    if info.file_size > limit:
        raise LimitError(f"{info.filename} unpacks to more than {size_text(limit)}")
    if info.file_size > RATIO_FLOOR and info.file_size > MAX_RATIO * max(info.compress_size, 1):
        raise LimitError(
            f"{info.filename} is compressed more than {MAX_RATIO} times: refused as a zip bomb"
        )


def member_chunks(archive: zipfile.ZipFile, name: str, limit: int) -> Iterator[bytes]:
    """The bytes of a member, in chunks, after :func:`check_member`; never more than ``limit``.

    A damaged or encrypted member raises :class:`DamagedError`.
    """
    info = archive.getinfo(name)
    check_member(info, limit)
    read = 0
    try:
        with archive.open(info) as member:
            while chunk := member.read(_CHUNK):
                read += len(chunk)
                if read > limit:
                    raise LimitError(f"{name} unpacks to more than {size_text(limit)}")
                yield chunk
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError) as exc:
        raise DamagedError(f"{name} is damaged ({exc})") from exc
    except NotImplementedError as exc:  # a compression method zipfile does not know
        raise DamagedError(f"{name} uses a compression Vigie cannot read") from exc
    except RuntimeError as exc:  # encrypted
        raise DamagedError(f"{name} is encrypted") from exc


# --- XML -------------------------------------------------------------------------------

MAX_XML_DEPTH = 64


@dataclass(frozen=True)
class RecordLimits:
    """Bounds on what one record of an XML part may hold."""

    elements: int = 200_000
    text: int = 4 * 1024 * 1024  # characters


class _Records:
    """A target for :class:`ElementTree.XMLParser` that builds only the records asked for.

    Everything outside a record is counted and dropped, so a part of any size is read
    in the memory of one record. A ``DOCTYPE`` stops the parse: no workbook part has
    one, and refusing it refuses every entity declaration with it.
    """

    def __init__(self, tag: str, limits: RecordLimits, max_depth: int) -> None:
        self.tag, self.limits, self.max_depth = tag, limits, max_depth
        self.depth = 0
        self.builder: ElementTree.TreeBuilder | None = None
        self.record_depth = 0
        self.elements = 0
        self.characters = 0
        self.done: deque[ElementTree.Element] = deque()

    def start(self, tag: str, attrib: dict[str, str]) -> None:
        self.depth += 1
        if self.depth > self.max_depth:
            raise LimitError(f"elements nested more than {self.max_depth} levels deep")
        if self.builder is None:
            if tag != self.tag:
                return
            self.builder = ElementTree.TreeBuilder()
            self.record_depth, self.elements, self.characters = self.depth, 0, 0
        self.elements += 1
        if self.elements > self.limits.elements:
            raise LimitError(f"a {_local(self.tag)} element holds too many elements")
        self.builder.start(tag, attrib)

    def end(self, tag: str) -> None:
        if self.builder is not None:
            self.builder.end(tag)
            if self.depth == self.record_depth:
                self.done.append(self.builder.close())
                self.builder = None
        self.depth -= 1

    def data(self, text: str) -> None:
        if self.builder is not None:
            self.characters += len(text)
            if self.characters > self.limits.text:
                raise LimitError(f"a {_local(self.tag)} element holds too much text")
            self.builder.data(text)

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise LimitError("an XML part declares a DOCTYPE, which a workbook never does")

    def close(self) -> None:
        return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _prolog_declares(chunk: bytes) -> bool:
    """Whether the start of an XML part holds a DOCTYPE or an ENTITY declaration.

    Checked on the bytes, in UTF-8 and UTF-16, before the parser sees them; the parser
    refuses a DOCTYPE again on its own (:meth:`_Records.doctype`).
    """
    head = chunk[:4096]
    for encoding in ("utf-16-le", "utf-16-be"):
        if head[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) or b"\x00" in head[:4]:
            head = head + head.decode(encoding, "ignore").encode("utf-8", "ignore")
    upper = head.upper()
    return b"<!DOCTYPE" in upper or b"<!ENTITY" in upper


def xml_records(
    chunks: Iterable[bytes],
    tag: str,
    *,
    limits: RecordLimits | None = None,
    max_depth: int = MAX_XML_DEPTH,
) -> Iterator[ElementTree.Element]:
    """Each ``tag`` element of an XML document read from ``chunks``, as a small tree.

    Raises :class:`LimitError` for a DOCTYPE, too deep a nesting or too large a record,
    and :class:`DamagedError` for XML that is not well formed.
    """
    target = _Records(tag, limits or RecordLimits(), max_depth)
    parser = ElementTree.XMLParser(  # nosec B314: a DOCTYPE stops the parse (_Records.doctype)
        target=target  # type: ignore[arg-type]
    )
    first = True
    try:
        for chunk in chunks:
            if first and _prolog_declares(chunk):
                raise LimitError(
                    "an XML part declares a DOCTYPE or an entity, which a workbook never does"
                )
            first = False
            parser.feed(chunk)
            while target.done:
                yield target.done.popleft()
        parser.close()
    except ElementTree.ParseError as exc:
        raise DamagedError(f"an XML part is not well formed ({exc})") from exc
    while target.done:
        yield target.done.popleft()
