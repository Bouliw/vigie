"""The files a pack hands out, and what is checked in them before they are.

A pack's ``downloads`` (an interview workbook, a guide) are offered on the assessment
page as the team's own files, and opened in Excel, Word or a PDF reader. Each one is
checked when the pack is loaded (by the app, the MCP server, ``vigie web build``, the
commands that write a page, and ``vigie pack check``). The checks of one pack share
their budgets, and a file listed several times is checked once, so that a small file
cannot make a pack slow to load.

- The name is letters, digits, spaces, dots, ``-`` and ``_``, so that it shows as it is
  (no character that reverses the text around it, as ``x\\u202egnp.md`` shows as
  ``xdm.png``).
- A workbook, a document or a presentation (:func:`vigie.packs.theme.check_office`): no
  relationship to a file or an address outside it but a hyperlink to a web page
  (``http:``, ``https:``) or an e-mail address (``mailto:``), which a reader follows by a
  click; no embedded object or package, ActiveX control, attached template, imported
  document (``altChunk``) or macro; no link to another workbook, DDE link or data
  connection; not a macro-enabled type.
- A document, moreover (:func:`check_fields`), in every part whose content type is XML:
  no field that brings in a file, a picture or data from elsewhere, or that runs
  something (REFUSED_FIELDS: ``DDE``, ``DDEAUTO``, ``INCLUDEPICTURE``, ``INCLUDETEXT``,
  ``RD``...), whether written in ``instrText`` runs or in ``fldSimple``; no field whose
  type, or whose ``HYPERLINK`` target, another field writes (``{ { QUOTE 68 68 69 } }``
  writes ``DDE``); no ``HYPERLINK`` field to anything but a web page or an e-mail
  address; no ``updateFields``, which has Word update every field when the document
  opens. Fields are read in Word's namespaces only (a field element in another one is
  refused), and a field may not begin or end across the content Word may leave out
  (an element of another namespace, such as the branches of ``mc:AlternateContent``).
  Other fields (page numbers, tables of contents, references, formulas) are kept. Parts
  must be UTF-8 or UTF-16. The XML parts of all the documents of a pack are read up to
  MAX_DOCUMENT_XML.
- A PDF (:func:`check_pdf`): none of the names of PDF_ACTIVE (scripts, actions run when
  it opens or on an event, programs to launch, other files to open, files inside it,
  forms that send or import data, rich media, XML forms), nor a thread action
  (``/S /Thread``, which may open another file), written with ``#xx`` escapes or not,
  in the file as in its object streams; ``/JS`` and ``/AA``, two letters that
  come by chance in compressed data, count where a value follows them. A link
  (``/URI``) goes to a web page or an e-mail address. Object streams are found by their
  dictionary (``/Type /ObjStm``, or ``/N`` and ``/First``), read past strings and
  comments, and must inflate whole with one Flate filter alone, their dictionary holding
  nothing else than ``/Type``, ``/N``, ``/First``, ``/Length``, ``/DL``, ``/Extends`` and
  ``/Filter`` with plain values (no second filter, no predictor, no comment, string or
  nested array, which a reader could read otherwise); those of all the PDFs of a pack expand
  to MAX_PDF_INFLATED at most. A string, hex string or comment that holds ``endobj`` or
  ``endstream``, a stream that holds ``endstream``, begins inside a dictionary or whose
  keyword no end of line follows, and an ``/ObjStm`` outside the dictionary of a stream
  read are refused: Vigie would not read the objects as a reader does.
- A CSV: no cell a spreadsheet would run as a formula (one that starts with ``=``, ``+``,
  ``-`` or ``@`` and is not a number), whether the spreadsheet splits its lines on
  commas, semicolons or tabs.
"""

from __future__ import annotations

import binascii
import bisect
import codecs
import csv
import hashlib
import re
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import unquote
from xml.etree import ElementTree

from vigie import safeio
from vigie.packs.theme import MAX_TEMPLATE_PARTS, WEB_LINK, ThemeError, check_office

NAME = re.compile(r"[A-Za-z0-9._ -]{1,128}")
OFFICE = frozenset({".xlsx", ".docx", ".pptx"})
# What a PDF does by itself or holds for another program: scripts, actions run when it opens
# or on an event, programs to launch, other files to open, files inside it, forms that send
# or import data, rich media and XML forms (which run scripts of their own).
PDF_ACTIVE = frozenset(
    {
        b"JavaScript",
        b"JS",
        b"Launch",
        b"EmbeddedFile",
        b"EmbeddedFiles",
        b"OpenAction",
        b"AA",
        b"GoToE",
        b"GoToR",
        b"RichMedia",
        b"XFA",
        b"SubmitForm",
        b"ImportData",
    }
)
MAX_PDF_INFLATED = 64 * 1024 * 1024  # what the object streams of all the PDFs of a pack expand to
MAX_OBJECT_STREAMS = 10_000  # in all the PDFs of a pack; a large PDF has a few hundred
MAX_PDF_TOKENS = 2_000_000  # strings, comments, dictionaries, links, read one by one
MAX_URI = 4096
# Word fields that bring in a file, a picture or data from elsewhere when the document opens
# or its fields are updated, or that run something: DDE asks another program, LINK and
# DATABASE read other files, INCLUDE and IMPORT are the old names of INCLUDETEXT and
# INCLUDEPICTURE, RD reads another file into a table of contents or an index, MACROBUTTON
# runs a command on a double click.
REFUSED_FIELDS = frozenset(
    {
        "DDE",
        "DDEAUTO",
        "INCLUDEPICTURE",
        "INCLUDETEXT",
        "INCLUDE",
        "IMPORT",
        "LINK",
        "DATABASE",
        "RD",
        "MACROBUTTON",
    }
)
WORD_NAMESPACES = frozenset(
    {
        "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
        "http://purl.oclc.org/ooxml/wordprocessingml/main",  # Strict Open XML
    }
)
MAX_DOCUMENT_XML = 32 * 1024 * 1024  # the XML parts of all the documents of a pack, expanded
MAX_INSTRUCTION = 64 * 1024  # characters of one field's instruction
MAX_NESTED_FIELDS = 64
MAX_WORD_DEPTH = 256  # tables in tables and grouped shapes nest deep
UNLINK = "unlink it in Word (select it, Ctrl+Shift+F9) to keep what it shows as text"
_CHUNK = 64 * 1024

# --- PDF names, found by one regular expression ----------------------------------------
# A name is a slash, then anything but white space and delimiters, where #xx writes a byte
# in hex. Each letter of a name is matched as itself or as its escape, and the name must end
# there (or at #00, where a reader that keeps names as C strings ends it): the search runs
# in the regular expression engine, whatever the number of slashes in the file.
_DELIMITERS = rb"\x00\t\n\f\r ()<>\[\]{}/%"
_END = rb"(?:(?![^" + _DELIMITERS + rb"])|(?=#00))"
_PDF_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_WHITE = rb"[\x00\t\n\f\r ]"


def _hex_digit(value: int) -> bytes:
    digit = b"%X" % value
    return digit if value < 10 else b"[" + digit + digit.lower() + b"]"


def _spelled(name: bytes) -> bytes:
    """A pattern for ``name`` written with or without #xx escapes."""
    return b"".join(
        b"(?:%s|#%s%s)" % (re.escape(bytes([c])), _hex_digit(c >> 4), _hex_digit(c & 15))
        for c in name
    )


def _name(name: bytes) -> re.Pattern[bytes]:
    return re.compile(b"/" + _spelled(name) + _END)


# Two letters come by chance in the bytes of a picture: /JS and /AA count where a value
# follows them (a string, a dictionary, an array, a number or a reference) past white space,
# or a comment (which Vigie does not read past), as a reader finds them.
_SHORT = frozenset({b"JS", b"AA"})
_ACTIVE = re.compile(
    # The first letter, as itself or an escape, before the names are tried one by one.
    b"/(?=["
    + re.escape(bytes(sorted({n[0] for n in PDF_ACTIVE})))
    + b"#])(?:(?P<name>"
    + b"|".join(_spelled(n) for n in sorted(PDF_ACTIVE - _SHORT, key=len, reverse=True))
    + b")"
    + _END
    + b"|(?P<short>"
    + b"|".join(_spelled(n) for n in sorted(_SHORT))
    + b")"
    + _END
    + rb"(?="
    + _WHITE
    + rb"*[(<\[0-9%+\-.]))"
)
_OBJECT_STREAM = _name(b"ObjStm")
_THREAD = _name(b"Thread")
_THREAD_TYPE = re.compile(b"/" + _spelled(b"Type") + _WHITE + rb"*\Z")
_N = _name(b"N")
_FIRST = _name(b"First")
# The dictionary of an object stream, read whole and strictly: names, numbers, references
# and a one-name array, nothing else (no comment, string, nested array or dictionary that a
# looser reading could misplace), so that the one Flate filter Vigie reverses is the only one.
_OBJSTM_VALUE = (
    rb"(?P<ref>\d+" + _WHITE + rb"+\d+" + _WHITE + rb"+R(?![^" + _DELIMITERS + rb"]))"
    rb"|(?P<int>\d+(?![^" + _DELIMITERS + rb"]))"
    rb"|(?P<name>/[^" + _DELIMITERS + rb"]+)"
    rb"|\[" + _WHITE + rb"*(?P<array>/[^" + _DELIMITERS + rb"]+)" + _WHITE + rb"*\]"
)
_OBJSTM_ENTRY = re.compile(
    _WHITE + rb"*(?P<key>/[^" + _DELIMITERS + rb"]+)" + _WHITE + rb"*(?:" + _OBJSTM_VALUE + b")"
)
_OBJSTM_CLOSE = re.compile(_WHITE + rb"*>>\Z")
_FLATE = frozenset({b"FlateDecode", b"Fl"})
# What each key of an object stream's dictionary may hold.
_OBJSTM_KEYS = {
    b"Type": {"name"},
    b"N": {"int"},
    b"First": {"int"},
    b"Length": {"int", "ref"},
    b"DL": {"int"},
    b"Extends": {"ref"},
    b"Filter": {"name", "array"},
}
_URI = re.compile(b"/" + _spelled(b"URI") + _END + _WHITE + b"*")
# A direct length; one followed by a generation number and R is a reference.
_LENGTH = re.compile(
    b"/"
    + _spelled(b"Length")
    + _END
    + _WHITE
    + rb"*(\d{1,12})(?!\d)(?!"
    + _WHITE
    + rb"*\d+"
    + _WHITE
    + rb"+R)"
)
# What the reading of a PDF stops at, outside a stream: a comment, a string, a dictionary or
# a hex string, and the keyword that starts a stream.
# The keyword is a token of its own: after white space or a delimiter other than / (which
# starts a name, as /stream), and before one.
_PDF_SPECIAL = re.compile(
    rb"[%()<>]|(?<![^\x00\t\n\f\r ()<>\[\]{}])stream(?![^\x00\t\n\f\r ()<>\[\]{}/%])"
)
_STREAM_EOL = re.compile(rb"[ \t\f\x00]*(?:\r\n|\n|\r)")  # what readers take before the data
_COMMENT = re.compile(rb"[^\r\n]*")
_HEX_STRING = re.compile(rb"[^>]*>?")  # up to >, past characters readers skip
_STRING_PART = re.compile(rb"[^()\\]*(?:\\.[^()\\]*)*", re.S)
_OBJECT_END = re.compile(rb"\bend(?:obj|stream)\b")
_STRING_ESCAPE = re.compile(rb"\\(?:([0-7]{1,3})|(\r\n|\r|\n)|(.))", re.S)
_ESCAPED = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}
_OBJECTS = re.compile(rb"[\t\n\f\r ]*\d+[\t\n\f\r ]+\d+")  # the first pair of an object stream
# A cell that starts like a formula but that a spreadsheet reads as a number, or a dash alone.
_NUMBER = re.compile(r"\s*(?:[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)(?:[eE][+-]?\d+)?%?|-+)\s*")
# The local names of the elements that hold fields, in the encodings of an XML part: a part
# without them is not parsed.
_FIELD_ELEMENTS = frozenset({"fldChar", "instrText", "delInstrText", "fldSimple", "updateFields"})
_FIELD_BYTES = tuple(
    word.encode(encoding)
    for word in ("fldChar", "nstrText", "fldSimple", "updateFields")  # nstrText: delInstrText
    for encoding in ("utf-8", "utf-16-le", "utf-16-be")
)
_FALSE = frozenset({"false", "0", "off"})
_KEYWORD = re.compile(r'\s*"?([A-Za-z]+)')
_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_SWITCH = re.compile(r"\\[A-Za-z]")
_SWITCHES_WITH_TEXT = frozenset({"\\l", "\\o", "\\t"})  # of HYPERLINK
_CONTENT_TYPES = "{http://schemas.openxmlformats.org/package/2006/content-types}"
_ENCODING = re.compile(rb"""^<\?xml[^>]*?\bencoding\s*=\s*["']([^"']*)["']""")
_XML_ENCODINGS = frozenset({"utf-8", "utf8", "utf-16", "utf16", "utf-16le", "utf-16be"})


class DownloadError(ValueError):
    """A file a pack may not hand out: the message says which and why."""


@dataclass
class Checker:
    """The checks of the downloads of one pack: each distinct file once, and the object
    streams and the structure of its PDFs and the XML of its documents against one budget
    each."""

    inflated: int = 0
    object_streams: int = 0
    pdf_tokens: int = 0
    document_xml: int = 0
    _passed: set[tuple[str, bytes]] = field(default_factory=set)

    def check(self, name: str, data: bytes) -> None:
        """Refuse the file ``name`` of a pack's downloads if it could do more than show itself."""
        base = PurePosixPath(name).name
        if not NAME.fullmatch(base):
            raise DownloadError(
                f"{safeio.visible(name, one_line=True)}: the name of a download is letters, "
                "digits, spaces, dots, - and _ only, so that it shows as it is"
            )
        suffix = PurePosixPath(name).suffix.lower()
        key = (suffix, hashlib.sha256(data).digest())
        if key in self._passed:
            return  # the same bytes, checked already
        try:
            if suffix in OFFICE:
                check_office(data, name)
                if suffix == ".docx":
                    check_fields(data, name, self)
            elif suffix == ".pdf":
                check_pdf(data, name, self)
            elif suffix == ".csv":
                check_csv(data, name)
        except ThemeError as exc:
            raise DownloadError(str(exc)) from exc
        self._passed.add(key)

    def token(self, name: str) -> None:
        self.pdf_tokens += 1
        if self.pdf_tokens > MAX_PDF_TOKENS:
            raise DownloadError(
                f"{name}: the PDFs of the pack hold more than {MAX_PDF_TOKENS:,} strings, "
                "comments, dictionaries and links"
            )


# --- PDF -------------------------------------------------------------------------------


def check_pdf(data: bytes, name: str, checker: Checker | None = None) -> None:
    """Refuse a PDF that names an action, a script, another file or a file inside it
    (PDF_ACTIVE), or links to anything but a web page or an address, in the file and in
    its object streams (see the module's docstring)."""
    checker = checker or Checker()
    if b"%PDF-" not in data[:1024]:
        raise DownloadError(f"{name}: not a PDF file")
    _refuse_names(data, name)
    _check_links(data, name, checker)
    _check_threads(data, name, checker)
    read: list[tuple[int, int]] = []  # the dictionaries of the object streams read
    for dictionary, stream in _object_streams(data, name, checker):
        read.append(dictionary)
        checker.object_streams += 1
        if checker.object_streams > MAX_OBJECT_STREAMS:
            raise DownloadError(
                f"{name}: the PDFs of the pack hold more than {MAX_OBJECT_STREAMS:,} object streams"
            )
        _one_flate(data[dictionary[0] : dictionary[1]], name)
        inflated = _inflate(stream, checker, name)
        if not _OBJECTS.match(inflated):
            # Not the numbers that start an object stream: filtered further (a predictor),
            # and its objects not readable here.
            raise DownloadError(f"{name}: an object stream Vigie cannot read")
        _refuse_names(inflated, name)
        _check_links(bytes(inflated), name, checker)
        _check_threads(bytes(inflated), name, checker)
    # A last check: every /ObjStm is in the dictionary of a stream read above, whatever
    # Vigie may have misread to get there.
    starts = [start for start, _ in read]
    for match in _OBJECT_STREAM.finditer(data):
        index = bisect.bisect_right(starts, match.start()) - 1
        if index < 0 or match.start() >= read[index][1]:
            raise DownloadError(
                f"{name}: an object stream Vigie did not find where a reader does; a PDF of a "
                "pack must be readable whole"
            )


def _one_flate(dictionary: bytes, name: str) -> None:
    """Refuse an object stream unless its dictionary is plain and its filter is one Flate
    filter alone: Vigie reverses only that one, and would read the text another filter
    leaves as if it were the objects. Any key, value or syntax a plain object stream does
    not need is refused rather than guessed at."""

    def refuse() -> None:
        raise DownloadError(
            f"{name}: an object stream that is not read through one Flate filter alone, with "
            "a plain dictionary; a PDF of a pack must be readable whole"
        )

    if not dictionary.startswith(b"<<"):
        refuse()
    seen: dict[bytes, tuple[str, bytes]] = {}
    pos = 2
    while not _OBJSTM_CLOSE.match(dictionary, pos):
        entry = _OBJSTM_ENTRY.match(dictionary, pos)
        if entry is None:
            refuse()
        assert entry is not None
        key = _name_text(entry["key"][1:])
        kind = next(k for k in ("ref", "int", "name", "array") if entry[k] is not None)
        if key in seen or kind not in _OBJSTM_KEYS.get(key, ()):
            refuse()
        seen[key] = (kind, entry[kind])
        pos = entry.end()
    kind, value = seen.get(b"Filter", ("", b""))
    if not value or _name_text(value[1:]) not in _FLATE:
        refuse()
    if b"Type" in seen and _name_text(seen[b"Type"][1][1:]) != b"ObjStm":
        refuse()


def _name_text(name: bytes) -> bytes:
    """A PDF name without its #xx escapes."""
    return _PDF_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), name)


def _check_threads(data: bytes, name: str, checker: Checker) -> None:
    """Refuse a thread action (``/S /Thread``), which may open another file: /Thread is
    kept only as the type of an article thread (``/Type /Thread``)."""
    for match in _THREAD.finditer(data):
        checker.token(name)
        if not _THREAD_TYPE.search(data, max(0, match.start() - 64), match.start()):
            raise DownloadError(
                f"{name}: holds a thread action (/Thread), which may open another file; a PDF "
                "of a pack may not hold one"
            )


def _object_streams(
    data: bytes, name: str, checker: Checker
) -> Iterator[tuple[tuple[int, int], memoryview]]:
    """Where the dictionary of each object stream is, and the stream's data.

    The file is read forward once, as a reader reads its objects: comments, strings and
    hex strings are passed over, dictionaries counted, and the data of each stream skipped
    up to its ``endstream``.
    """
    pos = depth = 0
    opened = -1  # where the dictionary at depth 1 starts
    last: tuple[int, int] | None = None  # the dictionary that just closed
    end_at = -1  # the first endstream after the last stream found
    while (match := _PDF_SPECIAL.search(data, pos)) is not None:
        checker.token(name)
        at = match.start()
        byte = data[at]
        if byte == 0x25:  # %: a comment, to the end of the line
            pos = _COMMENT.match(data, at + 1).end()  # type: ignore[union-attr]
            _within_object(data, at, pos, name, "a comment")
        elif byte == 0x28:  # (: a string
            pos = _string_end(data, at + 1, name, checker)
            _within_object(data, at, pos, name, "a string")
        elif byte == 0x3C:  # <
            if data[at + 1 : at + 2] == b"<":
                depth += 1
                if depth == 1:
                    opened = at
                pos = at + 2
            else:
                pos = _HEX_STRING.match(data, at + 1).end()  # type: ignore[union-attr]
                _within_object(data, at, pos, name, "a hex string")
        elif byte == 0x3E:  # >
            if data[at + 1 : at + 2] == b">":
                if depth:
                    depth -= 1
                    if depth == 0:
                        last = (opened, at + 2)
                pos = at + 2
            else:
                pos = at + 1
        elif byte == 0x29:  # a ) outside a string
            pos = at + 1
        else:  # the keyword stream
            if depth:
                raise DownloadError(f"{name}: a stream begins inside a dictionary")
            eol = _STREAM_EOL.match(data, match.end())
            if eol is None:
                raise DownloadError(
                    f"{name}: the keyword stream is not followed by an end of line, which a "
                    "reader needs before the data"
                )
            start = eol.end()
            if end_at < start:
                end_at = data.find(b"endstream", start)
                if end_at < 0:
                    end_at = len(data)
            dictionary = data[last[0] : last[1]] if last else b""
            for length in _LENGTH.finditer(dictionary):
                if end_at < start + int(length.group(1)):
                    raise DownloadError(
                        f"{name}: a stream is shorter than its /Length, or holds the word endstream"
                    )
            if last and (
                _OBJECT_STREAM.search(dictionary)
                or (_N.search(dictionary) and _FIRST.search(dictionary))
            ):
                yield last, memoryview(data)[start:end_at]
            pos = min(end_at + len(b"endstream"), len(data))
            last = None


def _string_end(data: bytes, pos: int, name: str, checker: Checker) -> int:
    """Where the literal string that starts before ``pos`` ends: after the ``)`` that
    balances it, past escaped characters."""
    depth = 1
    while True:
        pos = _STRING_PART.match(data, pos).end()  # type: ignore[union-attr]
        if pos >= len(data):
            return len(data)
        byte = data[pos]
        pos += 1
        if byte == 0x28:
            depth += 1
            checker.token(name)
        elif byte == 0x29:
            depth -= 1
            if depth == 0:
                return pos
        else:  # a backslash that ends the file
            return len(data)


def _within_object(data: bytes, start: int, end: int, name: str, what: str) -> None:
    """Refuse a string or a comment that runs past the end of an object or a stream: a
    reader would not read them as Vigie does."""
    if _OBJECT_END.search(data, start, end):
        raise DownloadError(f"{name}: {what} holds endobj or endstream")


def _inflate(view: memoryview, checker: Checker, name: str) -> bytearray:
    """The Flate stream ``view`` holds, whole, a chunk at a time, within the pack's budget."""
    inflater, out = zlib.decompressobj(), bytearray()
    try:
        for offset in range(0, len(view), _CHUNK):
            left = MAX_PDF_INFLATED - checker.inflated
            chunk = inflater.decompress(view[offset : offset + _CHUNK], left + 1)
            checker.inflated += len(chunk)
            out += chunk
            if checker.inflated > MAX_PDF_INFLATED or inflater.unconsumed_tail:
                raise DownloadError(
                    f"{name}: the object streams of the PDFs of the pack expand to more than "
                    f"{safeio.size_text(MAX_PDF_INFLATED)}"
                )
            if inflater.eof:
                return out
    except zlib.error as exc:
        raise DownloadError(f"{name}: an object stream Vigie cannot read ({exc})") from exc
    raise DownloadError(f"{name}: an object stream that ends before its end")


def _refuse_names(data: bytes | bytearray, name: str) -> None:
    match = _ACTIVE.search(data)
    if match is None:
        return
    found = _PDF_ESCAPE.sub(
        lambda escape: bytes([int(escape.group(1), 16)]), match.group("name") or match["short"]
    )
    found = found.split(b"\x00", 1)[0]
    raise DownloadError(
        f"{name}: holds /{found.decode('latin-1')}: a PDF of a pack may not hold scripts, "
        "actions, programs to launch, links to other files or files inside it"
    )


def _check_links(data: bytes, name: str, checker: Checker) -> None:
    """Refuse a link (``/URI``) to anything but a web page or an address."""
    for match in _URI.finditer(data):
        checker.token(name)
        at = match.end()
        following = data[at : at + 2]
        if not following or following[:1] in b"/>]" or following == b"<<":
            continue  # /URI as a value (/S /URI) or a dictionary (the base URI)
        target = _string_value(data, at, name, checker)
        if target is None or not WEB_LINK.match(target.strip(" \t\r\n\x00")):
            shown = "a value Vigie cannot read" if target is None else repr(target[:80])
            raise DownloadError(
                f"{name}: links to {safeio.visible(shown, one_line=True)}; a PDF of a pack may "
                "only link to web pages"
            )


def _string_value(data: bytes, at: int, name: str, checker: Checker) -> str | None:
    """The text of the string at ``at`` (literal or hex), or None for anything else."""
    if data[at : at + 1] == b"(":
        end = _string_end(data, at + 1, name, checker)
        if end - at > MAX_URI:
            return None
        raw = _STRING_ESCAPE.sub(_unescape, data[at + 1 : end - 1])
    elif data[at : at + 1] == b"<":
        end = data.find(b">", at)
        if end < 0 or end - at > 2 * MAX_URI:
            return None
        digits = re.sub(rb"[\x00\t\n\f\r ]", b"", data[at + 1 : end])
        try:
            raw = binascii.unhexlify(digits + b"0" * (len(digits) % 2))
        except binascii.Error:
            return None
    else:
        return None
    if raw[:2] in (codecs.BOM_UTF16_BE, codecs.BOM_UTF16_LE):
        return raw.decode("utf-16", "replace")
    return raw.decode("latin-1")


def _unescape(match: re.Match[bytes]) -> bytes:
    octal, newline, other = match.groups()
    if octal is not None:
        return bytes([int(octal, 8) & 0xFF])
    if newline is not None:
        return b""
    return _ESCAPED.get(other, other)


# --- Word fields -----------------------------------------------------------------------


def check_fields(data: bytes, name: str, checker: Checker | None = None) -> None:
    """Refuse a Word document with a field that reaches outside it or runs something, or
    that has Word update its fields when it opens (see the module's docstring).

    Every part whose content type is XML is read, within the pack's budget, and must be
    UTF-8 or UTF-16; a part that does not hold the name of an element of fields is not
    parsed further.
    """
    checker = checker or Checker()
    try:
        archive = safeio.open_zip(data, max_entries=MAX_TEMPLATE_PARTS)
    except (safeio.LimitError, zipfile.BadZipFile) as exc:
        raise DownloadError(f"{name}: not a Word document ({exc})") from exc
    with archive:
        xml = _xml_parts(archive, name)
        for info in archive.infolist():
            names = {info.filename.lower(), unquote(info.filename).lower()}
            if info.is_dir() or not (
                names & xml or info.filename.lower().endswith((".xml", ".rels"))
            ):
                continue
            left = MAX_DOCUMENT_XML - checker.document_xml
            if info.file_size > left:
                raise DownloadError(
                    f"{name}: the XML of the documents of the pack expands to more than "
                    f"{safeio.size_text(MAX_DOCUMENT_XML)}"
                )
            try:
                part = b"".join(safeio.member_chunks(archive, info.filename, left))
            except safeio.DamagedError as exc:
                raise DownloadError(f"{name}: {info.filename} is damaged") from exc
            except safeio.LimitError as exc:
                raise DownloadError(f"{name}: {exc}") from exc
            checker.document_xml += len(part)
            _check_encoding(part, f"{name}: {info.filename}")
            if any(element in part for element in _FIELD_BYTES):
                _Fields(f"{name}: {info.filename}").parse(part)


def _xml_parts(archive: zipfile.ZipFile, name: str) -> set[str]:
    """The names, in lower case, of the parts [Content_Types].xml gives an XML type, by
    their own name or by their extension."""
    types = next(
        (i for i in archive.infolist() if i.filename.lower() == "[content_types].xml"), None
    )
    if types is None:
        return set()
    try:
        chunks = list(safeio.member_chunks(archive, types.filename, 5 * 1024 * 1024))
        defaults = {
            item.get("Extension", "").lower()
            for item in safeio.xml_records(chunks, _CONTENT_TYPES + "Default")
            if _is_xml_type(item.get("ContentType", ""))
        }
        overrides = {
            unquote(item.get("PartName", "")).lstrip("/").lower()
            for item in safeio.xml_records(chunks, _CONTENT_TYPES + "Override")
            if _is_xml_type(item.get("ContentType", ""))
        }
    except safeio.LimitError as exc:  # DamagedError included
        raise DownloadError(f"{name}: [Content_Types].xml: {exc}") from exc
    found = set(overrides)
    for info in archive.infolist():
        if PurePosixPath(unquote(info.filename)).suffix.lower().lstrip(".") in defaults:
            found.add(unquote(info.filename).lower())
    return found


def _is_xml_type(content_type: str) -> bool:
    return content_type.split(";", 1)[0].strip().lower().endswith("xml")


def _check_encoding(part: bytes, where: str) -> None:
    """Refuse an XML part neither in UTF-8 nor in UTF-16, the two encodings of Office files:
    in another one, the names of its elements would not show in its bytes."""
    if not part or part[:3] == codecs.BOM_UTF8:
        return
    if part[:4] in (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE):
        raise DownloadError(f"{where} is in UTF-32, not in UTF-8 or UTF-16 as Office writes")
    if part[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) or part[:4] in (
        b"<\x00?\x00",
        b"\x00<\x00?",
    ):
        return
    declared = _ENCODING.match(part.lstrip(b" \t\r\n"))
    head = part.lstrip(b" \t\r\n")[:1]
    if head != b"<" or (
        declared and declared.group(1).decode("ascii", "replace").lower() not in _XML_ENCODINGS
    ):
        raise DownloadError(f"{where} is not in UTF-8 or UTF-16 as Office writes")


@dataclass
class _Field:
    """A field being read: its instruction and, once read, its type."""

    text: list[str] = field(default_factory=list)
    size: int = 0
    head: str = ""  # the start of the instruction, until its type is read
    kind: str | None = None  # the field's type, once a character ends it
    instruction: bool = True  # before its separate or end mark

    def add(self, text: str, where: str) -> None:
        self.size += len(text)
        if self.size > MAX_INSTRUCTION:
            raise DownloadError(f"{where} has a field instruction too long")
        self.text.append(text)
        if self.kind is None and len(self.head) < 256:
            self.head = (self.head + text)[:256]
            found = _KEYWORD.match(self.head)
            if found and found.end() < len(self.head):  # a character ends the type
                self.kind = found.group(1).upper()


class _Fields:
    """A target for :class:`ElementTree.XMLParser` that checks the fields of one part.

    A complex field is a ``fldChar`` of type begin, its instruction in ``instrText`` runs,
    a ``fldChar`` of type separate, its result, and a ``fldChar`` of type end; fields nest.
    Fields are read in Word's namespaces only. An element of another namespace (a drawing,
    the branches of ``mc:AlternateContent``, what ``mc:Ignorable`` lets Word leave out)
    is a scope: a field that begins in it ends in it, and nothing in it changes a field
    begun outside it.
    """

    def __init__(self, where: str) -> None:
        self.where = where
        self.fields: list[_Field] = []
        self.scopes: list[int | None] = []  # per open element: fields open when its scope began
        self.reading = False  # in an instrText

    def parse(self, part: bytes) -> None:
        if safeio._prolog_declares(part):
            raise DownloadError(f"{self.where} declares a DOCTYPE or an entity")
        parser = ElementTree.XMLParser(target=self)  # type: ignore[arg-type]  # nosec B314
        try:
            for offset in range(0, len(part), _CHUNK):
                parser.feed(part[offset : offset + _CHUNK])
            parser.close()
        except ElementTree.ParseError as exc:
            raise DownloadError(f"{self.where} is not well formed XML") from exc

    @property
    def floor(self) -> int:
        return next((count for count in reversed(self.scopes) if count is not None), 0)

    def start(self, tag: str, attrib: dict[str, str]) -> None:
        if len(self.scopes) >= MAX_WORD_DEPTH:
            raise DownloadError(f"{self.where} nests elements more than {MAX_WORD_DEPTH} deep")
        namespace, _, local = tag[1:].rpartition("}") if tag.startswith("{") else ("", "", tag)
        if namespace not in WORD_NAMESPACES:
            if local in _FIELD_ELEMENTS:
                raise DownloadError(
                    f"{self.where} has a {local} element outside Word's namespace, which hides "
                    "a field; a file of a pack may not hold one"
                )
            self.scopes.append(len(self.fields))
            return
        self.scopes.append(None)
        if local == "fldChar":
            kind = (_word_attribute(attrib, "fldCharType") or "").strip().lower()
            if kind == "begin":
                self._begin()
            elif kind in ("separate", "end"):
                self._mark(kind)
            else:
                raise DownloadError(f"{self.where} has a field mark of no known type")
        elif local in ("instrText", "delInstrText"):
            self.reading = True
        elif local == "fldSimple":
            self._inside_instruction()
            instruction = _word_attribute(attrib, "instr")
            if instruction is None:
                raise DownloadError(
                    f"{self.where} has a fldSimple whose instruction is not in Word's "
                    "namespace; a file of a pack may not hold one"
                )
            found = _KEYWORD.match(instruction)
            self._check(instruction, found.group(1).upper() if found else None)
        elif local == "updateFields":
            value = _word_attribute(attrib, "val")
            if value is None or value.strip().lower() not in _FALSE:
                raise DownloadError(
                    f"{self.where} has Word update every field when the document opens "
                    "(updateFields), which a file of a pack may not do; remove it from "
                    "word/settings.xml"
                )

    def end(self, tag: str) -> None:
        floor = self.scopes.pop()
        if floor is not None and len(self.fields) != floor:
            raise DownloadError(
                f"{self.where} has a field that begins in content Word may leave out and "
                "ends outside it; a file of a pack may not hold one"
            )
        if tag.endswith(("}instrText", "}delInstrText")):
            self.reading = False

    def data(self, text: str) -> None:
        if not (self.reading and self.fields and self.fields[-1].instruction):
            return
        if len(self.fields) <= self.floor:
            raise DownloadError(
                f"{self.where} writes the instruction of a field in content Word may leave "
                "out; a file of a pack may not hold one"
            )
        self.fields[-1].add(text, self.where)

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise DownloadError(f"{self.where} declares a DOCTYPE")

    def close(self) -> None:
        for current in self.fields:  # fields the part leaves open
            self._close(current)

    def _inside_instruction(self) -> None:
        """A field starts: inside the instruction of another one, its result may write that
        field's type or target, so the other field must already have its type, other than
        HYPERLINK, and the two must be in the same scope."""
        outer = self.fields[-1] if self.fields else None
        if outer is None or not outer.instruction:
            return
        if len(self.fields) <= self.floor:
            raise DownloadError(
                f"{self.where} has a field inside another one's instruction, in content Word "
                "may leave out; a file of a pack may not hold one"
            )
        if outer.kind is None:
            raise DownloadError(
                f"{self.where} has a field whose type another field writes, which hides what "
                f"it does; a file of a pack may not hold one ({UNLINK})"
            )
        if outer.kind == "HYPERLINK":
            raise DownloadError(
                f"{self.where} has a hyperlink field whose target another field writes; a "
                f"file of a pack may only link to web pages ({UNLINK})"
            )

    def _begin(self) -> None:
        self._inside_instruction()
        self.fields.append(_Field())
        if len(self.fields) > MAX_NESTED_FIELDS:
            raise DownloadError(f"{self.where} nests fields more than {MAX_NESTED_FIELDS} deep")

    def _mark(self, kind: str) -> None:
        if not self.fields:
            return  # a mark of no field: Word shows nothing for it
        if len(self.fields) <= self.floor:
            raise DownloadError(
                f"{self.where} ends a field in content Word may leave out; a file of a pack "
                "may not hold one"
            )
        self._close(self.fields[-1])
        if kind == "end":
            self.fields.pop()

    def _close(self, current: _Field) -> None:
        if current.instruction:
            current.instruction = False
            instruction = "".join(current.text)
            if current.kind is None:
                found = _KEYWORD.match(instruction)
                current.kind = found.group(1).upper() if found else None
            self._check(instruction, current.kind)

    def _check(self, instruction: str, kind: str | None) -> None:
        if kind in REFUSED_FIELDS:
            raise DownloadError(
                f"{self.where} holds the field {kind}, which brings in a file or data from "
                f"elsewhere or runs something; a file of a pack may not hold it ({UNLINK})"
            )
        if kind == "HYPERLINK":
            target = _hyperlink_target(instruction)
            if target is not None and not WEB_LINK.match(target.strip()):
                shown = safeio.visible(target[:80], one_line=True)
                raise DownloadError(
                    f"{self.where} has a hyperlink field to {shown!r}; a file of a pack may "
                    "only link to web pages"
                )


def _word_attribute(attrib: dict[str, str], local: str) -> str | None:
    """The attribute ``local`` in Word's namespaces: one in another namespace is not Word's."""
    for namespace in WORD_NAMESPACES:
        value = attrib.get(f"{{{namespace}}}{local}")
        if value is not None:
            return value
    return None


def _hyperlink_target(instruction: str) -> str | None:
    """The address a HYPERLINK field opens, or None when it only goes to a place inside
    the document (``\\l``). A switch is a backslash and one letter, outside quotes."""
    tokens = [
        (match.group(1), True) if match.group(1) is not None else (match.group(2), False)
        for match in _TOKEN.finditer(instruction)
    ][1:]
    index = 0
    while index < len(tokens):
        token, quoted = tokens[index]
        if not quoted and _SWITCH.fullmatch(token):
            index += 2 if token.lower() in _SWITCHES_WITH_TEXT else 1
            continue
        return token
    return None


# --- CSV -------------------------------------------------------------------------------


def check_csv(data: bytes, name: str) -> None:
    """Refuse a CSV with a cell a spreadsheet would run as a formula, split on commas,
    semicolons or tabs (a spreadsheet splits on the separator of its own language)."""
    text = safeio.decode_text(data)
    for separator in (",", ";", "\t"):
        dialect = type("Dialect", (csv.excel,), {"delimiter": separator})
        try:
            rows = safeio.read_csv(text, dialect, restore=False)
        except safeio.LimitError as exc:
            raise DownloadError(f"{name}: {exc}") from exc
        for number, row in enumerate(rows, 1):
            for cell in row:
                if safeio.formula_like(cell) and not _NUMBER.fullmatch(cell):
                    shown = safeio.visible(cell[:40], one_line=True)
                    raise DownloadError(
                        f"{name}: row {number} has a cell a spreadsheet would run as a formula "
                        f"({shown!r}); start it with ' to keep it as text"
                    )
