"""The files a pack hands out, and what is checked in them before they are.

A pack's ``downloads`` (an interview workbook, a guide) are offered on the assessment
page as the team's own files, and opened in Excel, Word or a PDF reader. Each one is
checked when the pack is loaded, so that ``vigie pack check`` reports it. Every start of
Vigie loads a pack (the data folder's, or the one bundled), so the checks of one pack
share their budgets and a file listed several times is checked once: a small file cannot
make a pack slow to load.

- The name is letters, digits, spaces, dots, ``-`` and ``_``, so that it shows as it is
  (no character that reverses the text around it, as ``x\\u202egnp.md`` shows as
  ``xdm.png``).
- A workbook, a document or a presentation (:func:`vigie.packs.theme.check_office`): no
  relationship to a file or an address outside it but a hyperlink to a web page or an
  e-mail address, which a reader follows by a click; no embedded object or package,
  ActiveX control, attached template, imported document (``altChunk``) or macro; no link
  to another workbook, DDE link or data connection; not a macro-enabled type.
- A document, moreover (:func:`check_fields`), in every XML part: no field that brings in
  a file, a picture or data from elsewhere, or that runs something (REFUSED_FIELDS:
  ``DDE``, ``DDEAUTO``, ``INCLUDEPICTURE``, ``INCLUDETEXT``...), whether written in
  ``w:instrText`` runs or in ``w:fldSimple``; no field whose type another field writes
  (``{ { QUOTE 68 68 69 } }`` writes ``DDE``); no ``HYPERLINK`` field to anything but a
  web page or an address; no ``w:updateFields``, which has Word update every field when
  the document opens. Other fields (page numbers, tables of contents, references) are
  kept. The XML parts of all the documents of a pack are read up to MAX_DOCUMENT_XML.
- A PDF (:func:`check_pdf`): none of the names of PDF_ACTIVE (scripts, actions run when
  it opens or on an event, programs to launch, files inside it, forms that send or
  import data, rich media, XML forms), written with ``#xx`` escapes or not, in its
  objects as in its object streams; an object stream must inflate whole, with Flate,
  and the object streams of all the PDFs of a pack to MAX_PDF_INFLATED at most. Links to
  web pages are kept.
- A CSV: no cell a spreadsheet would run as a formula (one that starts with ``=``, ``+``,
  ``-`` or ``@`` and is not a number), whether the spreadsheet splits its lines on
  commas, semicolons or tabs.
"""

from __future__ import annotations

import csv
import hashlib
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from xml.etree import ElementTree

from vigie import safeio
from vigie.packs.theme import MAX_TEMPLATE_PARTS, WEB_LINK, ThemeError, check_office

NAME = re.compile(r"[A-Za-z0-9._ -]{1,128}")
OFFICE = frozenset({".xlsx", ".docx", ".pptx"})
# What a PDF does by itself or holds for another program: scripts, actions run when it opens
# or on an event, programs to launch, files inside it, forms that send or import data, rich
# media and XML forms (which run scripts of their own).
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
        b"RichMedia",
        b"XFA",
        b"SubmitForm",
        b"ImportData",
    }
)
MAX_PDF_INFLATED = 64 * 1024 * 1024  # what the object streams of all the PDFs of a pack expand to
MAX_OBJECT_STREAMS = 10_000  # in all the PDFs of a pack; a large PDF has a few hundred
# Word fields that bring in a file, a picture or data from elsewhere when the document opens
# or its fields are updated, or that run something: DDE asks another program, LINK and
# DATABASE read other files, INCLUDE and IMPORT are the old names of INCLUDETEXT and
# INCLUDEPICTURE, MACROBUTTON runs a command on a double click.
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
        "MACROBUTTON",
    }
)
MAX_DOCUMENT_XML = 32 * 1024 * 1024  # the XML parts of all the documents of a pack, expanded
MAX_INSTRUCTION = 64 * 1024  # characters of one field's instruction
MAX_NESTED_FIELDS = 64
_CHUNK = 64 * 1024

# --- PDF names, found by one regular expression ----------------------------------------
# A name is a slash, then anything but white space and delimiters, where #xx writes a byte
# in hex. Each letter of a name of PDF_ACTIVE is matched as itself or as its escape, and
# the name must end there: the search runs in the regular expression engine, whatever the
# number of slashes in the file.
_DELIMITERS = rb"\x00\t\n\f\r ()<>\[\]{}/%"
_END = rb"(?![^" + _DELIMITERS + rb"])"
_PDF_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")


def _hex_digit(value: int) -> bytes:
    digit = b"%X" % value
    return digit if value < 10 else b"[" + digit + digit.lower() + b"]"


def _spelled(name: bytes) -> bytes:
    """A pattern for ``name`` written with or without #xx escapes."""
    return b"".join(
        b"(?:%s|#%s%s)" % (re.escape(bytes([c])), _hex_digit(c >> 4), _hex_digit(c & 15))
        for c in name
    )


# Two letters come by chance in the bytes of a picture: /JS and /AA count where a value
# follows them (a string, a dictionary, an array or a reference) past white space, or a
# comment (which Vigie does not read past), as a reader finds them.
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
    + rb"(?=[\x00\t\n\f\r ]*[(<\[0-9%]))"
)
_OBJECT_STREAM = re.compile(b"/" + _spelled(b"ObjStm") + _END)
_STREAM = re.compile(rb"stream(?:\r\n|\n|\r)")
_OBJECTS = re.compile(rb"[\t\n\f\r ]*\d+[\t\n\f\r ]+\d+")  # the first pair of an object stream
# A cell that starts like a formula but that a spreadsheet reads as a number, or a dash alone.
_NUMBER = re.compile(r"\s*(?:[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)(?:[eE][+-]?\d+)?%?|-+)\s*")
# The names of the elements that hold fields, in the encodings of an XML part: a part
# without them is not parsed.
_FIELD_ELEMENTS = tuple(
    word.encode(encoding)
    for word in ("nstrText", "fldSimple", "updateFields")  # instrText, delInstrText
    for encoding in ("utf-8", "utf-16-le", "utf-16-be")
)
_FALSE = frozenset({"false", "0", "off"})
_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|(\S+)')
_SWITCHES_WITH_TEXT = frozenset({"\\l", "\\o", "\\t"})  # of HYPERLINK


class DownloadError(ValueError):
    """A file a pack may not hand out: the message says which and why."""


@dataclass
class Checker:
    """The checks of the downloads of one pack: each distinct file once, and the object
    streams of its PDFs and the XML of its documents against one budget each."""

    inflated: int = 0
    object_streams: int = 0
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


def check_download(name: str, data: bytes) -> None:
    """Refuse one file ``name`` if it could do more than show itself (a pack: Checker)."""
    Checker().check(name, data)


# --- PDF -------------------------------------------------------------------------------


def check_pdf(data: bytes, name: str, checker: Checker | None = None) -> None:
    """Refuse a PDF that names an action, a script or a file inside it (PDF_ACTIVE).

    Names are read in the whole file, written with ``#xx`` escapes or not, and in its
    object streams (PDF 1.5), where a reader finds more objects once it inflates them:
    an object stream must inflate whole, with Flate, or the PDF is refused. Every search
    moves forward through the file: none starts again from a place already read.
    """
    checker = checker or Checker()
    if b"%PDF-" not in data[:1024]:
        raise DownloadError(f"{name}: not a PDF file")
    _refuse_names(data, name)
    stream_at = end_at = -1  # where the last stream found starts, and the last endstream
    for match in _OBJECT_STREAM.finditer(data):
        if match.end() <= stream_at:
            continue  # its stream is the one read already
        stream = _STREAM.search(data, match.end())
        if stream is None:
            return  # no data after it, nor after any name further on
        stream_at = stream.start()
        checker.object_streams += 1
        if checker.object_streams > MAX_OBJECT_STREAMS:
            raise DownloadError(
                f"{name}: the PDFs of the pack hold more than {MAX_OBJECT_STREAMS:,} object streams"
            )
        if end_at < stream.end():
            end_at = data.find(b"endstream", stream.end())
            if end_at < 0:
                end_at = len(data)
        inflated = _inflate(memoryview(data)[stream.end() : end_at], checker, name)
        if not _OBJECTS.match(inflated):
            # Not the numbers that start an object stream: filtered further (a predictor),
            # and its objects not readable here.
            raise DownloadError(f"{name}: an object stream Vigie cannot read")
        _refuse_names(inflated, name)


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
    raise DownloadError(
        f"{name}: holds /{found.decode('latin-1')}: a PDF of a pack may not hold scripts, "
        "actions, programs to launch or files inside it"
    )


# --- Word fields -----------------------------------------------------------------------


def check_fields(data: bytes, name: str, checker: Checker | None = None) -> None:
    """Refuse a Word document with a field that reaches outside it or runs something, or
    that has Word update its fields when it opens (see the module's docstring).

    Every XML part is read, within the pack's budget: a part that does not hold the name
    of an element of fields is not parsed further.
    """
    checker = checker or Checker()
    try:
        archive = safeio.open_zip(data, max_entries=MAX_TEMPLATE_PARTS)
    except (safeio.LimitError, zipfile.BadZipFile) as exc:
        raise DownloadError(f"{name}: not a Word document ({exc})") from exc
    with archive:
        for info in archive.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".xml"):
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
            if any(element in part for element in _FIELD_ELEMENTS):
                _Fields(name, info.filename).parse(part)


@dataclass
class _Field:
    text: list[str] = field(default_factory=list)
    size: int = 0
    instruction: bool = True  # before its separate or end mark
    computed: bool = False  # another field came before any text of its instruction


class _Fields:
    """A target for :class:`ElementTree.XMLParser` that checks the fields of one part.

    A complex field is a ``fldChar`` of type begin, its instruction in ``instrText`` runs,
    a ``fldChar`` of type separate, its result, and a ``fldChar`` of type end; fields nest.
    Elements are known by their local name, whatever their namespace.
    """

    def __init__(self, name: str, part: str) -> None:
        self.name, self.part = name, part
        self.fields: list[_Field] = []
        self.depth = 0
        self.reading = False  # in an instrText

    def parse(self, part: bytes) -> None:
        if safeio._prolog_declares(part):
            raise DownloadError(f"{self.name}: {self.part} declares a DOCTYPE or an entity")
        parser = ElementTree.XMLParser(target=self)  # type: ignore[arg-type]  # nosec B314
        try:
            for offset in range(0, len(part), _CHUNK):
                parser.feed(part[offset : offset + _CHUNK])
            parser.close()
        except ElementTree.ParseError as exc:
            raise DownloadError(f"{self.name}: {self.part} is not well formed XML") from exc

    def start(self, tag: str, attrib: dict[str, str]) -> None:
        self.depth += 1
        if self.depth > safeio.MAX_XML_DEPTH:
            raise DownloadError(f"{self.name}: {self.part} nests elements too deep")
        local = tag.rsplit("}", 1)[-1]
        if local == "fldChar":
            kind = _attribute(attrib, "fldCharType")
            if kind == "begin":
                self._nested()
                self.fields.append(_Field())
                if len(self.fields) > MAX_NESTED_FIELDS:
                    raise DownloadError(
                        f"{self.name}: {self.part} nests fields more than {MAX_NESTED_FIELDS} deep"
                    )
            elif kind == "separate" and self.fields:
                self._close(self.fields[-1])
            elif kind == "end" and self.fields:
                self._close(self.fields.pop())
        elif local in ("instrText", "delInstrText"):
            self.reading = True
        elif local == "fldSimple":
            self._nested()
            self._check(_attribute(attrib, "instr") or "", computed=False)
        elif local == "updateFields":
            value = _attribute(attrib, "val")
            if value is None or value.strip().lower() not in _FALSE:
                raise DownloadError(
                    f"{self.name}: {self.part} has Word update every field when the document "
                    "opens (updateFields), which a file of a pack may not do"
                )

    def end(self, tag: str) -> None:
        if tag.rsplit("}", 1)[-1] in ("instrText", "delInstrText"):
            self.reading = False
        self.depth -= 1

    def data(self, text: str) -> None:
        if self.reading and self.fields and self.fields[-1].instruction:
            current = self.fields[-1]
            current.size += len(text)
            if current.size > MAX_INSTRUCTION:
                raise DownloadError(f"{self.name}: {self.part} has a field instruction too long")
            current.text.append(text)

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise DownloadError(f"{self.name}: {self.part} declares a DOCTYPE")

    def close(self) -> None:
        for current in self.fields:  # fields the part leaves open
            self._close(current)

    def _nested(self) -> None:
        """A field starts: the field it is in gets its type from it if no text came first."""
        outer = self.fields[-1] if self.fields else None
        if outer is not None and outer.instruction and not "".join(outer.text).strip():
            outer.computed = True

    def _close(self, current: _Field) -> None:
        if current.instruction:
            current.instruction = False
            self._check("".join(current.text), computed=current.computed)

    def _check(self, instruction: str, *, computed: bool) -> None:
        where = f"{self.name}: {self.part}"
        if computed:
            raise DownloadError(
                f"{where} has a field whose type another field writes, which hides what it "
                "does; a file of a pack may not hold one"
            )
        words = instruction.split()
        if not words:
            return
        kind = words[0].upper()
        if kind in REFUSED_FIELDS:
            raise DownloadError(
                f"{where} holds the field {kind}, which brings in a file or data from "
                "elsewhere or runs something; a file of a pack may not hold it"
            )
        if kind == "HYPERLINK":
            target = _hyperlink_target(instruction)
            if target is not None and not WEB_LINK.match(target.strip()):
                shown = safeio.visible(target[:80], one_line=True)
                raise DownloadError(
                    f"{where} has a hyperlink field to {shown!r}; a file of a pack may only "
                    "link to web pages"
                )


def _attribute(attrib: dict[str, str], local: str) -> str | None:
    for key, value in attrib.items():
        if key.rsplit("}", 1)[-1] == local:
            return value
    return None


def _hyperlink_target(instruction: str) -> str | None:
    """The address a HYPERLINK field opens, or None when it only goes to a place inside
    the document (``\\l``). A switch is a backslash and a letter, outside quotes."""
    tokens = [
        (match.group(1), True) if match.group(1) is not None else (match.group(2), False)
        for match in _TOKEN.finditer(instruction)
    ][1:]
    index = 0
    while index < len(tokens):
        token, quoted = tokens[index]
        if not quoted and token.startswith("\\"):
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
