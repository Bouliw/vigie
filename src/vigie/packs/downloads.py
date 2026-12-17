"""The files a pack hands out: checked to do nothing but show themselves once opened.

A pack's ``downloads`` (an interview workbook, a guide) are offered on the assessment
page as the team's own files, and opened in Excel, Word or a PDF reader. Each one is
checked when the pack is loaded, so that ``vigie pack check`` reports it:

- its name is letters, digits, spaces, dots, ``-`` and ``_``, so that it shows as it is
  (no character that reverses the text around it, as ``x\\u202egnp.md`` shows as
  ``xdm.png``);
- a workbook, a document or a presentation holds no link to a file or an address outside
  it but a hyperlink to a web page, no embedded object, control, attached template,
  macro or data connection (:func:`vigie.packs.theme.check_office`);
- a PDF holds no script, no action run when it opens or on an event, no program to
  launch, no file inside it and no form that sends data, in its objects as in its
  object streams;
- a CSV holds no cell a spreadsheet would run as a formula (one that starts with ``=``,
  ``+``, ``-`` or ``@`` and is not a number), whether the spreadsheet splits its lines on
  commas, semicolons or tabs.
"""

from __future__ import annotations

import csv
import re
import zlib
from pathlib import PurePosixPath

from vigie import safeio
from vigie.packs.theme import ThemeError, check_office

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
MAX_PDF_INFLATED = 64 * 1024 * 1024  # what the object streams of one PDF may expand to
MAX_OBJECT_STREAMS = 10_000  # a large PDF has a few hundred
_CHUNK = 64 * 1024
# A name: a slash, then anything but white space and delimiters; #xx writes a byte in hex.
_PDF_NAME = re.compile(rb"/([^\x00\t\n\f\r ()<>\[\]{}/%]*)")
_PDF_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# Two letters come by chance in the bytes of a picture: /JS and /AA count where a value
# follows them (a string, a dictionary, an array or a reference), past white space and
# comments, as a reader finds it.
_SHORT = frozenset({b"JS", b"AA"})
_VALUE = re.compile(rb"(?:[\x00\t\n\f\r ]|%[^\r\n]*[\r\n])*[(<\[0-9]")
_STREAM = re.compile(rb"stream(?:\r\n|\n|\r)")
_OBJECTS = re.compile(rb"[\t\n\f\r ]*\d+[\t\n\f\r ]+\d+")  # the first pair of an object stream
# A cell that starts like a formula but that a spreadsheet reads as a number, or a dash alone.
_NUMBER = re.compile(r"\s*(?:[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)(?:[eE][+-]?\d+)?%?|-+)\s*")


class DownloadError(ValueError):
    """A file a pack may not hand out: the message says which and why."""


def check_download(name: str, data: bytes) -> None:
    """Refuse the file ``name`` of a pack's downloads if it could do more than show itself."""
    base = PurePosixPath(name).name
    if not NAME.fullmatch(base):
        raise DownloadError(
            f"{safeio.visible(name, one_line=True)}: the name of a download is letters, digits, "
            "spaces, dots, - and _ only, so that it shows as it is"
        )
    suffix = PurePosixPath(name).suffix.lower()
    try:
        if suffix in OFFICE:
            check_office(data, name)
        elif suffix == ".pdf":
            check_pdf(data, name)
        elif suffix == ".csv":
            check_csv(data, name)
    except ThemeError as exc:
        raise DownloadError(str(exc)) from exc


def check_pdf(data: bytes, name: str) -> None:
    """Refuse a PDF that names an action, a script or a file inside it (PDF_ACTIVE).

    Names are read in the whole file, written with ``#xx`` escapes or not, and in its
    object streams (PDF 1.5), where a reader finds more objects once it inflates them:
    an object stream must inflate whole, with Flate, or the PDF is refused.
    """
    if b"%PDF-" not in data[:1024]:
        raise DownloadError(f"{name}: not a PDF file")
    _refuse_names(data, name)
    budget = MAX_PDF_INFLATED
    starts: set[int] = set()
    for match in _PDF_NAME.finditer(data):
        if _name(match) != b"ObjStm":
            continue
        stream = _STREAM.search(data, match.end())
        if stream is None or stream.end() in starts:
            continue  # no data, or read already
        starts.add(stream.end())
        if len(starts) > MAX_OBJECT_STREAMS:
            raise DownloadError(f"{name}: more than {MAX_OBJECT_STREAMS:,} object streams")
        inflated = _inflate(data, stream.end(), budget, name)
        if not _OBJECTS.match(inflated):
            # Not the numbers that start an object stream: filtered further (a predictor),
            # and its objects not readable here.
            raise DownloadError(f"{name}: an object stream Vigie cannot read")
        budget -= len(inflated)
        _refuse_names(inflated, name)


def _inflate(data: bytes, start: int, budget: int, name: str) -> bytes:
    """The Flate stream that starts at ``start``, whole and before the next ``endstream``,
    read a chunk at a time."""
    inflater, out, size = zlib.decompressobj(), [], 0
    end = data.find(b"endstream", start)
    view = memoryview(data)[: len(data) if end < 0 else end]
    try:
        for offset in range(start, len(view), _CHUNK):
            out.append(inflater.decompress(view[offset : offset + _CHUNK], budget - size + 1))
            size += len(out[-1])
            if size > budget or inflater.unconsumed_tail:
                raise DownloadError(
                    f"{name}: its object streams expand to more than "
                    f"{safeio.size_text(MAX_PDF_INFLATED)}"
                )
            if inflater.eof:
                return b"".join(out)
    except zlib.error as exc:
        raise DownloadError(f"{name}: an object stream Vigie cannot read ({exc})") from exc
    raise DownloadError(f"{name}: an object stream that ends before its end")


def _name(match: re.Match[bytes]) -> bytes:
    return _PDF_ESCAPE.sub(lambda escape: bytes([int(escape.group(1), 16)]), match.group(1))


def _refuse_names(data: bytes, name: str) -> None:
    for match in _PDF_NAME.finditer(data):
        found = _name(match)
        if found not in PDF_ACTIVE:
            continue
        if found in _SHORT and not _VALUE.match(data, match.end()):
            continue
        raise DownloadError(
            f"{name}: holds /{found.decode('latin-1')}: a PDF of a pack may not hold scripts, "
            "actions, programs to launch or files inside it"
        )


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
