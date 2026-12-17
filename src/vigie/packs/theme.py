"""The look of a pack: the pages' colors, font and logo, and the client report's theme.

A pack's ``theme`` (a file of the pack, or an object in ``vigie-pack.json``) dresses
the pages of Vigie (the app, the HTML reports and the assessment page) and the client
report (PowerPoint and PDF, built in the assessment page)::

    {
      "name": "Example",
      "light": {"accent": "#0b5fff", "paper": "#f6f6f6", "ink": "#000000"},
      "dark": {"accent": "#7fb0ff", "paper": "#0b1a33", "ink": "#ffffff"},
      "font": "\\"Example Sans\\", \\"Segoe UI\\", Arial, sans-serif",
      "logo": {"file": "theme/logo.png", "box": [828, 20, 96, 28]},
      "logo_dark": "theme/logo-white.svg",
      "colors": {"primary": "#13212e", "accent": "#1d4f91", "facilitated": "#9f1239", ...},
      "fonts": {"heading": "Arial", "body": "Arial"},
      "min_font_pt": 10,
      "footer": "Confidential",
      "pptx": {"template": "theme/template.pptx", "layout": "Title Only",
               "title_box": [36, 24, 888, 48], "content_box": [36, 84, 888, 420]}
    }

The pages: ``light`` and ``dark`` override their design tokens (``_tokens.css.j2``) by
name, colors only (hexadecimal, ``rgb()``/``rgba()``/``hsl()``/``hsla()``); ``font``
replaces their text font; ``logo`` (a file name, or the object below) and
``logo_dark`` show beside the name of Vigie: SVG, PNG or JPEG of 256 KB at most, shown
as images, where an SVG cannot run scripts or load anything.

The client report: ``colors`` are ``#rrggbb``, the status colors and the colors of the
text written on them included; font names are letters, digits, spaces and hyphens;
``min_font_pt`` goes from 7 to 12; ``logo`` as ``{"file", "box"}`` is a PNG placed in
the box, and the pages show it too; the template is a PowerPoint file of at most 15 MB.
Paths are relative to the root of the pack; boxes are ``[x, y, width, height]`` in
points on a 960 x 540 pt slide (16:9). What the page receives has the files inline
(base64), so the page reads nothing from outside.

The template's master, layouts and theme go into every client report, so what they
keep is checked too (``check_template``): no link to a file or address outside the
deck, no embedded object, ActiveX control or macro, no two parts whose names differ
only by case (Office reads them as one, and would take the one no check read). The
Office files a pack hands out are checked the same way, all their parts
(``check_office``). Text and background pairs that read below 4.5:1 (WCAG 2.1 AA),
on the pages and on the report's status colors, are reported (``contrast_warnings``).
"""

from __future__ import annotations

import base64
import copy
import re
import struct
import zipfile
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote

from vigie import safeio
from vigie.assess.questionnaire import ZIP_ERRORS

COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
# The pages' design tokens a theme may set (_tokens.css.j2).
TOKENS = (
    "paper", "surface", "raised", "sunken",
    "ink", "ink-2", "muted", "line", "line-strong",
    "accent", "accent-soft", "accent-on",
    "heat-1", "heat-2", "heat-3", "heat-4", "heat-3-ink", "heat-4-ink",
    "critical", "critical-soft", "critical-on",
    "high", "high-soft", "high-on",
    "medium", "medium-soft", "medium-on",
    "low", "low-soft", "low-on",
    "informational", "informational-soft", "informational-on",
    "new", "new-soft", "beacon",
)  # fmt: skip
# One way only to read each color of the pages, so that a wrong value fails at once (no
# backtracking).
_NUMBER = r"-?(?:\d+(?:\.\d+)?|\.\d+)(?:%|deg)?"
_SEPARATOR = r"(?:\s*[,/]\s*|\s+)"
PAGE_COLOR = re.compile(
    r"#[0-9a-fA-F]{3,4}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}"
    rf"|(?:rgba?|hsla?)\(\s*{_NUMBER}(?:{_SEPARATOR}{_NUMBER}){{2,3}}\s*\)"
)
MAX_COLOR = 64
PAGE_FONT = re.compile(r"[A-Za-z0-9 ,\"'\-]{1,300}")
LOGO_TYPES = {
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}
MAX_PAGE_LOGO_BYTES = 256 * 1024
FONT = re.compile(r"^[A-Za-z0-9 \-]{1,64}$")
LAYOUT = re.compile(r"^[^\x00-\x1f<>&\"]{1,80}$")
SLIDE = (960.0, 540.0)
MAX_LOGO_BYTES = MAX_PAGE_LOGO_BYTES  # the report's logo is the pages' too
MAX_TEMPLATE_BYTES = 15 * 1024 * 1024
MIN_FONT_PT = (7, 12)  # what the report's layout can hold: smaller is unreadable, larger overflows
# A template's package, as the page reads it (_restitution.js.j2: unzip).
MAX_TEMPLATE_PARTS = 5000
MAX_TEMPLATE_EXPANDED = 300 * 1024 * 1024
MAX_RELS_BYTES = 5 * 1024 * 1024
RELATIONSHIPS = "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"
# Relationships to what Office runs or loads: embedded objects and packages, ActiveX
# controls, macros, attached templates, and documents Word imports into another (altChunk:
# HTML, RTF or another document, which may load pictures from elsewhere). The page leaves
# them out of a report (templatePptx); a pack may not hold them.
ACTIVE_RELATIONSHIPS = frozenset(
    {
        "oleobject",
        "package",
        "control",
        "activexcontrol",
        "activexcontrolbinary",
        "vbaproject",
        "vbaprojectsignature",
        "vbaprojectsignatureagile",
        "vbaprojectsignaturev3",
        "attachedtemplate",
        "keymapcustomizations",
        "wordvbadata",
        "afchunk",
    }
)
ACTIVE_PART = re.compile(r"(^|/)(embeddings|activeX)/|vbaProject|vbaData", re.IGNORECASE)
# A workbook's links to other workbooks and its DDE links, and its connections to data
# elsewhere, which Excel offers to update when the workbook opens.
EXTERNAL_PART = re.compile(r"(^|/)(externalLinks/|connections\.xml$)", re.IGNORECASE)
# The only links to outside an Office file of a pack that a reader follows by a click alone:
# hyperlinks to a web page or an address.
WEB_LINK = re.compile(r"(?:https?|mailto):", re.IGNORECASE)
UTF8_NAMES = 0x800  # the flag of a .zip entry whose name is UTF-8
STATUSES = ("facilitated", "unpreventable", "partial", "hindered", "uncovered", "unassessed")
COLOR_KEYS = (
    "primary",
    "accent",
    "ink",
    "muted",
    "paper",
    "line",
    *STATUSES,
    *(f"{status}_text" for status in STATUSES),
)

DEFAULT_THEME: dict[str, Any] = {
    "name": "Vigie",
    "colors": {
        "primary": "#13212e",
        "accent": "#1d4f91",
        "ink": "#13212e",
        "muted": "#5a6b7c",
        "paper": "#ffffff",
        "line": "#d9e0e7",
        # As the assessment page shows them (_assess.css.j2, _tokens.css.j2).
        "facilitated": "#9f1239",
        "unpreventable": "#3451d1",
        "partial": "#a15c00",
        "hindered": "#0d7a55",
        "uncovered": "#c2410c",
        "unassessed": "#5b6b7b",
        "facilitated_text": "#ffffff",
        "unpreventable_text": "#ffffff",
        "partial_text": "#ffffff",
        "hindered_text": "#ffffff",
        "uncovered_text": "#ffffff",
        "unassessed_text": "#ffffff",
    },
    "fonts": {"heading": "Arial", "body": "Arial"},
    "min_font_pt": 7,
    "logo": None,
    "footer": "",
    "pptx": {
        "template": None,
        "layout": None,
        "title_box": [36.0, 24.0, 888.0, 48.0],
        "content_box": [36.0, 84.0, 888.0, 420.0],
    },
    # The pages: their tokens, font and logos (data: URIs), apart from the client report.
    "page": {"light": {}, "dark": {}, "font": "", "logo": "", "logo_dark": ""},
}
REPORT_KEYS = ("name", "colors", "fonts", "min_font_pt", "logo", "footer", "pptx")


class ThemeError(ValueError):
    """A theme with a value Vigie will not use."""


def default_theme() -> dict[str, Any]:
    return copy.deepcopy(DEFAULT_THEME)


Reader = Callable[[str, int], bytes]


def check_theme(raw: object, read: Reader) -> dict[str, Any]:
    """The theme ``raw`` over the default one, checked, with its files read by ``read``."""
    if not isinstance(raw, dict):
        raise ThemeError("expected a JSON object")
    theme = default_theme()
    name = raw.get("name", theme["name"])
    if not isinstance(name, str) or not 0 < len(name) <= 80:
        raise ThemeError("name must be text of at most 80 characters")
    theme["name"] = name
    colors = raw.get("colors", {})
    if not isinstance(colors, dict):
        raise ThemeError("colors must be an object")
    for key, value in colors.items():
        if key not in COLOR_KEYS:
            raise ThemeError(f"unknown color {key!r} (known: {', '.join(COLOR_KEYS)})")
        if not isinstance(value, str) or not COLOR.match(value):
            raise ThemeError(f"color {key} must be #rrggbb")
        theme["colors"][key] = value.lower()
    fonts = raw.get("fonts", {})
    if not isinstance(fonts, dict):
        raise ThemeError("fonts must be an object")
    for key, value in fonts.items():
        if key not in ("heading", "body"):
            raise ThemeError(f"unknown font {key!r} (heading or body)")
        if not isinstance(value, str) or not FONT.match(value):
            raise ThemeError(f"font {key} must be a font name (letters, digits, spaces, -)")
        theme["fonts"][key] = value
    size = raw.get("min_font_pt", theme["min_font_pt"])
    low, high = MIN_FONT_PT
    if not isinstance(size, (int, float)) or isinstance(size, bool) or not low <= size <= high:
        raise ThemeError(f"min_font_pt must be a number from {low} to {high}")
    theme["min_font_pt"] = float(size)
    footer = raw.get("footer", "")
    if not isinstance(footer, str) or len(footer) > 120 or re.search(r"[\x00-\x1f]", footer):
        raise ThemeError("footer must be one line of at most 120 characters")
    theme["footer"] = footer
    unknown = sorted(set(raw) - {*REPORT_KEYS, "light", "dark", "font", "logo_dark"})
    if unknown:
        raise ThemeError(f"unknown entries: {', '.join(unknown)}")
    page = theme["page"]
    page["light"] = _page_colors(raw.get("light"), "light")
    page["dark"] = _page_colors(raw.get("dark"), "dark")
    font = raw.get("font") or ""
    if font and (
        not isinstance(font, str)
        or not PAGE_FONT.fullmatch(font)
        or font.count('"') % 2
        or font.count("'") % 2
    ):
        raise ThemeError("font must be a list of font names, letters, digits and quotes only")
    page["font"] = font
    logo = raw.get("logo")
    if isinstance(logo, str):
        page["logo"] = _page_logo(read, logo, "logo")
    elif logo is not None:
        if not isinstance(logo, dict) or not isinstance(logo.get("file"), str):
            raise ThemeError('logo must be a file name, or {"file": "...png", "box": [x, y, w, h]}')
        data = read(logo["file"], MAX_LOGO_BYTES)
        width, height = png_size(data)
        theme["logo"] = {
            "png": base64.b64encode(data).decode("ascii"),
            "box": _box(logo.get("box"), "logo.box"),
            "pixels": [width, height],
        }
        page["logo"] = "data:image/png;base64," + theme["logo"]["png"]
    if raw.get("logo_dark") not in (None, ""):
        if not isinstance(raw["logo_dark"], str):
            raise ThemeError("logo_dark must be a file name")
        page["logo_dark"] = _page_logo(read, raw["logo_dark"], "logo_dark")
    pptx = raw.get("pptx", {})
    if not isinstance(pptx, dict):
        raise ThemeError("pptx must be an object")
    for key in ("title_box", "content_box"):
        if key in pptx:
            theme["pptx"][key] = _box(pptx[key], f"pptx.{key}")
    layout = pptx.get("layout")
    if layout is not None:
        if not isinstance(layout, str) or not LAYOUT.match(layout):
            raise ThemeError("pptx.layout must be the name of a slide layout")
        theme["pptx"]["layout"] = layout
    template = pptx.get("template")
    if template is not None:
        if not isinstance(template, str):
            raise ThemeError("pptx.template must be the path of a .pptx file")
        if not template.lower().endswith((".pptx", ".potx")):
            raise ThemeError("pptx.template must be a .pptx or .potx file")
        data = read(template, MAX_TEMPLATE_BYTES)
        if not data.startswith(b"PK\x03\x04"):
            raise ThemeError(f"{template}: not a PowerPoint file")
        check_template(data, template)
        theme["pptx"]["template"] = base64.b64encode(data).decode("ascii")
    return theme


def check_template(data: bytes, name: str = "the template") -> None:
    """Refuse a template that would bring links, embedded objects or macros into reports.

    The page keeps what the package reaches from its root once the template's own
    slides are set aside (its master, layouts, theme and what they use): those parts
    may not link to anything outside the file, nor be or use an embedded object or
    package, an ActiveX control or a macro. A link there (an image or a hyperlink to
    ``file://server/share``) would be followed by PowerPoint on the client's computer.
    Two parts whose names differ only by case, or a name the page would read otherwise
    (not ASCII, and not marked as UTF-8), are refused: the check and the page would not
    read the same part.
    """
    archive, parts = _package(data, name, "a PowerPoint file")
    with archive:

        def relationships(part: str) -> list[tuple[str, str, bool]]:
            """(type, target, external) of each relationship of ``part`` ("" for the root)."""
            folder, _, base = part.rpartition("/")
            info = parts.get(f"{folder}/_rels/{base}.rels".lstrip("/").lower())
            return [] if info is None else _relationships(archive, info, name)

        kept: set[str] = set()
        queue = [""]
        presentation = None
        while queue:
            part = queue.pop()
            for kind, target, external in relationships(part):
                short = kind.rsplit("/", 1)[-1]
                where = part or "the package"
                if external:
                    raise ThemeError(
                        f"{name}: {where} links to {_shown(target)!r}, outside the file; a "
                        "template may not link to other files or addresses"
                    )
                if short.lower() in ACTIVE_RELATIONSHIPS:
                    raise ThemeError(
                        f"{name}: {where} uses {short}; a template may not hold embedded "
                        "objects, ActiveX controls or macros"
                    )
                found = _part(part, target)
                if part == "" and short == "officeDocument":
                    presentation = found.lower()
                if (part == "" and short == "thumbnail") or (
                    short == "slide" and part.lower() == presentation
                ):
                    continue  # the template's own slides and thumbnail are left out
                if found.lower() in parts and found.lower() not in kept:
                    kept.add(found.lower())
                    queue.append(found)
        for part in sorted(kept):
            if ACTIVE_PART.search(part):
                raise ThemeError(
                    f"{name}: {parts[part].filename} is an embedded object, an ActiveX "
                    "control or a macro, which a template may not hold"
                )
        if _macro_enabled(archive, parts, name):
            raise ThemeError(f"{name}: a presentation with macros, which a template may not be")


def check_office(data: bytes, name: str) -> None:
    """Refuse an Office file (a workbook, a document or a presentation a pack hands out)
    that would load or run anything when it is opened.

    Every part is checked, as :func:`check_template` checks what a template keeps: no
    relationship to a file or an address outside it, but a hyperlink to a web page or an
    address, which a reader follows by a click; no embedded object or package, ActiveX
    control, attached template, imported document (altChunk) or macro; no link to another
    workbook, DDE link or data connection; no macro-enabled type; no two parts whose names
    differ only by case. The fields of a document are checked apart
    (:func:`vigie.packs.downloads.check_fields`).
    """
    archive, parts = _package(data, name, "an Office file")
    with archive:
        for key, info in sorted(parts.items()):
            if ACTIVE_PART.search(key) or EXTERNAL_PART.search(key):
                raise ThemeError(
                    f"{name}: {info.filename} is an embedded object, a control, a macro or a "
                    "link to another file, which a file of a pack may not hold"
                )
            if not key.endswith(".rels"):
                continue
            for kind, target, external in _relationships(archive, info, name):
                short = kind.rsplit("/", 1)[-1]
                if short.lower() in ACTIVE_RELATIONSHIPS:
                    raise ThemeError(
                        f"{name}: {info.filename} uses {short}; a file of a pack may not hold "
                        "embedded objects or documents, ActiveX controls, attached templates or "
                        "macros"
                    )
                web = short.lower() == "hyperlink" and WEB_LINK.match(target.strip())
                if external and not web:
                    raise ThemeError(
                        f"{name}: {info.filename} links to {_shown(target)!r}, outside the "
                        "file; a file of a pack may only link to web pages"
                    )
        if _macro_enabled(archive, parts, name):
            raise ThemeError(f"{name}: a file with macros, which a pack may not hand out")


def _package(
    data: bytes, name: str, what: str
) -> tuple[zipfile.ZipFile, dict[str, zipfile.ZipInfo]]:
    """The package of an Office file, opened once its entries are counted, and its parts by
    their name in lower case, as Office finds them."""
    try:
        archive = safeio.open_zip(data, max_entries=MAX_TEMPLATE_PARTS)
    except safeio.LimitError as exc:
        raise ThemeError(f"{name}: {exc}") from exc
    except ZIP_ERRORS as exc:
        raise ThemeError(f"{name}: not {what}") from exc
    infos = [info for info in archive.infolist() if not info.is_dir()]
    if sum(info.file_size for info in infos) > MAX_TEMPLATE_EXPANDED:
        archive.close()
        raise ThemeError(f"{name}: expands to more than {MAX_TEMPLATE_EXPANDED >> 20} MB")
    parts: dict[str, zipfile.ZipInfo] = {}
    for info in infos:
        problem = ""
        if not info.filename.isascii() and not info.flag_bits & UTF8_NAMES:
            problem = (
                f"the name of {info.filename!r} is neither ASCII nor marked as UTF-8, so "
                "programs read it differently"
            )
        elif info.filename.lower() in parts:
            other = parts[info.filename.lower()].filename
            problem = (
                f"{other} and {info.filename} differ only by case, and Office reads them as "
                "one part"
            )
        if problem:
            archive.close()
            raise ThemeError(f"{name}: {problem}")
        parts[info.filename.lower()] = info
    return archive, parts


def _relationships(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, name: str
) -> list[tuple[str, str, bool]]:
    """(type, target, external) of each relationship of a .rels part, read as the parts of a
    workbook are (vigie.safeio.xml_records): bounded, and refused with a DOCTYPE."""
    try:
        return [
            (
                rel.get("Type", ""),
                rel.get("Target", ""),
                rel.get("TargetMode", "").lower() == "external",
            )
            for rel in safeio.xml_records(
                safeio.member_chunks(archive, info.filename, MAX_RELS_BYTES), RELATIONSHIPS
            )
        ]
    except safeio.DamagedError as exc:
        raise ThemeError(f"{name}: {info.filename} is damaged") from exc
    except safeio.LimitError as exc:
        if "DOCTYPE" in str(exc):
            raise ThemeError(
                f"{name}: {info.filename} declares a DOCTYPE or an entity, which no Office "
                "file does"
            ) from exc
        raise ThemeError(f"{name}: {info.filename}: {exc}") from exc


def _macro_enabled(archive: zipfile.ZipFile, parts: dict[str, zipfile.ZipInfo], name: str) -> bool:
    """Whether the content types of a package name a macro-enabled one."""
    types = parts.get("[content_types].xml")
    if types is None or types.file_size > MAX_RELS_BYTES:
        return False
    try:
        text = archive.read(types).decode("utf-8", "replace")
    except ZIP_ERRORS as exc:
        raise ThemeError(f"{name}: [Content_Types].xml is damaged") from exc
    return "macroenabled" in text.lower()


def _shown(target: str) -> str:
    return target if len(target) <= 80 else target[:79] + "…"


def _part(base: str, target: str) -> str:
    """The part a relationship of ``base`` points to: its target, resolved from base's folder."""
    target = unquote(target)
    if target.startswith("/"):
        return target.lstrip("/")
    parts = base.split("/")[:-1]
    for segment in target.split("/"):
        if segment == "..":
            if parts:
                parts.pop()
        elif segment not in (".", ""):
            parts.append(segment)
    return "/".join(parts)


def _box(value: object, where: str) -> list[float]:
    if (
        not isinstance(value, list)
        or len(value) != 4
        or not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in value)
    ):
        raise ThemeError(f"{where} must be [x, y, width, height] in points")
    x, y, w, h = (float(v) for v in value)
    if w <= 0 or h <= 0 or x < 0 or y < 0 or x + w > SLIDE[0] or y + h > SLIDE[1]:
        raise ThemeError(f"{where} must lie on the 960 x 540 pt slide")
    return [x, y, w, h]


def png_size(data: bytes) -> tuple[int, int]:
    """Width and height of a PNG, which must be one."""
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ThemeError("the logo must be a PNG image")
    width, height = struct.unpack(">II", data[16:24])
    if not (0 < width <= 4096 and 0 < height <= 4096):
        raise ThemeError("the logo must be at most 4096 x 4096 pixels")
    return width, height


def _page_colors(raw: object, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ThemeError(f"{where} must be an object of colors")
    out = {}
    for name, value in raw.items():
        if name not in TOKENS:
            raise ThemeError(f"{where}: unknown token {name!r}; known: {', '.join(TOKENS)}")
        if (
            not isinstance(value, str)
            or len(value) > MAX_COLOR
            or not PAGE_COLOR.fullmatch(value.strip())
        ):
            raise ThemeError(f"{where}.{name}: {value!r} is not a color (#rrggbb, rgb(), hsl())")
        out[name] = value.strip()
    return out


def _page_logo(read: Reader, name: str, where: str) -> str:
    """A logo for the pages, as a data: URI: SVG, PNG or JPEG of 256 KB at most."""
    kind = LOGO_TYPES.get(PurePosixPath(name).suffix.lower())
    if kind is None:
        raise ThemeError(f"{where}: only SVG, PNG and JPEG logos are shown")
    data = read(name, MAX_PAGE_LOGO_BYTES)
    if kind == "image/png":
        png_size(data)
    return f"data:{kind};base64,{base64.b64encode(data).decode('ascii')}"


def page_css(theme: dict[str, Any]) -> str:
    """The style sheet that applies a theme to the pages, after their own tokens."""
    page = theme.get("page") or {}
    out = []
    light = _declarations(page.get("light") or {})
    if page.get("font"):
        light += f"\n  --font: {page['font']};"
    if light:
        out.append(f":root {{{light}\n}}")
    dark = _declarations(page.get("dark") or {})
    if dark:
        system = ':root:not([data-theme="light"])'
        out.append(f"@media (prefers-color-scheme: dark) {{\n{system} {{{dark}\n}}\n}}")
        out.append(f':root[data-theme="dark"] {{{dark}\n}}')
    return "\n".join(out)


def _declarations(tokens: dict[str, str]) -> str:
    return "".join(f"\n  --{name}: {value};" for name, value in tokens.items())


def report_theme(theme: dict[str, Any]) -> dict[str, Any]:
    """The part of a theme the client report reads (the pages' part stays in the HTML)."""
    return {key: theme[key] for key in REPORT_KEYS}


# --- Contrast ------------------------------------------------------------------------

# The pages' default tokens that the pairs below read (_tokens.css.j2).
_PAGE_DEFAULTS = {
    "light": {"paper": "#f1f4f7", "surface": "#ffffff", "ink": "#13212e", "muted": "#5a6b7c",
              "accent": "#1d4f91", "accent-on": "#ffffff"},
    "dark": {"paper": "#0d1721", "surface": "#132130", "ink": "#e4eaf0", "muted": "#93a4b5",
             "accent": "#8db8f2", "accent-on": "#0d1721"},
}  # fmt: skip
# Text and its background, checked for a contrast of at least 4.5:1 (WCAG 2.1 AA).
PAGE_PAIRS = (("ink", "paper"), ("ink", "surface"), ("muted", "surface"), ("accent-on", "accent"))
# The client report: its text on its paper, and the text written on each status color.
REPORT_PAIRS = (
    ("ink", "paper"),
    ("muted", "paper"),
    *((f"{status}_text", status) for status in STATUSES),
)


def _rgba(value: str) -> tuple[float, float, float, float] | None:
    value = value.strip()
    if value.startswith("#"):
        digits = value[1:]
        if len(digits) in (3, 4):
            digits = "".join(c * 2 for c in digits)
        alpha = int(digits[6:8], 16) / 255 if len(digits) == 8 else 1.0
        return int(digits[0:2], 16), int(digits[2:4], 16), int(digits[4:6], 16), alpha
    match = re.match(r"rgba?\(([^)]*)\)", value)
    if not match:
        return None  # hsl(): not checked
    parts = [p for p in re.split(r"[,/ ]+", match.group(1).strip()) if p]
    try:
        nums = [float(p.rstrip("%")) * (2.55 if p.endswith("%") else 1) for p in parts[:3]]
        alpha = (
            float(parts[3].rstrip("%")) / (100 if parts[3].endswith("%") else 1)
            if len(parts) > 3
            else 1.0
        )
    except (ValueError, IndexError):
        return None
    return nums[0], nums[1], nums[2], alpha


def _over(
    top: tuple[float, float, float, float], below: tuple[float, float, float]
) -> tuple[float, float, float]:
    a = top[3]
    return tuple(top[i] * a + below[i] * (1 - a) for i in range(3))  # type: ignore[return-value]


def _luminance(rgb: tuple[float, float, float]) -> float:
    def channel(c: float) -> float:
        c = c / 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (channel(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(text: str, background: str, base: str = "#ffffff") -> float | None:
    """The WCAG contrast ratio of ``text`` on ``background`` (transparency over ``base``)."""
    bottom, bg, fg = _rgba(base), _rgba(background), _rgba(text)
    if not (bottom and bg and fg):
        return None
    solid_bg = _over(bg, bottom[:3])
    solid_fg = _over(fg, solid_bg)
    hi, lo = sorted((_luminance(solid_fg), _luminance(solid_bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def contrast_warnings(theme: dict[str, Any]) -> list[str]:
    """The text and background pairs of a theme that read below 4.5:1: the pages' in both
    modes, and the client report's, status colors included."""
    out = []
    page = theme.get("page") or {}
    for mode in ("light", "dark"):
        tokens = {**_PAGE_DEFAULTS[mode], **(page.get(mode) or {})}
        base = tokens["paper"] if _rgba(tokens["paper"]) else "#ffffff"
        for text, background in PAGE_PAIRS:
            ratio = contrast(tokens[text], tokens[background], base)
            if ratio is not None and ratio < 4.5:
                out.append(f"{mode}: {text} on {background} reads at {ratio:.1f}:1 (4.5:1 needed)")
    colors = theme["colors"]
    for text, background in REPORT_PAIRS:
        ratio = contrast(colors[text], colors[background], colors["paper"])
        if ratio is not None and ratio < 4.5:
            out.append(
                f"client report: {text} on {background} reads at {ratio:.1f}:1 (4.5:1 needed)"
            )
    return out
