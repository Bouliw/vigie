"""The look of the client report: colors, fonts, logo and PowerPoint template.

The client report (PowerPoint and PDF, built in the assessment page) and the
page itself take their colors from a theme. Vigie has its own; a pack can give
another one, ``theme.json``::

    {
      "name": "Example",
      "colors": {"primary": "#13212e", "accent": "#1d4f91", "facilitated": "#9f1239", ...},
      "fonts": {"heading": "Arial", "body": "Arial"},
      "min_font_pt": 10,
      "logo": {"file": "theme/logo.png", "box": [828, 20, 96, 28]},
      "footer": "Confidential",
      "pptx": {"template": "theme/template.pptx", "layout": "Title Only",
               "title_box": [36, 24, 888, 48], "content_box": [36, 84, 888, 420]}
    }

Paths are relative to the root of the pack. Boxes are ``[x, y, width, height]``
in points on a 960 x 540 pt slide (16:9). Every value is checked: colors are
``#rrggbb``, font names letters, digits, spaces and hyphens, ``min_font_pt`` from
7 to 12, the logo a PNG of at most 1 MB and the template a PowerPoint file of at
most 15 MB. What the page receives has the files inline (base64), so the page
reads nothing from outside.

The template's master, layouts and theme go into every client report, so what
they keep is checked too (``check_template``): no link to a file or address
outside the deck, no embedded object, ActiveX control or macro.
"""

from __future__ import annotations

import base64
import copy
import io
import re
import struct
import zipfile
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote
from xml.etree import ElementTree

from vigie.assess.questionnaire import ZIP_ERRORS

COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")
FONT = re.compile(r"^[A-Za-z0-9 \-]{1,64}$")
LAYOUT = re.compile(r"^[^\x00-\x1f<>&\"]{1,80}$")
SLIDE = (960.0, 540.0)
MAX_LOGO_BYTES = 1024 * 1024
MAX_TEMPLATE_BYTES = 15 * 1024 * 1024
MIN_FONT_PT = (7, 12)  # what the report's layout can hold: smaller is unreadable, larger overflows
# A template's package, as the page reads it (_restitution.js.j2: unzip).
MAX_TEMPLATE_PARTS = 5000
MAX_TEMPLATE_EXPANDED = 300 * 1024 * 1024
MAX_RELS_BYTES = 5 * 1024 * 1024
RELATIONSHIPS = "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"
# Relationships to what Office runs or loads: embedded objects and packages, ActiveX
# controls, macros. The page leaves them out of a report (templatePptx); a pack may not
# hold them.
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
    }
)
ACTIVE_PART = re.compile(r"(^|/)(embeddings|activeX)/|vbaProject|vbaData", re.IGNORECASE)
STATUSES = ("facilitated", "unpreventable", "partial", "hindered", "unassessed")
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
        "facilitated": "#9f1239",
        "unpreventable": "#c2410c",
        "partial": "#a15c00",
        "hindered": "#0d7a55",
        "unassessed": "#5b6b7b",
        "facilitated_text": "#ffffff",
        "unpreventable_text": "#ffffff",
        "partial_text": "#ffffff",
        "hindered_text": "#ffffff",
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
}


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
    logo = raw.get("logo")
    if logo is not None:
        if not isinstance(logo, dict) or not isinstance(logo.get("file"), str):
            raise ThemeError('logo must be {"file": "...png", "box": [x, y, w, h]}')
        data = read(logo["file"], MAX_LOGO_BYTES)
        width, height = png_size(data)
        theme["logo"] = {
            "png": base64.b64encode(data).decode("ascii"),
            "box": _box(logo.get("box"), "logo.box"),
            "pixels": [width, height],
        }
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
    """
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        raise ThemeError(f"{name}: not a PowerPoint file") from exc
    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_TEMPLATE_PARTS:
            raise ThemeError(f"{name}: more than {MAX_TEMPLATE_PARTS} parts")
        if sum(info.file_size for info in infos) > MAX_TEMPLATE_EXPANDED:
            raise ThemeError(f"{name}: expands to more than {MAX_TEMPLATE_EXPANDED >> 20} MB")
        parts = {info.filename.lower(): info for info in infos}

        def relationships(part: str) -> list[tuple[str, str, bool]]:
            """(type, target, external) of each relationship of ``part`` ("" for the root)."""
            folder, _, base = part.rpartition("/")
            info = parts.get(f"{folder}/_rels/{base}.rels".lstrip("/").lower())
            if info is None:
                return []
            if info.file_size > MAX_RELS_BYTES:
                raise ThemeError(f"{name}: {info.filename} is too large")
            try:
                root = ElementTree.fromstring(archive.read(info))
            except (*ZIP_ERRORS, ElementTree.ParseError) as exc:
                raise ThemeError(f"{name}: {info.filename} is damaged") from exc
            return [
                (
                    rel.get("Type", ""),
                    rel.get("Target", ""),
                    rel.get("TargetMode", "").lower() == "external",
                )
                for rel in root.iter(RELATIONSHIPS)
            ]

        kept: set[str] = set()
        queue = [""]
        presentation = None
        while queue:
            part = queue.pop()
            for kind, target, external in relationships(part):
                short = kind.rsplit("/", 1)[-1]
                where = part or "the package"
                if external:
                    shown = target if len(target) <= 80 else target[:79] + "…"
                    raise ThemeError(
                        f"{name}: {where} links to {shown!r}, outside the file; a template "
                        "may not link to other files or addresses"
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
        types = parts.get("[content_types].xml")
        if types is not None and types.file_size <= MAX_RELS_BYTES:
            try:
                text = archive.read(types).decode("utf-8", "replace")
            except ZIP_ERRORS as exc:
                raise ThemeError(f"{name}: [Content_Types].xml is damaged") from exc
            if "macroenabled" in text.lower():
                raise ThemeError(f"{name}: a presentation with macros, which a template may not be")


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
