"""Brand packs: an organization's colors, font and logo for the app and the HTML pages.

A pack is a folder holding a ``pack.json`` (and the logo files it names), kept apart from
Vigie: Vigie itself ships none. It is picked, in this order, by ``--pack PATH``, by the
``VIGIE_PACK`` environment variable, or by a ``pack`` folder in Vigie's data folder.

``pack.json``::

    {
      "name": "Example Corp",
      "light": {"accent": "#0b5fff", "paper": "#f6f6f6", "ink": "#000000"},
      "dark": {"accent": "#7fb0ff", "paper": "#0b1a33", "ink": "#ffffff"},
      "font": "\\"Example Sans\\", \\"Segoe UI\\", Arial, sans-serif",
      "logo": "logo.svg",
      "logo_dark": "logo-white.svg",
      "lang": "fr"
    }

Every key is optional. ``light`` and ``dark`` override the design tokens of the pages
(``_tokens.css.j2``) by name; only colors are accepted, written as hexadecimal or as
``rgb()``/``rgba()``/``hsl()``/``hsla()``. ``font`` replaces the text font; ``logo`` and
``logo_dark`` (SVG, PNG or JPEG, 256 KB at most, inside the pack folder) show beside the
name of Vigie; ``lang`` is the language the pages open in until the user picks one.

A pack only changes how the pages look. It is read as data, never run: its values are
checked against strict patterns before they reach a style sheet, and its logos are shown
as images, where an SVG cannot run scripts or load anything.
"""

from __future__ import annotations

import base64
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from markupsafe import Markup

from vigie.i18n import normalize_lang
from vigie.userdirs import data_dir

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
# One way only to read each color, so that a wrong value fails at once (no backtracking).
_NUMBER = r"-?(?:\d+(?:\.\d+)?|\.\d+)(?:%|deg)?"
_SEPARATOR = r"(?:\s*[,/]\s*|\s+)"
COLOR = re.compile(
    r"#[0-9a-fA-F]{3,4}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}"
    rf"|(?:rgba?|hsla?)\(\s*{_NUMBER}(?:{_SEPARATOR}{_NUMBER}){{2,3}}\s*\)"
)
MAX_COLOR = 64
FONT = re.compile(r"[A-Za-z0-9 ,\"'\-]{1,300}")
LOGO_TYPES = {
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
}
MAX_LOGO = 256 * 1024
MAX_PACK = 64 * 1024
KEYS = {"name", "light", "dark", "font", "logo", "logo_dark", "lang", "notes"}
# Text and its background, checked for a contrast of at least 4.5:1 (WCAG 2.1 AA).
PAIRS = (("ink", "paper"), ("ink", "surface"), ("muted", "surface"), ("accent-on", "accent"))


class PackError(ValueError):
    """A pack that cannot be used, and why."""


@dataclass
class Pack:
    name: str = ""
    light: dict[str, str] = field(default_factory=dict)
    dark: dict[str, str] = field(default_factory=dict)
    font: str = ""
    logo: str = ""  # a data: URI
    logo_dark: str = ""
    lang: str | None = None
    warnings: list[str] = field(default_factory=list)

    def css(self) -> str:
        """The style sheet that applies the pack, after the pages' own tokens."""
        out = []
        light = _declarations(self.light)
        if self.font:
            light += f"\n  --font: {self.font};"
        if light:
            out.append(f":root {{{light}\n}}")
        dark = _declarations(self.dark)
        if dark:
            system = ':root:not([data-theme="light"])'
            out.append(f"@media (prefers-color-scheme: dark) {{\n{system} {{{dark}\n}}\n}}")
            out.append(f':root[data-theme="dark"] {{{dark}\n}}')
        return "\n".join(out)

    def template_values(self) -> dict[str, Any]:
        return {
            # Checked values only (COLOR, FONT): safe inside <style> as they are.
            "pack_css": Markup(self.css()),
            "pack_logo": self.logo or None,
            "pack_logo_dark": self.logo_dark or self.logo or None,
            "pack_name": self.name,
        }


NO_PACK_VALUES: dict[str, Any] = {
    "pack_css": "",
    "pack_logo": None,
    "pack_logo_dark": None,
    "pack_name": "",
}


def _declarations(tokens: dict[str, str]) -> str:
    return "".join(f"\n  --{name}: {value};" for name, value in tokens.items())


def _colors(raw: Any, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PackError(f"{where} must be an object of colors")
    out = {}
    for name, value in raw.items():
        if name not in TOKENS:
            raise PackError(f"{where}: unknown token {name!r}; known: {', '.join(TOKENS)}")
        if (
            not isinstance(value, str)
            or len(value) > MAX_COLOR
            or not COLOR.fullmatch(value.strip())
        ):
            raise PackError(f"{where}.{name}: {value!r} is not a color (#rrggbb, rgb(), hsl())")
        out[name] = value.strip()
    return out


def _logo(folder: Path, value: Any, where: str) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str):
        raise PackError(f"{where} must be a file name")
    path = (folder / value).resolve()
    if folder.resolve() not in path.parents:
        raise PackError(f"{where}: {value!r} is outside the pack folder")
    kind = LOGO_TYPES.get(path.suffix.lower())
    if kind is None:
        raise PackError(f"{where}: only SVG, PNG and JPEG logos are shown")
    if not path.is_file():
        raise PackError(f"{where}: no file {value!r} in the pack")
    if path.stat().st_size > MAX_LOGO:
        raise PackError(f"{where}: the logo is larger than {MAX_LOGO // 1024} KB")
    data = path.read_bytes()
    return f"data:{kind};base64,{base64.b64encode(data).decode('ascii')}"


def load_pack(path: str | Path) -> Pack:
    """Read and check the pack at ``path`` (its folder, or its ``pack.json``)."""
    path = Path(path).expanduser()
    file = path / "pack.json" if path.is_dir() else path
    if not file.is_file():
        raise PackError(f"no pack.json at {path}")
    if file.stat().st_size > MAX_PACK:
        raise PackError("pack.json is too large")
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"pack.json cannot be read: {exc}") from exc
    if not isinstance(data, dict):
        raise PackError("pack.json must hold an object")
    unknown = set(data) - KEYS
    if unknown:
        raise PackError(f"unknown keys in pack.json: {', '.join(sorted(unknown))}")
    font = data.get("font") or ""
    if font and (
        not isinstance(font, str)
        or not FONT.fullmatch(font)
        or font.count('"') % 2
        or font.count("'") % 2
    ):
        raise PackError("font must be a list of font names, letters, digits and quotes only")
    lang = data.get("lang")
    if lang is not None and normalize_lang(lang) is None:
        raise PackError(f"lang {lang!r} is not a language of Vigie (en, fr)")
    name = data.get("name") or ""
    if not isinstance(name, str) or len(name) > 80:
        raise PackError("name must be a short text")
    pack = Pack(
        name=name,
        light=_colors(data.get("light"), "light"),
        dark=_colors(data.get("dark"), "dark"),
        font=font,
        logo=_logo(file.parent, data.get("logo"), "logo"),
        logo_dark=_logo(file.parent, data.get("logo_dark"), "logo_dark"),
        lang=normalize_lang(lang) if lang else None,
    )
    pack.warnings = contrast_warnings(pack)
    return pack


def find_pack(explicit: str | Path | None = None) -> Pack | None:
    """The pack to use: ``explicit``, else ``VIGIE_PACK``, else the data folder's ``pack``.

    An explicit or environment pack that is wrong raises :class:`PackError`; a pack found
    in the data folder that is wrong is skipped, so a bad file there never stops Vigie.
    """
    if explicit:
        return load_pack(explicit)
    if os.environ.get("VIGIE_PACK"):
        return load_pack(os.environ["VIGIE_PACK"])
    installed = data_dir() / "pack"
    if (installed / "pack.json").is_file():
        try:
            return load_pack(installed)
        except PackError as exc:
            print(f"warning: brand pack in {installed} not applied: {exc}", file=sys.stderr)
            return None
    return None


def template_values(pack: Pack | None) -> dict[str, Any]:
    return pack.template_values() if pack else dict(NO_PACK_VALUES)


# --- Contrast ------------------------------------------------------------------------

_DEFAULTS = {
    "light": {"paper": "#f1f4f7", "surface": "#ffffff", "ink": "#13212e", "muted": "#5a6b7c",
              "accent": "#1d4f91", "accent-on": "#ffffff"},
    "dark": {"paper": "#0d1721", "surface": "#132130", "ink": "#e4eaf0", "muted": "#93a4b5",
             "accent": "#8db8f2", "accent-on": "#0d1721"},
}  # fmt: skip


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


def contrast_warnings(pack: Pack) -> list[str]:
    """The text and background pairs of a pack that read below 4.5:1."""
    out = []
    for mode in ("light", "dark"):
        tokens = {**_DEFAULTS[mode], **getattr(pack, mode)}
        base = tokens["paper"] if _rgba(tokens["paper"]) else "#ffffff"
        for text, background in PAIRS:
            ratio = contrast(tokens[text], tokens[background], base)
            if ratio is not None and ratio < 4.5:
                out.append(f"{mode}: {text} on {background} reads at {ratio:.1f}:1 (4.5:1 needed)")
    return out
