"""Packs: a team's own settings for Vigie, made of data only.

A team that uses Vigie in its own engagements needs more than the generic
questionnaire: its colors, font and logo on the app, the reports, the assessment
page and the client report, its PowerPoint template, the interface in its
language or in its own words, the questionnaires it interviews with, the mappings
to MITRE its experts have already checked, and the settings it uses for a given
kind of assessment. A pack carries all of that, so the core of Vigie stays the
same for everyone. Vigie ships none.

A pack is a folder, or a .zip of that folder, with ``vigie-pack.json`` at its
root::

    {
      "pack_format": 1,
      "id": "example",
      "name": "Example pack",
      "version": "1.0.0",
      "description": "...",
      "default_locale": "fr",
      "locales": {"fr": "locales/fr.json", "de": "locales/de.json"},
      "theme": "theme/theme.json",
      "questionnaires": [{"id": "...", "title": "...", "file": "questionnaires/x.csv"}],
      "mappings": ["mappings/library.csv"],
      "keywords": "mappings/keywords.json",
      "presets": [{"id": "...", "title": "...", "rule": "weakest", "sector": "financial",
                   "groups": [], "ai_offense": true, "questionnaire": "..."}],
      "downloads": [{"title": "...", "file": "downloads/interview.xlsx"}]
    }

Every entry but ``pack_format``, ``id`` and ``name`` is optional:

- ``theme`` (a file of the pack, or the same object inline) dresses the pages and
  the client report: see :mod:`vigie.packs.theme`;
- ``default_locale`` is the language the pages open in, until ``--lang`` or the
  user picks another;
- ``locales`` maps a language to a file of texts, by the keys of Vigie's own
  catalogs (``vigie pack messages`` lists them, with their English): a language
  Vigie has (``en``, ``fr``) takes the pack's wording where it gives one, and a
  new language falls back to English for what it leaves out. The manifest's own
  texts (its name and description, the titles and descriptions of its
  questionnaires, presets and downloads, the footer of its theme) are written in
  ``default_locale``; a locale gives them in its language by the keys ``pack.*``
  (:func:`own_texts`);
- ``mappings`` are mapping libraries, as ``vigie assess --links`` reads them
  (:mod:`vigie.assess.links`): their links come before any word is read;
- ``downloads`` are files the assessment page hands out, each checked to do nothing but
  show itself (:mod:`vigie.packs.downloads`).

A pack holds no code: Vigie reads JSON, CSV, Excel, PNG, SVG, JPEG and PowerPoint
files from it, checks each one, and never runs anything. Paths are relative to the
root and stay inside it, with names every system reads the same way (no drive, no
``:``, no device name such as ``NUL``); a folder pack may not hold links or junctions,
a .zip may not hold links, absolute paths or ``..``, and the sizes of the pack, of each
file and of what a .zip expands to are capped, as are the entries of a .zip, counted
before it is opened, and the links of its mapping libraries. Each file is read and
parsed once, and what the pack uses counts against one budget, a file named twice
counting twice: what a pack puts in a page stays within the same cap. A mapping
library may be named once only.

Vigie uses the pack given with ``--pack`` (a folder or a .zip, or the
``vigie-pack.json`` of a folder), else the one named by the
``VIGIE_PACK`` environment variable, else a ``pack`` folder (or ``pack.zip``) in
its data folder, else the one bundled in an app (the ``vigie_pack`` folder next to
the program). A pack in the data folder that cannot be used is left aside with a
warning, so that a bad file there never stops Vigie; the others stop it with the
reason.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from markupsafe import Markup

from vigie import i18n, safeio
from vigie.assess import questionnaire as questionnaires
from vigie.assess.knowledge import default_knowledge, sector_key
from vigie.assess.links import (
    LinkRecord,
    LinksError,
    read_rows,
    records_from_json,
    records_from_rows,
    records_from_workbook,
)
from vigie.assess.questionnaire import ZIP_ERRORS
from vigie.packs.downloads import Checker, DownloadError
from vigie.packs.theme import (
    ThemeError,
    check_theme,
    contrast_warnings,
    default_theme,
    page_css,
    report_theme,
)
from vigie.userdirs import data_dir

PACK_FORMAT = 1
MANIFEST = "vigie-pack.json"
# The manifest of an earlier, unreleased design: refused with how to convert it.
OLD_MANIFEST = "pack.json"
# The keys of a pack's own texts (own_texts), which its locales translate.
OWN = "pack."
ENVIRONMENT = "VIGIE_PACK"
BUNDLED = "vigie_pack"
MAX_PACK_BYTES = 60 * 1024 * 1024  # the whole pack, expanded
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_FILES = 400
MAX_RATIO = 200  # how much a file of a .zip may expand: more is a zip bomb
MAX_MESSAGES = 10000
MAX_MESSAGE = 4000
MAX_ITEMS = 100  # questionnaires, presets, downloads, mapping files, locales
MAX_LINKS = 100_000  # the links of all the mapping libraries of a pack, which every page embeds
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
DOWNLOAD_TYPES = {
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".pdf": "application/pdf",
    ".csv": "text/csv",
    ".md": "text/markdown",
    ".txt": "text/plain",
}

ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
LANG = re.compile(r"^[a-z]{2,3}(?:-[A-Z]{2})?$")
MAX_LOCALE_NAME = 40
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")


class PackError(ValueError):
    """A pack that cannot be used: the message says which file and why."""


@dataclass(frozen=True)
class PackQuestionnaire:
    id: str
    title: str
    description: str
    questionnaire: questionnaires.Questionnaire


@dataclass(frozen=True)
class Preset:
    id: str
    title: str
    description: str = ""
    rule: str = "strongest"
    sector: str = ""
    groups: tuple[str, ...] = ()
    ai_offense: bool = False
    questionnaire: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "rule": self.rule,
            "sector": self.sector,
            "groups": list(self.groups),
            "ai_offense": self.ai_offense,
            "questionnaire": self.questionnaire,
        }


@dataclass(frozen=True)
class Download:
    title: str
    name: str
    data: bytes
    description: str = ""

    @property
    def media_type(self) -> str:
        return DOWNLOAD_TYPES[PurePosixPath(self.name).suffix.lower()]


@dataclass(frozen=True)
class Pack:
    id: str
    name: str
    version: str = ""
    description: str = ""
    default_locale: str = ""
    # language -> catalog key -> text (a plural is {"one": ..., "other": ...})
    locales: dict[str, dict[str, Any]] = field(default_factory=dict)
    locale_names: dict[str, str] = field(default_factory=dict)  # language -> its own name
    theme: dict[str, Any] = field(default_factory=default_theme)
    questionnaires: tuple[PackQuestionnaire, ...] = ()
    library: tuple[LinkRecord, ...] = ()
    keywords: dict[str, Any] | None = None
    presets: tuple[Preset, ...] = ()
    downloads: tuple[Download, ...] = ()
    warnings: tuple[str, ...] = ()
    # The files of the pack Vigie read, by their path in it, the manifest included: all
    # that a copy of the pack needs (an app bundles these and no other).
    files: tuple[str, ...] = ()

    @property
    def lang(self) -> str | None:
        """The language the pages open in, when the pack names one."""
        return self.default_locale or None

    def questionnaire(self, questionnaire_id: str) -> PackQuestionnaire | None:
        return next((q for q in self.questionnaires if q.id == questionnaire_id), None)

    def own_texts(self) -> dict[str, str]:
        """The manifest's own texts by the keys a locale translates them by."""
        return own_texts(
            self.name,
            self.description,
            self.questionnaires,
            self.presets,
            self.downloads,
            self.theme.get("footer", ""),
        )

    def css(self) -> str:
        """The style sheet that applies the pack to the pages, after their own tokens."""
        return page_css(self.theme)

    def template_values(self) -> dict[str, Any]:
        page = self.theme["page"]
        return {
            # Checked values only (colors and font names by pattern): safe in <style>.
            "pack_css": Markup(self.css()),
            "pack_logo": page["logo"] or None,
            "pack_logo_dark": page["logo_dark"] or page["logo"] or None,
            "pack_name": self.name,
        }

    def report_theme(self) -> dict[str, Any]:
        """The theme of the client report, as the assessment page reads it."""
        return report_theme(self.theme)

    def describe(self) -> dict[str, Any]:
        """What the page shows of the pack (no file content)."""
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "default_locale": self.default_locale,
            "locales": sorted(self.locales),
            "presets": [preset.to_dict() for preset in self.presets],
            "questionnaires": [
                {"id": q.id, "title": q.title, "description": q.description}
                for q in self.questionnaires
            ],
            "library": len(self.library),
            "warnings": list(self.warnings),
        }


NO_PACK_VALUES: dict[str, Any] = {
    "pack_css": "",
    "pack_logo": None,
    "pack_logo_dark": None,
    "pack_name": "",
}


def template_values(pack: Pack | None) -> dict[str, Any]:
    """What the templates of the pages take from a pack: its style sheet, logos and name."""
    return pack.template_values() if pack else dict(NO_PACK_VALUES)


def own_texts(
    name: str,
    description: str,
    questionnaires_: Iterable[PackQuestionnaire],
    presets: Iterable[Preset],
    downloads: Iterable[Download],
    footer: str = "",
) -> dict[str, str]:
    """A pack's own texts, in the words of its manifest, by key: ``pack.name``,
    ``pack.presets.<id>.title``, ``pack.downloads.<n>.description`` (n from 1)...,
    and ``pack.footer``, the footer of the client report its theme gives."""
    texts = {f"{OWN}name": name, f"{OWN}description": description, f"{OWN}footer": footer}
    for kind, items in (("questionnaires", questionnaires_), ("presets", presets)):
        for item in items:
            texts[f"{OWN}{kind}.{item.id}.title"] = item.title
            texts[f"{OWN}{kind}.{item.id}.description"] = item.description
    for number, item in enumerate(downloads, 1):
        texts[f"{OWN}downloads.{number}.title"] = item.title
        texts[f"{OWN}downloads.{number}.description"] = item.description
    return {key: value for key, value in texts.items() if value}


def texts_of(pack: Pack | None) -> dict[str, Any]:
    """The arguments of :class:`vigie.i18n.Texts` that layer a pack's texts over Vigie's.

    The manifest's own texts are in its default language, and stand for every language
    that does not translate them (English's layer being the last fallback)."""
    if pack is None:
        return {}
    extra = {lang: dict(values) for lang, values in pack.locales.items()}
    own = pack.own_texts()
    for lang in {i18n.DEFAULT_LANG, pack.default_locale or i18n.DEFAULT_LANG}:
        extra[lang] = {**own, **extra.get(lang, {})}
    return {"extra": extra, "names": pack.locale_names}


# --------------------------------------------------------------------------- reading


class _Files:
    """The files of a pack, read through checks whatever they are stored in.

    A file is read once, however many entries name it. Every file handed out counts
    against a budget of MAX_PACK_BYTES, each time it is used: a download listed thirty
    times would be thirty copies in a page. At most MAX_FILES different files are read,
    from a folder as from a .zip.
    """

    label: str

    def __init__(self) -> None:
        self._read: dict[str, bytes] = {}
        self._parsed: dict[str, Any] = {}
        self._spent = 0

    def read(self, name: str, limit: int = MAX_FILE_BYTES) -> bytes:
        data = self._read.get(name)
        if data is None:
            if len(self._read) >= MAX_FILES:
                raise PackError(f"{name}: the pack uses more than {MAX_FILES} files")
            data = self._load(name, limit)
            self._read[name] = data
        if len(data) > limit:
            raise PackError(f"{name}: larger than {_megabytes(limit)} MB")
        self._spent += len(data)
        if self._spent > MAX_PACK_BYTES:
            raise PackError(
                f"{name}: the files the pack uses add up to more than "
                f"{MAX_PACK_BYTES >> 20} MB (a file used twice counts twice)"
            )
        return data

    def json(self, name: str, limit: int = MAX_FILE_BYTES) -> Any:
        """The JSON of ``name``, parsed once within :func:`vigie.safeio.load_json`'s limits
        (its size, nesting and number of values), and counted as :meth:`read` counts it."""
        data = self.read(name, limit)  # a PackError of its own, kept as it is
        if name not in self._parsed:
            try:
                self._parsed[name] = safeio.load_json(data.decode("utf-8-sig"), max_chars=limit)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise PackError(f"{name}: not valid JSON ({exc})") from exc
            except safeio.LimitError as exc:
                raise PackError(f"{name}: {exc}") from exc
        return self._parsed[name]

    def _load(self, name: str, limit: int) -> bytes:
        """The bytes of ``name``, at most ``limit`` of them, else a PackError."""
        raise NotImplementedError

    @property
    def names(self) -> tuple[str, ...]:
        """The files read so far, by their path in the pack."""
        return tuple(sorted(self._read))


def _megabytes(limit: int) -> int:
    return limit // (1024 * 1024) or 1


# What Windows reads in a path as something else than a name of the folder: a drive or a
# stream (":"), the characters it reserves, and the names of its devices, with or without an
# extension, and with spaces before it (``NUL``, ``con.csv``, ``COM1 .txt``); a name that
# ends with a dot or a space, which it drops, names another file.
_RESERVED_CHARACTERS = re.compile(r'[\x00-\x1f<>"|?*]')
_DEVICE = re.compile(
    r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])[ ]*(?:\..*)?", re.I
)


def _relative(name: object, where: str) -> str:
    """``name`` as a safe relative path inside the pack, or a PackError: the same file of the
    pack on every system."""
    if not isinstance(name, str) or not name or len(name) > 255:
        raise PackError(f"{where}: expected a relative path to a file of the pack")
    if "\\" in name or "\x00" in name:
        raise PackError(f"{where}: {name!r} is not a valid path (use / between folders)")
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or not path.parts
        or any(part in ("", ".", "..") or ":" in part for part in path.parts)
    ):
        raise PackError(f"{where}: {name!r} must stay inside the pack")
    for part in path.parts:
        if _RESERVED_CHARACTERS.search(part) or _DEVICE.fullmatch(part) or part[-1] in ". ":
            raise PackError(
                f'{where}: {name!r} is not a valid path (no < > " | ? * or control '
                "characters, no device name such as NUL, no name ending with a dot or a space)"
            )
    return str(path)


# A reparse point that names another file or folder (a symbolic link, a junction, a mount
# point): the bit Windows sets in their tags ("name surrogate"). Files that a sync client
# keeps in the cloud have other tags, and are files of the pack like any other.
_NAME_SURROGATE = 0x20000000


def is_link(info: os.stat_result) -> bool:
    """Whether :func:`os.lstat` found a link: a symbolic link, or on Windows a junction or any
    other reparse point that leads elsewhere."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0) & _NAME_SURROGATE)


class _Folder(_Files):
    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root.resolve()
        self.label = str(root)

    def _path(self, name: str) -> Path:
        # Every component is checked: a link or a junction anywhere on the way could lead out.
        current = self.root
        for part in PurePosixPath(name).parts:
            current = current / part
            try:
                info = current.lstat()
            except OSError as exc:
                raise PackError(f"{name}: no such file in the pack") from exc
            if is_link(info):
                raise PackError(f"{name}: links are not allowed in a pack")
        if not stat.S_ISREG(info.st_mode):
            raise PackError(f"{name}: not a regular file")
        # And what the walk cannot see (a link of a kind it does not know): where the file is.
        try:
            inside = current.resolve(strict=True).is_relative_to(self.root)
        except OSError as exc:
            raise PackError(f"{name}: no such file in the pack") from exc
        if not inside:
            raise PackError(f"{name}: leads outside the pack, which links may not do")
        return current

    def _load(self, name: str, limit: int) -> bytes:
        path = self._path(name)
        if path.stat().st_size > limit:
            raise PackError(f"{name}: larger than {_megabytes(limit)} MB")
        with path.open("rb") as handle:
            data = handle.read(limit + 1)  # the file may have grown since
        if len(data) > limit:
            raise PackError(f"{name}: larger than {_megabytes(limit)} MB")
        return data


class _Zip(_Files):
    def __init__(self, path: Path) -> None:
        super().__init__()
        self.label = str(path)
        if path.stat().st_size > MAX_PACK_BYTES:
            raise PackError(f"{path.name}: the pack is larger than {MAX_PACK_BYTES >> 20} MB")
        try:
            # Its entries are counted before zipfile reads its index, which costs memory for
            # each one.
            self.zip = safeio.open_zip(path.read_bytes(), max_entries=MAX_FILES)
        except safeio.LimitError as exc:
            raise PackError(f"{path.name}: {exc}") from exc
        except ZIP_ERRORS as exc:
            raise PackError(f"{path.name}: not a zip file, or a damaged one") from exc
        infos = self.zip.infolist()
        if len(infos) > MAX_FILES:
            raise PackError(f"{path.name}: more than {MAX_FILES} files")
        total = 0
        self.files: dict[str, zipfile.ZipInfo] = {}
        infos = [info for info in infos if not info.is_dir() and not _finder_extra(info.filename)]
        prefix = self._prefix(infos)
        for info in infos:
            if not info.filename.startswith(prefix):
                continue  # beside the pack's folder: not part of the pack
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise PackError(f"{info.filename}: links are not allowed in a pack")
            if info.flag_bits & 0x1:
                raise PackError(f"{info.filename}: encrypted files are not allowed in a pack")
            name = info.filename[len(prefix) :]
            name = _relative(name, f"{path.name}: {info.filename}")
            if info.file_size > MAX_FILE_BYTES:
                raise PackError(f"{name}: larger than {MAX_FILE_BYTES >> 20} MB")
            if info.compress_size and info.file_size / info.compress_size > MAX_RATIO:
                raise PackError(f"{name}: expands too much to be a genuine file")
            total += info.file_size
            if total > MAX_PACK_BYTES:
                raise PackError(f"{path.name}: expands to more than {MAX_PACK_BYTES >> 20} MB")
            if name in self.files:
                raise PackError(f"{name}: twice in the pack")
            self.files[name] = info

    @staticmethod
    def _prefix(infos: list[zipfile.ZipInfo]) -> str:
        """A single top folder, as a .zip of a folder often has, is not part of the paths.

        It is the folder that holds the manifest when the root does not: only the files
        under it are the pack's.
        """
        names = [info.filename for info in infos]
        if MANIFEST in names:
            return ""
        tops = {name.split("/", 1)[0] for name in names if "/" in name}
        found = [top + "/" for top in sorted(tops) if f"{top}/{MANIFEST}" in names]
        return found[0] if len(found) == 1 else ""

    def _load(self, name: str, limit: int) -> bytes:
        info = self.files.get(name)
        if info is None:
            raise PackError(f"{name}: no such file in the pack")
        if info.file_size > limit:
            raise PackError(f"{name}: larger than {_megabytes(limit)} MB")
        try:
            with self.zip.open(info) as handle:
                data = handle.read(limit + 1)
        except ZIP_ERRORS as exc:
            raise PackError(f"{name}: damaged in the .zip ({type(exc).__name__})") from exc
        if len(data) > limit:
            raise PackError(f"{name}: larger than declared")
        return data


def _finder_extra(name: str) -> bool:
    """What the Finder of macOS adds to a .zip it makes: not part of the pack (the ``Icon``
    file of a folder with an icon of its own included, whose name ends with a return)."""
    base = PurePosixPath(name).name
    return name.startswith("__MACOSX/") or base.startswith("._") or base == "Icon\r"


def load_pack(path: str | Path) -> Pack:
    """Read and check the pack at ``path`` (a folder or a .zip)."""
    path = Path(path).expanduser()
    if path.name in (MANIFEST, OLD_MANIFEST) and path.is_file():
        path = path.parent  # the manifest names its folder
    if path.is_dir():
        if not (path / MANIFEST).exists() and (path / OLD_MANIFEST).is_file():
            raise PackError(
                f"{path}: this folder holds a {OLD_MANIFEST}, which Vigie no longer reads. Write "
                f"a {MANIFEST} instead: "
                '{"pack_format": 1, "id": "my-pack", "name": <its name>, '
                '"default_locale": <its lang>, "theme": {"light": ..., "dark": ..., '
                '"font": ..., "logo": ..., "logo_dark": ...}}, with the same values '
                "(see docs/packs.md)"
            )
        files: _Files = _Folder(path)
    elif path.is_file():
        files = _Zip(path)
    else:
        raise PackError(f"{path}: no such pack (a folder or a .zip with {MANIFEST})")
    try:
        manifest = files.json(MANIFEST, MAX_MANIFEST_BYTES)
    except PackError as exc:
        raise PackError(f"{files.label}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise PackError(f"{MANIFEST}: expected a JSON object")
    return _Reader(files, manifest).pack()


class _Reader:
    def __init__(self, files: _Files, manifest: dict[str, Any]) -> None:
        self.files = files
        self.manifest = manifest
        self.warnings: list[str] = []

    def pack(self) -> Pack:
        m = self.manifest
        fmt = m.get("pack_format")
        if fmt != PACK_FORMAT:
            if isinstance(fmt, int) and fmt > PACK_FORMAT:
                raise PackError(
                    f"{MANIFEST}: pack_format {fmt} is for a newer Vigie (this one reads "
                    f"{PACK_FORMAT}): update Vigie"
                )
            raise PackError(f"{MANIFEST}: pack_format must be {PACK_FORMAT}")
        pack_id = m.get("id")
        if not isinstance(pack_id, str) or not ID.match(pack_id):
            raise PackError(f"{MANIFEST}: id must be lowercase letters, digits, . _ or -")
        name = self._text(m.get("name"), "name", 80, required=True)
        version = m.get("version", "")
        if version and (not isinstance(version, str) or not VERSION.match(version)):
            raise PackError(f"{MANIFEST}: version {version!r} is not a version number")
        known = {
            "pack_format",
            "id",
            "name",
            "version",
            "description",
            "default_locale",
            "locales",
            "theme",
            "questionnaires",
            "mappings",
            "keywords",
            "presets",
            "downloads",
        }
        for key in sorted(set(m) - known):
            self.warnings.append(f"{MANIFEST}: unknown entry {key!r} ignored")
        description = self._text(m.get("description", ""), "description", 600)
        locale_files = self._locale_files(m.get("locales", {}))
        questionnaires_ = self._questionnaires(m.get("questionnaires", []))
        presets = self._presets(m.get("presets", []), {q.id for q in questionnaires_})
        downloads = self._downloads(m.get("downloads", []))
        theme = self._theme(m.get("theme"))
        self.warnings.extend(f"theme: {warning}" for warning in contrast_warnings(theme))
        own = own_texts(name, description, questionnaires_, presets, downloads, theme["footer"])
        locales, names = self._locales(locale_files, own)
        default_locale = m.get("default_locale", "")
        if default_locale and (
            not isinstance(default_locale, str)
            or (default_locale not in i18n.LANGS and default_locale not in locales)
        ):
            raise PackError(
                f"{MANIFEST}: default_locale {default_locale!r} is neither a language of Vigie "
                f"({', '.join(i18n.LANGS)}) nor one of the pack's locales"
            )
        library = self._library(m.get("mappings", []))
        keywords = self._keywords(m.get("keywords"))
        return Pack(
            id=pack_id,
            name=name,
            version=version,
            description=description,
            default_locale=default_locale,
            locales=locales,
            locale_names=names,
            theme=theme,
            questionnaires=questionnaires_,
            library=library,
            keywords=keywords,
            presets=presets,
            downloads=downloads,
            warnings=tuple(self.warnings),
            files=self.files.names,
        )

    # -- pieces

    def _text(self, value: object, where: str, limit: int, required: bool = False) -> str:
        if value is None or value == "":
            if required:
                raise PackError(f"{MANIFEST}: {where} is required")
            return ""
        if not isinstance(value, str):
            raise PackError(f"{MANIFEST}: {where} must be text")
        if len(value) > limit:
            raise PackError(f"{MANIFEST}: {where} is longer than {limit} characters")
        return value

    def _list(self, value: object, where: str) -> list[Any]:
        if not isinstance(value, list):
            raise PackError(f"{MANIFEST}: {where} must be a list")
        if len(value) > MAX_ITEMS:
            raise PackError(f"{MANIFEST}: {where} has more than {MAX_ITEMS} entries")
        return value

    def _locale_files(self, value: object) -> dict[str, str]:
        """The ``locales`` entry, checked before any file is read: language -> file."""
        if not isinstance(value, dict):
            raise PackError(f"{MANIFEST}: locales must map a language code to a file")
        if len(value) > MAX_ITEMS:
            raise PackError(f"{MANIFEST}: locales has more than {MAX_ITEMS} entries")
        for lang, name in value.items():
            if not isinstance(lang, str) or not LANG.match(lang):
                raise PackError(
                    f"{MANIFEST}: locale {lang!r} must be a language code such as fr or pt-BR"
                )
            _relative(name, f"locales.{lang}")
        return value

    def _locales(
        self, value: dict[str, str], own: dict[str, str]
    ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
        """Each language's texts, by the keys of Vigie's catalogs and of the pack's own
        texts (``own``), checked as the catalogs are (vigie.i18n.check_text); a text that
        fails is left out, with a warning."""
        english = {**i18n.catalog(i18n.NAMESPACES)[i18n.DEFAULT_LANG], **own}
        locales: dict[str, dict[str, Any]] = {}
        names: dict[str, str] = {}
        for lang, name in value.items():
            data = self.files.json(_relative(name, f"locales.{lang}"))
            if not isinstance(data, dict):
                raise PackError(f"{name}: expected a JSON object of text key -> text")
            label = data.get("_name")
            if isinstance(label, str) and 0 < len(label) <= MAX_LOCALE_NAME:
                names[lang] = label
            messages: dict[str, Any] = {}
            unknown = 0
            for key, target in data.items():
                if key.startswith("_") or target in ("", None):
                    continue  # comments, metadata, texts left to translate
                if len(messages) >= MAX_MESSAGES:
                    raise PackError(f"{name}: more than {MAX_MESSAGES} texts")
                if key not in english:
                    unknown += 1
                    continue
                problem = i18n.check_text(key, english[key], target, MAX_MESSAGE)
                if problem:
                    self.warnings.append(f"{name}: {key}: {problem}, left out")
                    continue
                messages[key] = target
            if unknown:
                self.warnings.append(
                    f"{name}: {unknown} key(s) that neither Vigie's catalogs nor the pack "
                    "have, left out (vigie pack messages lists the keys)"
                )
            locales[lang] = messages
        return locales, names

    def _theme(self, value: object) -> dict[str, Any]:
        """The theme: a file of the pack, or the same object in the manifest."""
        if value is None:
            return default_theme()
        if isinstance(value, dict):
            name, raw = MANIFEST, value
            where = f"{MANIFEST}: theme"
        else:
            name = _relative(value, "theme")
            raw = self.files.json(name)
            where = name
        try:
            return check_theme(
                raw,
                lambda path, limit: self.files.read(_relative(path, f"{where}: {path}"), limit),
            )
        except ThemeError as exc:
            raise PackError(f"{where}: {exc}") from exc

    def _questionnaires(self, value: object) -> tuple[PackQuestionnaire, ...]:
        found: list[PackQuestionnaire] = []
        for index, item in enumerate(self._list(value, "questionnaires")):
            where = f"questionnaires[{index}]"
            if not isinstance(item, dict):
                raise PackError(f"{MANIFEST}: {where} must be an object")
            qid = item.get("id")
            if not isinstance(qid, str) or not ID.match(qid):
                raise PackError(f"{MANIFEST}: {where}.id must be lowercase letters and digits")
            if any(q.id == qid for q in found):
                raise PackError(f"{MANIFEST}: questionnaire {qid!r} twice")
            name = _relative(item.get("file"), f"{where}.file")
            title = self._text(item.get("title"), f"{where}.title", 160, required=True)
            try:
                parsed = questionnaires.parse_bytes(
                    self.files.read(name), PurePosixPath(name).name, unmapped_ok=True
                )
            except questionnaires.QuestionnaireError as exc:
                raise PackError(f"{name}: {exc}") from exc
            parsed.title = title
            parsed.source = f"{qid}"
            found.append(
                PackQuestionnaire(
                    qid, title, self._text(item.get("description", ""), where, 600), parsed
                )
            )
        return tuple(found)

    def _library(self, value: object) -> tuple[LinkRecord, ...]:
        """The links of the pack's mapping libraries, read as ``--links`` reads them (JSON,
        Excel, else CSV; the wide format of a library, one row per control wording, too),
        each link that does not say who made it coming from the library. Each file is named
        once, and the links of all of them are at most MAX_LINKS: every page carries them."""
        names = [value] if isinstance(value, str) else self._list(value, "mappings")
        records: list[LinkRecord] = []
        seen: set[str] = set()
        for index, name in enumerate(names):
            name = _relative(name, f"mappings[{index}]")
            if name in seen:
                raise PackError(f"{MANIFEST}: mappings names {name} twice")
            seen.add(name)
            suffix = PurePosixPath(name).suffix.lower()
            try:
                if suffix == ".json":
                    found = records_from_json(self.files.json(name), name, library=True)
                elif suffix in (".xlsx", ".xlsm"):
                    found = records_from_workbook(self.files.read(name), name, library=True)
                else:
                    found = records_from_rows(read_rows(self.files.read(name)), name, library=True)
            except LinksError as exc:
                message = str(exc)
                raise PackError(message if name in message else f"{name}: {message}") from exc
            records.extend(found)
            if len(records) > MAX_LINKS:
                raise PackError(
                    f"{name}: the pack's mapping libraries hold more than {MAX_LINKS:,} links"
                )
        return tuple(records)

    def _keywords(self, value: object) -> dict[str, Any] | None:
        if value is None:
            return None
        name = _relative(value, "keywords")
        data = self.files.json(name)
        if not isinstance(data, dict):
            raise PackError(f"{name}: expected the shape of keywords.json")
        clean: dict[str, Any] = {}
        for key in ("context", "model_words", "offense"):
            terms = data.get(key, [])
            if not isinstance(terms, list) or not all(isinstance(t, str) for t in terms):
                raise PackError(f"{name}: {key} must be a list of words")
            clean[key] = [t[:200] for t in terms[:2000]]
        mitigations = data.get("mitigations", {})
        if not isinstance(mitigations, dict):
            raise PackError(f"{name}: mitigations must map an id to its terms")
        clean["mitigations"] = {}
        for mitigation_id, entry in list(mitigations.items())[:2000]:
            if not questionnaires.MITIGATION_ID.fullmatch(str(mitigation_id)):
                raise PackError(f"{name}: {mitigation_id!r} is not a MITRE mitigation id")
            terms = entry.get("terms", []) if isinstance(entry, dict) else None
            if not isinstance(terms, list) or not all(isinstance(t, str) for t in terms):
                raise PackError(f"{name}: {mitigation_id}.terms must be a list of words")
            clean["mitigations"][mitigation_id.upper()] = {
                "terms": [t[:200] for t in terms[:500]],
                "ai": bool(entry.get("ai")),
            }
        return clean

    def _presets(self, value: object, questionnaire_ids: set[str]) -> tuple[Preset, ...]:
        presets: list[Preset] = []
        for index, item in enumerate(self._list(value, "presets")):
            where = f"presets[{index}]"
            if not isinstance(item, dict):
                raise PackError(f"{MANIFEST}: {where} must be an object")
            pid = item.get("id")
            if not isinstance(pid, str) or not ID.match(pid):
                raise PackError(f"{MANIFEST}: {where}.id must be lowercase letters and digits")
            rule = item.get("rule", "strongest")
            if rule not in ("strongest", "weakest"):
                raise PackError(f"{MANIFEST}: {where}.rule must be strongest or weakest")
            groups = item.get("groups", [])
            if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups):
                raise PackError(f"{MANIFEST}: {where}.groups must be a list of group names")
            questionnaire_id = item.get("questionnaire", "") or ""
            if questionnaire_id and questionnaire_id not in questionnaire_ids:
                raise PackError(
                    f"{MANIFEST}: {where}.questionnaire {questionnaire_id!r} is not in the pack"
                )
            ai_offense = item.get("ai_offense", False)
            if not isinstance(ai_offense, bool):
                raise PackError(f"{MANIFEST}: {where}.ai_offense must be true or false")
            sector = self._text(item.get("sector", ""), f"{where}.sector", 40).strip()
            if sector:
                # Its key, as the page needs it: "Healthcare" or "health" name "healthcare".
                # A sector ATT&CK does not know is kept, for vigie pack check to report.
                sector = sector_key(sector, default_knowledge().sectors) or sector
            presets.append(
                Preset(
                    id=pid,
                    title=self._text(item.get("title"), f"{where}.title", 120, required=True),
                    description=self._text(item.get("description", ""), where, 600),
                    rule=rule,
                    sector=sector,
                    groups=tuple(g[:80] for g in groups[:50]),
                    ai_offense=ai_offense,
                    questionnaire=questionnaire_id,
                )
            )
        return tuple(presets)

    def _downloads(self, value: object) -> tuple[Download, ...]:
        found: list[Download] = []
        checker = Checker()  # each file once, and one budget for the pack
        for index, item in enumerate(self._list(value, "downloads")):
            where = f"downloads[{index}]"
            if not isinstance(item, dict):
                raise PackError(f"{MANIFEST}: {where} must be an object")
            name = _relative(item.get("file"), f"{where}.file")
            suffix = PurePosixPath(name).suffix.lower()
            if suffix not in DOWNLOAD_TYPES:
                raise PackError(f"{name}: a download is one of {', '.join(sorted(DOWNLOAD_TYPES))}")
            data = self.files.read(name, MAX_DOWNLOAD_BYTES)
            try:
                checker.check(name, data)
            except DownloadError as exc:
                raise PackError(str(exc)) from exc
            found.append(
                Download(
                    title=self._text(item.get("title"), f"{where}.title", 120, required=True),
                    name=PurePosixPath(name).name,
                    data=data,
                    description=self._text(item.get("description", ""), where, 600),
                )
            )
        return tuple(found)


# --------------------------------------------------------------------------- which pack


def bundled_pack_path() -> Path | None:
    """The pack bundled in a standalone app, if it has one."""
    base = getattr(sys, "_MEIPASS", None)
    if not base:
        return None
    path = Path(base) / BUNDLED
    return path if (path / MANIFEST).is_file() else None


def installed_pack_path() -> Path | None:
    """The pack in Vigie's data folder: a ``pack`` folder, else a ``pack.zip``."""
    folder = data_dir() / "pack"
    if folder.is_dir() and ((folder / MANIFEST).exists() or (folder / OLD_MANIFEST).exists()):
        return folder
    archive = data_dir() / "pack.zip"
    return archive if archive.is_file() else None


def find_pack(explicit: str | Path | None = None) -> Pack | None:
    """The pack to use: ``explicit`` (``--pack``), else ``VIGIE_PACK``, else the data folder's,
    else the app's own.

    A pack named by the first two, or bundled, that cannot be used raises
    :class:`PackError`; one found in the data folder is left aside with a warning, so that
    a bad file there never stops Vigie.
    """
    if explicit:
        return load_pack(explicit)
    env = os.environ.get(ENVIRONMENT, "").strip()
    if env:
        return load_pack(env)
    installed = installed_pack_path()
    if installed is not None:
        try:
            return load_pack(installed)
        except (PackError, OSError) as exc:
            # The error quotes the pack: shown as text, never as escape sequences.
            warning = safeio.visible(
                f"the pack in {installed} is not applied: {exc}", one_line=True
            )
            print(f"warning: {warning}", file=sys.stderr)
            return None
    bundled = bundled_pack_path()
    return load_pack(bundled) if bundled is not None else None


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
