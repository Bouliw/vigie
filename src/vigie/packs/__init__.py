"""Packs: a team's own settings for Vigie, made of data only.

A team that uses Vigie in its own engagements needs more than the generic
questionnaire: its colors and logo on the client report, its PowerPoint
template, the interface in its language, the questionnaires it interviews
with, the mappings to MITRE its experts have already checked, and the settings
it uses for a given kind of assessment. A pack carries all of that, so the core
of Vigie stays the same for everyone.

A pack is a folder, or a .zip of that folder, with ``vigie-pack.json`` at its
root::

    {
      "pack_format": 1,
      "id": "example",
      "name": "Example pack",
      "version": "1.0.0",
      "description": "...",
      "default_locale": "fr",
      "locales": {"fr": "locales/fr.json"},
      "theme": "theme/theme.json",
      "questionnaires": [{"id": "...", "title": "...", "file": "questionnaires/x.csv"}],
      "mappings": ["mappings/library.csv"],
      "keywords": "mappings/keywords.json",
      "presets": [{"id": "...", "title": "...", "rule": "weakest", "sector": "financial",
                   "groups": [], "ai_offense": true, "questionnaire": "..."}],
      "downloads": [{"title": "...", "file": "downloads/interview.xlsx"}]
    }

Every entry but ``pack_format``, ``id`` and ``name`` is optional. A pack holds
no code: Vigie reads JSON, CSV, Excel, PNG and PowerPoint files from it, checks
each one, and never runs anything. Paths are relative to the root and stay
inside it; a .zip may not hold links, absolute paths or ``..``, and the sizes of
the pack, of each file and of what a .zip expands to are capped. Each file is
read once, and what the pack uses counts against one budget, a file named twice
counting twice: what a pack puts in a page stays within the same cap.

Vigie uses the pack given with ``--pack``, else the one named by the
``VIGIE_PACK`` environment variable, else the one bundled in an app (the
``vigie_pack`` folder next to the program).
"""

from __future__ import annotations

import base64
import io
import json
import os
import re
import stat
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from vigie.assess import questionnaire as questionnaires
from vigie.assess.knowledge import default_knowledge, sector_key
from vigie.assess.library import LibraryError, MappingLibrary, parse_library
from vigie.assess.questionnaire import ZIP_ERRORS
from vigie.packs.theme import ThemeError, check_theme, default_theme

PACK_FORMAT = 1
MANIFEST = "vigie-pack.json"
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
VERSION = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
PARAGRAPH_KEY = re.compile(r"^[a-z]+(?:\.[a-z]+)+$")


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
    locales: dict[str, dict[str, str]] = field(default_factory=dict)
    theme: dict[str, Any] = field(default_factory=default_theme)
    questionnaires: tuple[PackQuestionnaire, ...] = ()
    library: MappingLibrary = field(default_factory=MappingLibrary)
    keywords: dict[str, Any] | None = None
    presets: tuple[Preset, ...] = ()
    downloads: tuple[Download, ...] = ()
    warnings: tuple[str, ...] = ()

    def questionnaire(self, questionnaire_id: str) -> PackQuestionnaire | None:
        return next((q for q in self.questionnaires if q.id == questionnaire_id), None)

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

    def _load(self, name: str, limit: int) -> bytes:
        """The bytes of ``name``, at most ``limit`` of them, else a PackError."""
        raise NotImplementedError


def _megabytes(limit: int) -> int:
    return limit // (1024 * 1024) or 1


def _relative(name: object, where: str) -> str:
    """``name`` as a safe relative path inside the pack, or a PackError."""
    if not isinstance(name, str) or not name or len(name) > 255:
        raise PackError(f"{where}: expected a relative path to a file of the pack")
    if "\\" in name or "\x00" in name:
        raise PackError(f"{where}: {name!r} is not a valid path (use / between folders)")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise PackError(f"{where}: {name!r} must stay inside the pack")
    if re.match(r"^[A-Za-z]:", path.parts[0]):
        raise PackError(f"{where}: {name!r} must stay inside the pack")
    return str(path)


class _Folder(_Files):
    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root.resolve()
        self.label = str(root)

    def _path(self, name: str) -> Path:
        path = self.root.joinpath(*PurePosixPath(name).parts)
        # Every component is checked: a link anywhere on the way could lead out.
        current = self.root
        for part in PurePosixPath(name).parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError as exc:
                raise PackError(f"{name}: no such file in the pack") from exc
            if stat.S_ISLNK(info.st_mode):
                raise PackError(f"{name}: links are not allowed in a pack")
        if not stat.S_ISREG(path.lstat().st_mode):
            raise PackError(f"{name}: not a regular file")
        return path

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
            self.zip = zipfile.ZipFile(io.BytesIO(path.read_bytes()))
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
    """What the Finder of macOS adds to a .zip it makes: not part of the pack."""
    return name.startswith("__MACOSX/") or PurePosixPath(name).name.startswith("._")


def load_pack(path: str | Path) -> Pack:
    """Read and check the pack at ``path`` (a folder or a .zip)."""
    path = Path(path).expanduser()
    if path.is_dir():
        files: _Files = _Folder(path)
    elif path.is_file():
        files = _Zip(path)
    else:
        raise PackError(f"{path}: no such pack (a folder or a .zip with {MANIFEST})")
    try:
        manifest = _json(files, MANIFEST, MAX_MANIFEST_BYTES)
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
        locales = self._locales(m.get("locales", {}))
        default_locale = m.get("default_locale", "")
        if default_locale and default_locale != "en" and default_locale not in locales:
            raise PackError(f"{MANIFEST}: default_locale {default_locale!r} has no locale file")
        questionnaires_ = self._questionnaires(m.get("questionnaires", []))
        presets = self._presets(m.get("presets", []), {q.id for q in questionnaires_})
        return Pack(
            id=pack_id,
            name=name,
            version=version,
            description=self._text(m.get("description", ""), "description", 600),
            default_locale=default_locale,
            locales=locales,
            theme=self._theme(m.get("theme")),
            questionnaires=questionnaires_,
            library=self._library(m.get("mappings", [])),
            keywords=self._keywords(m.get("keywords")),
            presets=presets,
            downloads=self._downloads(m.get("downloads", [])),
            warnings=tuple(self.warnings),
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

    def _locales(self, value: object) -> dict[str, dict[str, str]]:
        if not isinstance(value, dict):
            raise PackError(f"{MANIFEST}: locales must map a language code to a file")
        if len(value) > MAX_ITEMS:
            raise PackError(f"{MANIFEST}: locales has more than {MAX_ITEMS} entries")
        locales: dict[str, dict[str, str]] = {}
        for lang, name in value.items():
            if not isinstance(lang, str) or not LANG.match(lang) or lang == "en":
                raise PackError(
                    f"{MANIFEST}: locale {lang!r} must be a language code such as fr or pt-BR "
                    "(English is built in)"
                )
            where = f"locales.{lang}"
            data = _json(self.files, _relative(name, where))
            if not isinstance(data, dict):
                raise PackError(f"{name}: expected a JSON object of English text -> translation")
            messages: dict[str, str] = {}
            for source, target in data.items():
                if source.startswith("_"):
                    continue  # comments and metadata
                if not isinstance(target, str) or not target:
                    continue
                if len(messages) >= MAX_MESSAGES:
                    raise PackError(f"{name}: more than {MAX_MESSAGES} messages")
                if len(source) > MAX_MESSAGE or len(target) > MAX_MESSAGE:
                    self.warnings.append(f"{name}: a message longer than {MAX_MESSAGE} skipped")
                    continue
                # A paragraph (key such as "method.path") gets its values by name; any other
                # text must keep the placeholders of its English source.
                if not PARAGRAPH_KEY.match(source) and set(PLACEHOLDER.findall(source)) != set(
                    PLACEHOLDER.findall(target)
                ):
                    self.warnings.append(
                        f"{name}: the translation of {source[:60]!r} does not keep its "
                        "{placeholders}: skipped"
                    )
                    continue
                messages[source] = target
            locales[lang] = messages
        return locales

    def _theme(self, value: object) -> dict[str, Any]:
        if value is None:
            return default_theme()
        name = _relative(value, "theme")
        raw = _json(self.files, name)
        try:
            return check_theme(
                raw, lambda path, limit: self.files.read(_relative(path, name), limit)
            )
        except ThemeError as exc:
            raise PackError(f"{name}: {exc}") from exc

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

    def _library(self, value: object) -> MappingLibrary:
        names = [value] if isinstance(value, str) else self._list(value, "mappings")
        library = MappingLibrary()
        for index, name in enumerate(names):
            name = _relative(name, f"mappings[{index}]")
            data = self.files.read(name)
            try:
                library = library.merged(parse_library(_text_of(data), name))
            except LibraryError as exc:
                raise PackError(str(exc)) from exc
        self.warnings.extend(library.warnings)
        return library

    def _keywords(self, value: object) -> dict[str, Any] | None:
        if value is None:
            return None
        name = _relative(value, "keywords")
        data = _json(self.files, name)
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
        for index, item in enumerate(self._list(value, "downloads")):
            where = f"downloads[{index}]"
            if not isinstance(item, dict):
                raise PackError(f"{MANIFEST}: {where} must be an object")
            name = _relative(item.get("file"), f"{where}.file")
            suffix = PurePosixPath(name).suffix.lower()
            if suffix not in DOWNLOAD_TYPES:
                raise PackError(f"{name}: a download is one of {', '.join(sorted(DOWNLOAD_TYPES))}")
            found.append(
                Download(
                    title=self._text(item.get("title"), f"{where}.title", 120, required=True),
                    name=PurePosixPath(name).name,
                    data=self.files.read(name, MAX_DOWNLOAD_BYTES),
                    description=self._text(item.get("description", ""), where, 600),
                )
            )
        return tuple(found)


def _text_of(data: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


def _json(files: _Files, name: str, limit: int = MAX_FILE_BYTES) -> Any:
    data = files.read(name, limit)  # a PackError of its own, kept as it is
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PackError(f"{name}: not valid JSON ({exc})") from exc
    except RecursionError as exc:
        raise PackError(f"{name}: not valid JSON (nested too deeply)") from exc


# --------------------------------------------------------------------------- which pack


def bundled_pack_path() -> Path | None:
    """The pack bundled in a standalone app, if it has one."""
    base = getattr(sys, "_MEIPASS", None)
    if not base:
        return None
    path = Path(base) / BUNDLED
    return path if (path / MANIFEST).is_file() else None


def find_pack(explicit: str | Path | None = None) -> Path | None:
    """Which pack to use: ``--pack``, then ``VIGIE_PACK``, then the bundled one."""
    if explicit:
        return Path(explicit)
    env = os.environ.get(ENVIRONMENT, "").strip()
    if env:
        return Path(env)
    return bundled_pack_path()


def active_pack(explicit: str | Path | None = None) -> Pack | None:
    path = find_pack(explicit)
    return load_pack(path) if path else None


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
