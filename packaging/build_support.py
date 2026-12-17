"""What packaging/vigie.spec reads from its environment, kept apart so that tests can import it.

- ``VIGIE_BUNDLE_PACK``: a pack directory (``vigie-pack.json`` at its root) whose files, those Vigie
  reads when it loads the pack, are copied into the app as ``vigie_pack/``, where Vigie looks for a
  bundled pack.
- ``VIGIE_CODESIGN_IDENTITY`` (macOS): the identity that signs every binary of the app and the app
  itself, with the hardened runtime and a secure timestamp; without it the app is signed ad hoc.
- ``VIGIE_ENTITLEMENTS_FILE`` (macOS): the entitlements of that signature;
  packaging/entitlements.plist when not set.
"""

from __future__ import annotations

import json
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path, PurePosixPath

PACK_MANIFEST = "vigie-pack.json"
BUNDLED_PACK = "vigie_pack"
# A pack holds a few questionnaires, mappings, locales and a theme (a slide template at most): these
# limits only stop a wrong directory from ending up in the app.
MAX_PACK_FILES = 2000
MAX_PACK_BYTES = 64 * 2**20
# The types of the files Vigie reads from a pack (JSON, CSV and text, Excel, logos in PNG, SVG or
# JPEG, PowerPoint) and of those it hands out as downloads (Word, PDF, Markdown): data, nothing
# that runs.
DATA_SUFFIXES = frozenset(
    {".csv", ".docx", ".jpeg", ".jpg", ".json", ".md", ".pdf", ".png", ".potx", ".pptx", ".svg",
     ".tsv", ".txt", ".xlsm", ".xlsx"}
)  # fmt: skip
# How programs start: Mach-O (thin and universal, either byte order), Windows PE and ELF.
# PyInstaller takes such a file for a library of the app, whatever its name, and signs it with the
# app on macOS.
PROGRAM_MAGICS = (
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
    b"MZ", b"\x7fELF",
)  # fmt: skip


class BuildError(ValueError):
    """A setting of the build that cannot be used, with the reason."""


def find_pack(path: Path) -> Path:
    """The pack at ``path``: ``path`` itself, or its only subdirectory, with a manifest."""
    if path.is_symlink() or not path.is_dir():
        raise BuildError(f"the pack {path} is not a directory")
    if (path / PACK_MANIFEST).exists():
        return path
    children = [child for child in path.iterdir() if not child.name.startswith(".")]
    if len(children) == 1 and children[0].is_dir() and (children[0] / PACK_MANIFEST).exists():
        return find_pack(children[0])
    raise BuildError(f"no {PACK_MANIFEST} at the root of the pack {path}")


def pack_files(path: Path) -> tuple[Path, list[Path]]:
    """The pack directory at ``path`` and the files to bundle from it, relative to it.

    The pack is loaded by Vigie itself (vigie.packs.load_pack), with every check it makes, and the
    files it read doing so, the manifest included, are those bundled: one list for Vigie and the
    build, whatever shape the manifest gives them (a theme inline or in a file, a logo given as a
    file name or as an object, the dark logo). Any other file of the directory stays out of the
    app. Each one is checked again as data: a regular file reached through no link or junction (a
    link could pull any file of the build machine into the app), of a type that Vigie reads or
    hands out, and not a program; all of them within the size limits.
    """
    root = find_pack(path)
    try:
        from vigie.packs import PackError, load_pack
    except ImportError as exc:
        raise BuildError("bundling a pack needs Vigie installed (pip install .)") from exc
    try:
        names = [PurePosixPath(name) for name in load_pack(root).files]
    except (PackError, OSError) as exc:
        raise BuildError(f"the pack {root} cannot be used: {exc}") from exc
    if len(names) > MAX_PACK_FILES:
        raise BuildError(
            f"the pack is larger than {MAX_PACK_FILES} files: is {root} the right directory?"
        )
    total = 0
    for name in names:
        file = _entry(root, name)
        if name.suffix.lower() not in DATA_SUFFIXES:
            raise BuildError(
                f"{name}: a pack holds data only, files of type {', '.join(sorted(DATA_SUFFIXES))}"
            )
        with file.open("rb") as handle:
            if handle.read(4).startswith(PROGRAM_MAGICS):
                raise BuildError(f"{name}: a program, which a pack may not hold")
        total += file.lstat().st_size
        if total > MAX_PACK_BYTES:
            raise BuildError(
                f"the pack is larger than {MAX_PACK_BYTES // 2**20} MB: is {root} the right "
                "directory?"
            )
    return root, [Path(*name.parts) for name in names]


def _entry(root: Path, name: PurePosixPath) -> Path:
    """The regular file ``name`` of the pack, reached through no link or junction, and inside it."""
    from vigie.packs import is_link

    current = root
    for part in name.parts:
        current = current / part
        try:
            info = current.lstat()
        except OSError as exc:
            raise BuildError(f"the pack has no file {name}") from exc
        if is_link(info):
            raise BuildError(f"the pack holds a symbolic link or a junction: {name}")
    if not stat.S_ISREG(info.st_mode):
        raise BuildError(f"the pack holds something that is not a file: {name}")
    if not current.resolve(strict=True).is_relative_to(root.resolve()):
        raise BuildError(f"the pack's file {name} lies outside it")
    return current


def pack_datas(path: Path) -> list[tuple[str, str]]:
    """PyInstaller ``datas`` entries that copy the pack at ``path`` into ``vigie_pack/``."""
    root, files = pack_files(path)
    return [(str(root / file), str(Path(BUNDLED_PACK, *file.parent.parts))) for file in files]


def bundle_pack(environ: Mapping[str, str]) -> Path | None:
    """The pack directory that ``VIGIE_BUNDLE_PACK`` names, if any."""
    value = environ.get("VIGIE_BUNDLE_PACK", "").strip()
    return Path(value).resolve() if value else None


def signing_options(
    environ: Mapping[str, str], platform: str, default_entitlements: Path
) -> dict[str, str | None]:
    """The ``codesign_identity`` and ``entitlements_file`` options of PyInstaller's EXE.

    With no identity (and on Windows, which is signed after the build), both are None: macOS then
    gets an ad hoc signature, as it always had.
    """
    identity = environ.get("VIGIE_CODESIGN_IDENTITY", "").strip() or None
    entitlements = environ.get("VIGIE_ENTITLEMENTS_FILE", "").strip()
    if platform != "darwin" or identity is None:
        if entitlements:
            raise BuildError("VIGIE_ENTITLEMENTS_FILE needs VIGIE_CODESIGN_IDENTITY, on macOS")
        return {"codesign_identity": None, "entitlements_file": None}
    path = Path(entitlements).resolve() if entitlements else default_entitlements
    if not path.is_file():
        raise BuildError(f"the entitlements file {path} does not exist")
    return {"codesign_identity": identity, "entitlements_file": str(path)}


def write_sources(target: Path, tocs: Iterable[Iterable[tuple[str, str, str]]]) -> None:
    """Record the source path of every file PyInstaller collected, for the app's SBOM."""
    sources = {
        str(Path(source).resolve())
        for toc in tocs
        for _dest, source, typecode in toc
        if source and typecode not in ("OPTION", "SYMLINK")
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(sorted(sources), indent=0) + "\n", encoding="utf-8")
