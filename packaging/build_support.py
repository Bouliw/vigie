"""What packaging/vigie.spec reads from its environment, kept apart so that tests can import it.

- ``VIGIE_BUNDLE_PACK``: a pack directory (data only, ``vigie-pack.json`` at its root) to copy into
  the app as ``vigie_pack/``, where Vigie looks for a bundled pack.
- ``VIGIE_CODESIGN_IDENTITY`` (macOS): the identity that signs every binary of the app and the app
  itself, with the hardened runtime and a secure timestamp; without it the app is signed ad hoc.
- ``VIGIE_ENTITLEMENTS_FILE`` (macOS): the entitlements of that signature;
  packaging/entitlements.plist when not set.
"""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path

PACK_MANIFEST = "vigie-pack.json"
BUNDLED_PACK = "vigie_pack"
# A pack holds a few questionnaires, mappings, locales and a theme (a slide template at most): these
# limits only stop a wrong directory from ending up in the app.
MAX_PACK_FILES = 2000
MAX_PACK_BYTES = 64 * 2**20
MAX_MANIFEST_BYTES = 2**20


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
    """The pack directory at ``path`` and its files, relative to it, once checked.

    A pack is data copied as it is: only directories and regular files, no symbolic link (it could
    pull any file of the build machine into the app), within the size limits, and a manifest that
    is a JSON object.
    """
    root = find_pack(path)
    files: list[Path] = []
    total = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        for name in sorted([*dirs, *names]):
            entry = Path(folder) / name
            mode = entry.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise BuildError(f"the pack holds a symbolic link: {entry.relative_to(root)}")
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise BuildError(f"the pack holds something that is not a file: {entry.name}")
            files.append(entry.relative_to(root))
            total += entry.lstat().st_size
            if len(files) > MAX_PACK_FILES or total > MAX_PACK_BYTES:
                raise BuildError(
                    f"the pack is larger than {MAX_PACK_FILES} files or "
                    f"{MAX_PACK_BYTES // 2**20} MB: is {root} the right directory?"
                )
    manifest = root / PACK_MANIFEST
    if manifest.stat().st_size > MAX_MANIFEST_BYTES:
        raise BuildError(f"{PACK_MANIFEST} is larger than {MAX_MANIFEST_BYTES // 1024} KB")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BuildError(f"{PACK_MANIFEST} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("pack_format"), int):
        raise BuildError(f"{PACK_MANIFEST} is not a pack manifest (no pack_format)")
    return root, sorted(files)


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
