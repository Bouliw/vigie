# PyInstaller spec of the standalone Vigie program, which needs no Python:
# the Vigie folder with Vigie.exe on Windows, Vigie.app on macOS.
#
# Build it from the root of the repository, with Vigie and PyInstaller installed
# (pip install . pyinstaller):
#
#     pyinstaller --noconfirm --clean packaging/vigie.spec
#
# The result is in dist/. .github/workflows/apps.yml builds and tests it.
#
# Environment variables (see packaging/build_support.py), none needed:
#     VIGIE_BUNDLE_PACK=<pack directory>   bundle a pack as vigie_pack/
#     VIGIE_CODESIGN_IDENTITY=<identity>   macOS: sign with this identity, hardened runtime
#     VIGIE_ENTITLEMENTS_FILE=<plist>      macOS: entitlements (packaging/entitlements.plist)

import importlib.util
import os
import re
import sys
import sysconfig
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

import vigie
from vigie.standalone import BUNDLE_ID

ROOT = Path(SPECPATH).parent  # SPECPATH and workpath: set by PyInstaller
_found = importlib.util.spec_from_file_location(
    "build_support", ROOT / "packaging" / "build_support.py"
)
support = importlib.util.module_from_spec(_found)
_found.loader.exec_module(support)
ICONS = Path(vigie.__file__).parent / "icons"
VERSION = vigie.__version__

# The rules, the report and app templates, the ATT&CK and ATLAS data, the sample
# logs and the icons: every file of the package, where Vigie looks for them.
datas = collect_data_files("vigie")
# The licenses travel with the program, Python's (and the libraries it bundles) included.
datas += [(str(ROOT / "LICENSE"), "."), (str(ROOT / "THIRD_PARTY_NOTICES.md"), ".")]
python_license = next(
    (
        candidate
        for candidate in (
            Path(sys.base_prefix) / "LICENSE.txt",
            Path(sysconfig.get_path("stdlib")) / "LICENSE.txt",
        )
        if candidate.is_file()
    ),
    None,
)
if python_license is None:
    raise SystemExit("Python's LICENSE.txt was not found, and the app must carry it")
datas.append((str(python_license), "python-license"))
if sys.platform == "win32":
    datas += collect_data_files("tzdata")  # Windows has no time zone database of its own

pack = support.bundle_pack(os.environ)
if pack is not None:
    try:
        from vigie.packs import load_pack  # the core's own checks, when it has them
    except ImportError:
        load_pack = None
    if load_pack is not None:
        load_pack(support.find_pack(pack))
    pack_datas = support.pack_datas(pack)
    datas += pack_datas
    print(
        f"Bundling the pack {pack} as {support.BUNDLED_PACK}/: "
        f"the {len(pack_datas)} files its manifest names"
    )
signing = support.signing_options(
    os.environ, sys.platform, ROOT / "packaging" / "entitlements.plist"
)

a = Analysis(
    [str(ROOT / "packaging" / "launch.py")],
    datas=datas,
    hiddenimports=collect_submodules("vigie"),
    excludes=["tkinter"],
    noarchive=False,
)
pyz = PYZ(a.pure)
# What the app is made of, for its SBOM (packaging/sbom.py).
support.write_sources(
    Path(workpath) / "bundle-sources.json", [a.scripts, a.pure, a.binaries, a.datas]
)

version_info = None
if sys.platform == "win32":
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo,
        StringFileInfo,
        StringStruct,
        StringTable,
        VarFileInfo,
        VarStruct,
        VSVersionInfo,
    )

    numbers = tuple(int(part) for part in re.findall(r"\d+", VERSION)[:3])
    numbers = (*numbers, *(0,) * (4 - len(numbers)))
    version_info = VSVersionInfo(
        ffi=FixedFileInfo(filevers=numbers, prodvers=numbers),
        kids=[
            StringFileInfo(
                [
                    StringTable(
                        "040904B0",
                        [
                            # The name Task Manager and the file's properties show.
                            StringStruct("FileDescription", "Vigie"),
                            StringStruct("FileVersion", VERSION),
                            StringStruct("InternalName", "Vigie"),
                            StringStruct("LegalCopyright", "MIT License"),
                            StringStruct("OriginalFilename", "Vigie.exe"),
                            StringStruct("ProductName", "Vigie"),
                            StringStruct("ProductVersion", VERSION),
                        ],
                    )
                ]
            ),
            VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
        ],
    )

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Vigie",
    console=False,  # no console window: Vigie opens in the browser
    icon=str(ICONS / ("vigie.icns" if sys.platform == "darwin" else "vigie.ico")),
    version=version_info,
    upx=False,  # packed programs look suspicious to antivirus software
    argv_emulation=False,
    # macOS: an ad hoc signature, or with VIGIE_CODESIGN_IDENTITY every binary signed by that
    # identity with the hardened runtime, a secure timestamp and the entitlements.
    **signing,
)

coll = COLLECT(exe, a.binaries, a.datas, name="Vigie", upx=False)

if sys.platform == "darwin":
    app = BUNDLE(
        coll,
        name="Vigie.app",
        icon=str(ICONS / "vigie.icns"),
        bundle_identifier=BUNDLE_ID,
        version=VERSION,
        info_plist={
            "CFBundleName": "Vigie",
            "CFBundleDisplayName": "Vigie",
            "CFBundleVersion": VERSION,
            # Apple silicon Macs run macOS 11 or later.
            "LSMinimumSystemVersion": "11.0",
            # Vigie opens in the browser: no Dock icon or menu bar of its own.
            "LSUIElement": True,
            "NSHighResolutionCapable": True,
        },
    )
