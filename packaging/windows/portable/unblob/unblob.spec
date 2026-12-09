# PyInstaller spec for the Windows onedir build of unblob.
# Build with build-unblob.ps1 (paths are relative to this spec file).
import os
from PyInstaller.utils.hooks import (
    collect_submodules, collect_dynamic_libs, collect_data_files, copy_metadata,
)

HERE = os.path.dirname(os.path.abspath(SPEC))

hiddenimports = collect_submodules("unblob")
binaries = []
datas = []
for pkg in ("pyperscan", "lief", "magic"):
    hiddenimports += collect_submodules(pkg)
    binaries += collect_dynamic_libs(pkg)
    datas += collect_data_files(pkg)
# unblob uses importlib.metadata.version("unblob") and pluggy entry points.
for dist in ("unblob", "pluggy"):
    datas += copy_metadata(dist)
datas += collect_data_files("unblob")

# Helper console tools unblob runs as external commands. They share one
# runtime (_internal) with unblob.exe through MERGE + a single COLLECT.
TOOLS = {
    "unblob": "unblob_entry.py",
    "jefferson": "entry_jefferson.py",
    "ubireader_extract_files": "entry_ubireader_extract_files.py",
    "ubireader_extract_images": "entry_ubireader_extract_images.py",
}
TOOL_IMPORTS = {
    "jefferson": ["jefferson.cli", "jefferson.jffs2"],
    "ubireader_extract_files": ["ubireader.scripts.ubireader_extract_files"],
    "ubireader_extract_images": ["ubireader.scripts.ubireader_extract_images"],
}

analyses = {}
for name, script in TOOLS.items():
    analyses[name] = Analysis(
        [os.path.join(HERE, script)],
        pathex=[],
        binaries=binaries if name == "unblob" else [],
        datas=datas if name == "unblob" else [],
        hiddenimports=hiddenimports if name == "unblob" else TOOL_IMPORTS[name],
        hookspath=[],
        runtime_hooks=[],
        excludes=["pytest", "tkinter"],
    )

MERGE(*[(a, n, n) for n, a in analyses.items()])

exes = []
parts = []
for name, a in analyses.items():
    pyz = PYZ(a.pure)
    exes.append(
        EXE(pyz, a.scripts, [], exclude_binaries=True, name=name, console=True, upx=False)
    )
    parts += [a.binaries, a.datas]
coll = COLLECT(*exes, *parts, name="unblob", upx=False)
