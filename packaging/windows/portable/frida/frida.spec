# PyInstaller spec for a portable onedir build of the Frida command-line tools Craft Anything runs
# (frida, frida-ps, frida-ls-devices, frida-trace). Build with build-frida.ps1.
#
# pip's console-script launchers (frida.exe in a venv's Scripts folder) hold the absolute path of
# the venv's python.exe, so they break when the folder is moved. Frozen here, the four tools share
# one runtime (_internal) through MERGE and a single COLLECT and can live anywhere.
import os
from PyInstaller.utils.hooks import collect_data_files, collect_dynamic_libs, collect_submodules, copy_metadata

HERE = os.path.dirname(os.path.abspath(SPEC))

hiddenimports = collect_submodules("frida_tools") + collect_submodules("frida")
binaries = collect_dynamic_libs("frida")
datas = collect_data_files("frida_tools") + collect_data_files("frida")
# frida-tools reads its own version through importlib.metadata.
for dist in ("frida", "frida-tools"):
    datas += copy_metadata(dist)

TOOLS = {
    "frida": "entry_frida.py",
    "frida-ps": "entry_frida_ps.py",
    "frida-ls-devices": "entry_frida_ls_devices.py",
    "frida-trace": "entry_frida_trace.py",
}

analyses = {}
for name, script in TOOLS.items():
    first = name == "frida"
    analyses[name] = Analysis(
        [os.path.join(HERE, script)],
        pathex=[],
        binaries=binaries if first else [],
        datas=datas if first else [],
        hiddenimports=hiddenimports,
        hookspath=[],
        runtime_hooks=[],
        excludes=["tkinter", "pytest"],
    )

MERGE(*[(a, n, n) for n, a in analyses.items()])

exes = []
parts = []
for name, a in analyses.items():
    pyz = PYZ(a.pure)
    exes.append(EXE(pyz, a.scripts, [], exclude_binaries=True, name=name, console=True, upx=False))
    parts += [a.binaries, a.datas]
coll = COLLECT(*exes, *parts, name="frida", upx=False)
