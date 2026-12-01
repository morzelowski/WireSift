import argparse
from pathlib import Path


parser = argparse.ArgumentParser()
parser.add_argument("--sqlcipher", action="store_true")
parser.add_argument("--stable-python-dll", type=Path)
options = parser.parse_args()

windows = Path(SPECPATH)
binaries = []
hidden_imports = []
excluded_modules = []
if options.sqlcipher:
    hidden_imports.append("sqlcipher3._sqlite3")
if options.stable_python_dll is None:
    excluded_modules.append("wiresift._native_capture")
else:
    binaries.append((str(options.stable_python_dll), "."))
    hidden_imports.append("wiresift._native_capture")

analysis = Analysis(
    [str(windows / "launch.py")],
    pathex=[str(windows.parents[1])],
    binaries=binaries,
    hiddenimports=hidden_imports,
    excludes=excluded_modules,
)
archive = PYZ(analysis.pure)
exe_options = {"exclude_binaries": True, "contents_directory": "_internal", "upx": False}
desktop = EXE(archive, analysis.scripts, name="WireSift", console=False, **exe_options)
# The console bootloader preserves the child's inherited stdin and stdout pipes.
mcp = EXE(archive, analysis.scripts, name="WireSiftMCP", console=True, **exe_options)
bundle = COLLECT(desktop, mcp, analysis.binaries, analysis.datas, name="WireSift", upx=False)
