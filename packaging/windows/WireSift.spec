import argparse
from pathlib import Path


parser = argparse.ArgumentParser()
parser.add_argument("--sqlcipher", action="store_true")
parser.add_argument("--stable-python-dll", type=Path)
parser.add_argument("--project-helper", action="store_true")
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
if options.project_helper:
    excluded_modules.extend(("tkinter", "_tkinter"))

entry = windows / ("html/launch_project.py" if options.project_helper else "launch.py")
analysis = Analysis(
    [str(entry)],
    pathex=[str(windows.parents[1])],
    binaries=binaries,
    hiddenimports=hidden_imports,
    excludes=excluded_modules,
)
archive = PYZ(analysis.pure)
exe_options = {"exclude_binaries": True, "contents_directory": "_internal", "upx": False}
if options.project_helper:
    helper = EXE(archive, analysis.scripts, name="WireSiftProject", console=True, **exe_options)
    bundle = COLLECT(helper, analysis.binaries, analysis.datas, name="WireSiftProject", upx=False)
else:
    desktop = EXE(archive, analysis.scripts, name="WireSift", console=False, **exe_options)
    # The console bootloader preserves the child's inherited stdin and stdout pipes.
    mcp = EXE(archive, analysis.scripts, name="WireSiftMCP", console=True, **exe_options)
    bundle = COLLECT(desktop, mcp, analysis.binaries, analysis.datas, name="WireSift", upx=False)
