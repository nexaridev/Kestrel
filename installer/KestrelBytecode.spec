"""Build the independent, single-file Python bytecode recovery tool."""
from pathlib import Path
from importlib.metadata import distribution
import sys

root = Path(SPECPATH).parent
datas = [(str(root / name), '.') for name in ('LICENSE', 'NOTICE')]
datas.append((str(Path(sys.base_prefix) / 'LICENSE.txt'), 'licenses/python'))
pyinstaller = distribution('pyinstaller')
for file in pyinstaller.files or ():
    if file.name == 'COPYING.txt':
        datas.append((str(pyinstaller.locate_file(file)), 'licenses/pyinstaller'))

a = Analysis([str(root / 'kestrel_bc_launcher.py')], pathex=[str(root)],
             binaries=[], datas=datas, hiddenimports=[], hookspath=[],
             runtime_hooks=[], excludes=['PySide6', 'PIL', 'mcp', 'capstone', 'PyInstaller'],
             noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name='kestrel-bc-to-c',
          console=True, debug=False, strip=False, upx=False,
          icon=str(root / 'kestrel/ui/assets/kestrel.ico'))
