# One dependency analysis and runtime shared by GUI, CLI and MCP executables.
from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_submodules, copy_metadata

root=Path(SPECPATH).parent
scripts=[root/'kestrel_launcher.py',root/'kestrel_cli_launcher.py',root/'kestrel_agent_launcher.py']
datas=[(str(root/'kestrel/ui/assets'),'kestrel/ui/assets'),(str(root/'kestrel/sandbox_guest.ps1'),'kestrel')]
for filename in ('unluac.jar','unluac-LICENSE.txt'):
    path=root/'tools'/filename
    if path.is_file():datas.append((str(path),'tools'))
if (root/'tools/die/diec.exe').is_file():datas.append((str(root/'tools/die'),'tools/die'))
extra_data,binaries,hidden=collect_all('capstone')
datas.append((str(root/'kestrel/backend_scripts'),'kestrel/backend_scripts'))
datas+=extra_data
datas+=copy_metadata('mcp')
datas.append((str(root/'README.md'),'.'))
datas.append((str(root/'LICENSE.md'),'.'))
datas.append((str(root/'LICENSE'),'.'))
datas.append((str(root/'NOTICE'),'.'))
datas.append((str(root/'kestrel/licenses'),'kestrel/licenses'))
import sys
sys.path.insert(0, str(root/'installer'))
from collect_notices import collect
notices=collect(root/'build/third_party_licenses')
datas.append((str(notices),'third_party_licenses'))
for package_name in ('PySide6','shiboken6','Pillow','pefile'):
    datas+=copy_metadata(package_name)
a=Analysis([str(p) for p in scripts],pathex=[str(root)],binaries=binaries,datas=datas,
    hiddenimports=hidden+collect_submodules('mcp.server.fastmcp')+collect_submodules('jsbeautifier')+collect_submodules('editorconfig')+['six'],hookspath=[],runtime_hooks=[],excludes=['PyInstaller'],noarchive=False)
pyz=PYZ(a.pure)
entry_names={p.stem for p in scripts}
def selected(name):
    return [row for row in a.scripts if row[0] not in entry_names or row[0]==name]
gui=EXE(pyz,selected('kestrel_launcher'),[],exclude_binaries=True,name='Kestrel',console=False,
    icon=str(root/'kestrel/ui/assets/kestrel.ico'),debug=False,strip=False,upx=False)
cli=EXE(pyz,selected('kestrel_cli_launcher'),[],exclude_binaries=True,name='kestrel-cli',console=True,
    icon=str(root/'kestrel/ui/assets/kestrel.ico'),debug=False,strip=False,upx=False)
agent=EXE(pyz,selected('kestrel_agent_launcher'),[],exclude_binaries=True,name='kestrel-mcp',console=True,
    icon=str(root/'kestrel/ui/assets/kestrel.ico'),debug=False,strip=False,upx=False)
coll=COLLECT(gui,cli,agent,a.binaries,a.datas,strip=False,upx=False,name='Kestrel')
