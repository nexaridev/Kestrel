"""Archive extraction into a new directory with member path validation."""
from pathlib import Path, PureWindowsPath
import shutil,subprocess,json

def unpack(path,directory):
    tool=shutil.which('7zz') or shutil.which('7z')
    if not tool:raise ValueError('Install 7-Zip and add 7z to PATH')
    target=Path(directory).resolve()
    if target.exists():raise ValueError('Choose a new destination folder')
    result=subprocess.run([tool,'l','-slt','-ba','--',str(Path(path).resolve())],capture_output=True,encoding='utf-8',errors='replace',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:raise ValueError('Archive listing failed: '+result.stderr[-2000:])
    for block in result.stdout.split('\n\n'):
        fields=dict(line.split(' = ',1) for line in block.splitlines() if ' = ' in line)
        name=fields.get('Path','')
        parts=name.replace('\\','/').split('/')
        if '..' in parts or PureWindowsPath(name).is_absolute() or ':' in name or any(PureWindowsPath(p).is_reserved() for p in parts) or any(k in fields for k in ('Symbolic Link','Hard Link')) or 'l' in fields.get('Attributes','').lower():
            raise ValueError('Unsafe archive member: '+name)
    target.parent.mkdir(parents=True,exist_ok=True)
    target.mkdir()
    result=subprocess.run([tool,'x','-y','-o'+str(target),'--',str(Path(path).resolve())],capture_output=True,encoding='utf-8',errors='replace',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:raise ValueError('Unpack failed: '+result.stderr[-2000:])
    return {'directory':str(target),'executed':False}


def inspect_archive(path):
    import tempfile
    from .assets import asset_entry
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)/'contents'
        unpack(path,root)
        entries=[]
        for file in root.rglob('*'):
            if file.is_file():
                if file.is_symlink() or not file.resolve().is_relative_to(root.resolve()):raise ValueError('Unsafe extracted path')
                entries.append(asset_entry(file.relative_to(root).as_posix(),file.read_bytes(),'archive-resource',str(path),measure=False))
        return 'Archive',entries,[],{'Extractor':'7-Zip','Executed':'False'}
