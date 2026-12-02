"""Create the versioned manifest/ZIP consumed by the C# GitHub installer."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile


def digest(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def package(directory,output,version):
    directory=Path(directory).resolve();output=Path(output).resolve()
    for name in ('Kestrel.exe','kestrel-cli.exe','kestrel-mcp.exe'):
        if not (directory/name).is_file():raise ValueError('Missing standalone entrypoint: '+name)
    files={path.relative_to(directory).as_posix():digest(path) for path in sorted(directory.rglob('*')) if path.is_file() and path.name!='kestrel-package.json'}
    manifest={'Product':'Kestrel','Version':version,'Files':files}
    (directory/'kestrel-package.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    output.mkdir(parents=True,exist_ok=True)
    zip_path=output/'Kestrel-windows-x64.zip'
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for path in sorted(directory.rglob('*')):
            if path.is_file():archive.write(path,path.relative_to(directory).as_posix())
    setup=output/'KestrelSetup.exe'
    records=[zip_path]+([setup] if setup.is_file() else [])
    (output/'SHA256SUMS.txt').write_text(''.join(digest(path)+'  '+path.name+'\n' for path in records),encoding='ascii')
    return zip_path


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--directory',default='dist/Kestrel');parser.add_argument('--output',default='dist/release');parser.add_argument('--version',required=True)
    args=parser.parse_args();print(package(args.directory,args.output,args.version))
