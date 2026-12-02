"""Install a checksum-pinned official Windows x64 Detect It Easy release."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import tempfile
import urllib.request
import zipfile

URL='https://github.com/horsicq/DIE-engine/releases/download/4.0.0/die_win64_4.0.0.zip'
SHA256='522a649e795123ab89bb7963e3b7c0b492af5a1ece8052f1dee04f3d5cd58593'


def install(directory):
    target=Path(directory).resolve()
    if target.exists():
        raise ValueError('Choose a new installation directory; existing tools are not overwritten')
    target.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='kestrel-die-',dir=target.parent) as temporary:
        root=Path(temporary)
        archive=root/'download.zip'
        with urllib.request.urlopen(URL,timeout=60) as response, archive.open('wb') as output:
            total=0
            while chunk:=response.read(1 << 20):
                total+=len(chunk)
                if total>50 << 20:
                    raise ValueError('Detector download exceeds 50 MiB')
                output.write(chunk)
        if hashlib.sha256(archive.read_bytes()).hexdigest()!=SHA256:
            raise ValueError('Detector checksum does not match the pinned official release')
        unpacked=root/'unpacked'
        unpacked.mkdir()
        with zipfile.ZipFile(archive) as package:
            members=package.infolist()
            if len(members)>30000 or sum(m.file_size for m in members)>256 << 20:
                raise ValueError('Detector package exceeds extraction limits')
            for member in members:
                name=PurePosixPath(member.filename.replace('\\','/'))
                if name.is_absolute() or '..' in name.parts or ':' in member.filename or (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('Unsafe detector archive member')
            package.extractall(unpacked)
        candidates=list(unpacked.rglob('diec.exe'))
        if len(candidates)!=1:
            raise ValueError('Expected one detector CLI in official package')
        source=candidates[0].parent
        # Keep the bundled databases, dependent libraries and licenses together.
        os.rename(source,target)
    return target/'diec.exe'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',default=str(Path(__file__).resolve().parents[1]/'tools'/'die'))
    args=parser.parse_args()
    try:
        print(install(args.directory))
    except (OSError,ValueError,zipfile.BadZipFile) as exc:
        parser.exit(1,str(exc)+'\n')


if __name__=='__main__':
    main()
