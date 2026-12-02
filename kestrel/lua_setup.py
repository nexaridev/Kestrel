"""Explicit installation of a checksum-pinned, optional unluac backend."""
import argparse
import hashlib
import io
from pathlib import Path
import urllib.request
import zipfile

URL = 'https://downloads.sourceforge.net/project/unluac/Unstable/unluac_2025_12_23.jar'
SHA256 = '98be0fa84ac73ca66dce2842a2e4512226f4c611b6500dc96415571fc5538fcc'


def install(directory):
    directory = Path(directory)
    destination = directory / 'unluac.jar'
    if destination.exists():
        data = destination.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=40) as response:
            data = response.read((2 << 20) + 1)
    if len(data) > 2 << 20 or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError('unluac checksum differs from the pinned official release. Existing files were not changed.')
    with zipfile.ZipFile(io.BytesIO(data)) as jar:
        license_text = jar.read('license.txt').decode('utf-8')
    directory.mkdir(parents=True, exist_ok=True)
    if not destination.exists():
        with destination.open('xb') as stream:
            stream.write(data)
    license_path = directory / 'unluac-LICENSE.txt'
    if not license_path.exists():
        with license_path.open('x', encoding='utf-8') as stream:
            stream.write(license_text)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Install optional unluac from its official checksum-pinned SourceForge release. Java is required separately.')
    parser.add_argument('--directory', default=str(Path(__file__).resolve().parents[1] / 'tools'))
    args = parser.parse_args()
    print(install(args.directory))
