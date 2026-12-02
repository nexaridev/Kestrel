"""Retain dependency metadata and available license files in binary releases."""
from importlib.metadata import distributions
import json
from pathlib import Path
import shutil
import sys


def collect(destination):
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    records = []
    for distribution in distributions():
        name = distribution.metadata.get('Name', 'unknown')
        folder = destination / (''.join(c if c.isalnum() or c in '-_.' else '_' for c in name) + '-' + distribution.version)
        folder.mkdir(exist_ok=True)
        (folder / 'METADATA.txt').write_text(distribution.read_text('METADATA') or '', encoding='utf-8')
        notices = []
        for file in distribution.files or []:
            if not any(token in str(file).lower() for token in ('license', 'copying', 'notice')):
                continue
            source = Path(distribution.locate_file(file))
            if source.is_file() and source.stat().st_size < 4 << 20:
                target = folder / (str(len(notices)) + '-' + source.name)
                shutil.copyfile(source, target)
                notices.append(target.name)
        records.append({'name': name, 'version': distribution.version, 'notices': notices})
    runtime_license = Path(sys.base_prefix) / 'LICENSE.txt'
    if runtime_license.is_file():
        shutil.copyfile(runtime_license, destination / 'Python-LICENSE.txt')
    (destination / 'distributions.json').write_text(json.dumps(records, indent=2), encoding='utf-8')
    return destination


if __name__ == '__main__':
    collect(sys.argv[1])
