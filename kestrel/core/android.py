"""Static APK inventory and optional JADX analysis of extracted DEX streams."""
from pathlib import Path, PurePosixPath
import re
import struct
import json
import tempfile
import zipfile

from .assets import asset_entry
from .language_backends import backend, java, run_tool
from .models import Kind
from .project import fingerprint


def inspect_android(path):
    path = Path(path)
    entries = []
    total = 0
    names = set()

    def add(name, data):
        dex = data.startswith(b'dex\n')
        item = asset_entry(name, data, 'android', str(path), measure=False)
        if dex:
            item.kind = Kind.ENTRYPOINT
            item.content_type = 'dex'
        entries.append(item)

    if path.suffix.lower() == '.dex':
        add(path.name, path.read_bytes())
        if entries[0].content_type != 'dex':
            raise ValueError('Invalid DEX signature')
    else:
        try:
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename
                    posix = PurePosixPath(name)
                    if (posix.is_absolute() or '..' in posix.parts or '\\' in name
                            or ':' in name or name in names or info.flag_bits & 1):
                        raise ValueError('Unsafe, duplicate or encrypted APK member')
                    names.add(name)
                    total += info.file_size
                    add(name, archive.read(info))
        except (zipfile.BadZipFile, NotImplementedError) as exc:
            raise ValueError('Invalid or unsupported APK archive') from exc
    entries.sort(key=lambda e: e.content_type != 'dex')
    count = sum(e.content_type == 'dex' for e in entries)
    warnings = [] if count else ['No DEX bytecode found.']
    props = {'DEX files': str(count)}
    if path.suffix.lower() == '.apk':
        from .android_manifest import report
        manifest = next((e for e in entries if e.name == 'AndroidManifest.xml'), None)
        try:
            if manifest is None:
                raise ValueError('AndroidManifest.xml missing')
            info = report(manifest.payload)
            props['Package'] = info['manifest'].get('package', 'Unknown')
            props['Permissions'] = str(len(info['permissions']))
            info['native_libraries'] = [e.name for e in entries if e.name.endswith('.so')]
            info['sha256'] = fingerprint(path)
            summary = asset_entry('Permissions and APK details.json',
                                  json.dumps(info, ensure_ascii=False, indent=2).encode(),
                                  'apk-report', str(path), measure=False)
            summary.kind = Kind.ENTRYPOINT
            entries.insert(0, summary)
        except (IndexError, ValueError, struct.error, LookupError) as exc:
            warnings.append(f'Permissions unavailable: {exc}')
    return ('Android APK' if path.suffix.lower() == '.apk' else 'Android DEX', entries, warnings, props)


def decompile_android(path, directory):
    if Path(path).suffix.lower() not in ('.apk', '.dex'):
        raise ValueError('Choose an APK or DEX file')
    jar, runtime = backend('jadx'), java()
    if not jar or not runtime:
        raise ValueError('Install JDK 17+ and run backends install --backend jadx')
    digest = fingerprint(path)
    _, entries, warnings, _ = inspect_android(path)
    out = Path(directory)
    script = Path(__file__).resolve().parents[1] / 'backend_scripts/KestrelDex.java'
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        inputs = []
        for item in entries:
            if item.content_type == 'dex':
                file = work / f'input{len(inputs)}.dex'
                file.write_bytes(item.payload)
                inputs.append(str(file))
        if not inputs:
            raise ValueError('No DEX bytecode found')
        run_tool([runtime, '-Xmx1g', '-Dfile.encoding=UTF-8', '-cp', jar, str(script), *inputs], 180, temp)
        if fingerprint(path) != digest:
            raise ValueError('Input changed during Android analysis')
        names = sorted(work.glob('*.name'))
        if not names:
            raise ValueError('JADX could not recover any classes')
        out.mkdir(exist_ok=False)
        classes = []
        for index, member in enumerate(names):
            name = member.read_text(encoding='utf-8')
            stem = f'{index:05d}_' + re.sub(r'[^a-zA-Z0-9._$-]', '_', name)[:100]
            record = {'name': name}
            for ext in ('java', 'smali'):
                data = member.with_suffix('.' + ext).read_bytes()
                if data:
                    record[ext] = stem + '.' + ext
                    with (out / record[ext]).open('xb') as stream:
                        stream.write(data)
            record['partial'] = 'java' not in record or 'smali' not in record
            classes.append(record)
        errors = int((work / 'errors').read_text())
        return {'backend': 'JADX', 'sha256': digest, 'classes': classes, 'errors': errors, 'warnings': warnings,
                'partial': bool(errors) or any(c['partial'] for c in classes),
                'executed': False, 'directory': str(out.resolve())}
