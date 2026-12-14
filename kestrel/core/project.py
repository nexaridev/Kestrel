"""JSON analysis state bound to the original input hash."""
import hashlib
import json
from pathlib import Path


def fingerprint(path):
    digest=hashlib.sha256()
    if Path(path).is_dir():
        archive = Path(path) / 'resources' / 'app.asar'
        if archive.is_file() and archive.resolve().is_relative_to(Path(path).resolve()):
            return fingerprint(archive)
        from .javascript import project_files
        for file in project_files(path):
            digest.update(file.relative_to(Path(path).resolve()).as_posix().encode('utf-8') + b'\0')
            digest.update(bytes.fromhex(fingerprint(file)))
        return digest.hexdigest()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda:stream.read(1 << 20),b''):
            digest.update(chunk)
    return digest.hexdigest()


def save(path, binary, state):
    if Path(binary).is_dir() and Path(path).resolve().is_relative_to(Path(binary).resolve()) and not Path(path).name.endswith('.kestrel.json'):
        raise ValueError('Inside a source folder, save projects with a .kestrel.json suffix so they are excluded from its input hash')
    document={'schema':1,'input':str(Path(binary).resolve()),'sha256':fingerprint(binary),'state':state}
    encoded=json.dumps(document,ensure_ascii=False,indent=2)
    if len(encoded.encode('utf-8'))>16 << 20:
        raise ValueError('Analysis project exceeds 16 MiB')
    Path(path).write_text(encoded,encoding='utf-8')


def load(path):
    with Path(path).open('rb') as stream:
        raw=stream.read((16 << 20)+1)
    if len(raw)>16 << 20:
        raise ValueError('Analysis project exceeds 16 MiB')
    data=json.loads(raw.decode('utf-8-sig'))
    if not isinstance(data,dict) or data.get('schema')!=1 or not isinstance(data.get('state'),dict):
        raise ValueError('Invalid analysis project')
    binary=Path(data['input'])
    if fingerprint(binary)!=data.get('sha256'):
        raise ValueError('The input hash differs from this analysis project')
    state=data['state']
    reports = state.get('language_reports', [])
    aliases = state.get('identifier_aliases', {})
    if not isinstance(reports, list) or len(reports) > 4 or not isinstance(aliases, dict) or len(aliases) > 1000:
        raise ValueError('Invalid saved language analysis')
    from .language_backends import report_entries, rename_identifiers
    try:
        for report in reports:
            if report.get('sha256') != data['sha256'] or report.get('backend') not in ('Ghidra', 'CFR'):
                raise ValueError('Saved language report does not match the project')
            report_entries(report)
            if report['backend'] == 'Ghidra' and state.get('native_workspace'):
                from .native_workspace import NativeWorkspace
                workspace = NativeWorkspace(report, state['native_workspace'])
                for function in report.get('functions', []):
                    workspace.render(function['address'])
        for names in aliases.values():
            if not isinstance(names, dict) or len(names) > 1000:
                raise ValueError('Invalid identifier aliases')
            rename_identifiers('', names)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError('Invalid saved language report') from exc
    for name in ('annotations','bookmarks','tabs','sources'):
        records=state.get(name,[])
        if not isinstance(records,list) or len(records)>10000 or any(not isinstance(row,dict) for row in records):
            raise ValueError('Invalid project records')
        if any(not isinstance(row.get('container'),str) or not isinstance(row.get('name'),str) for row in records):
            raise ValueError('Invalid project entry identity')
    return data
