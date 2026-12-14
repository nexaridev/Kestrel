"""Export an inspectable source tree or original bytecode; never run target code."""
from pathlib import Path, PurePosixPath
import json
import re

from . import pyc
from .decompiler import RecoveryDecompiler, output_is_incomplete
from .models import Kind


def member_path(name):
    raw = str(name).replace('\\','/')
    path = PurePosixPath(raw)
    if path.is_absolute() or '..' in path.parts or not path.parts or ':' in raw:
        raise ValueError('Unsafe member path')
    parts = []
    for part in path.parts:
        safe = ''.join(c if c.isalnum() or c in '._-' else '_' for c in part).rstrip('. ')[:120]
        if not safe:
            raise ValueError('Empty member path')
        if safe.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:
            safe = '_'+safe
        parts.append(safe)
    return Path(*parts)


def python_path(entry, suffix):
    name = entry.name.replace('\\','/')
    if name.endswith(('.py','.pyc')):
        return member_path(name).with_suffix(suffix)
    # Validate before interpreting dotted Python module names.
    member_path(name)
    path = member_path(name.replace('.','/') if '/' not in name else name)
    return path/('__init__'+suffix) if entry.container=='pyz' and entry.typecode=='1' else path.with_suffix(suffix)


def source_bytes(text):
    """Export UTF-8 without retaining a contradictory original encoding cookie."""
    lines=text.removeprefix('\ufeff').splitlines(keepends=True)
    for index,line in enumerate(lines[:2]):
        if line.lstrip().startswith('#'):
            lines[index]=re.sub(r'(coding[:=]\s*)[-\w.]+',r'\1utf-8',line)
    return ''.join(lines).encode('utf-8')


def export_project(result, directory, *, mode='source', include_dependencies=False,
                   engine='native', sources=None, progress=None):
    if mode not in ('source','bytecode'):
        raise ValueError('Export mode must be source or bytecode')
    if result.error:
        raise ValueError(result.error)
    root = Path(directory).resolve()
    root.mkdir(exist_ok=False)
    sources = sources or {}
    report = {'input':str(result.path),'directory':str(root),'mode':mode,
              'executed':False,'include_dependencies':include_dependencies,
              'entries':[],'warnings':list(result.warnings)}
    used = set()
    backend = RecoveryDecompiler(engine)

    def write(relative, data, *, original=False):
        if not original:
            relative = member_path(relative.as_posix())
        candidate = relative
        count = 2
        while candidate.as_posix().casefold() in used:
            candidate = relative.with_name(relative.stem+f'__{count}'+relative.suffix)
            count += 1
        target = root/candidate
        target.parent.mkdir(parents=True,exist_ok=True)
        if not target.resolve().is_relative_to(root):
            raise ValueError('Export path leaves the destination')
        with target.open('xb') as stream:
            stream.write(data)
        used.add(candidate.as_posix().casefold())
        return candidate.as_posix()

    def magic_for(entry):
        if entry.pyc_magic:
            return entry.pyc_magic
        version = entry.python_version if entry.python_version!='Unknown' else result.python_version
        if version == pyc.version_from_magic(pyc.LOCAL_MAGIC):
            return pyc.LOCAL_MAGIC
        value = next((number for number,release in pyc._RELEASE_MAGICS.items() if release==version),None)
        return value.to_bytes(2,'little')+b'\r\n' if value else None

    for index,entry in enumerate(result.entries):
        if progress:
            progress(f'{index+1}/{len(result.entries)} · {entry.name}')
        record = {'name':entry.name,'container':entry.container,'kind':entry.kind.value,'files':[]}
        report['entries'].append(record)
        if mode == 'source' and entry.container in ('android', 'apk-report'):
            folder = 'apk' if entry.container == 'android' else 'reports'
            record['files'].append(write(Path(folder) / member_path(entry.name), entry.payload))
            record['status'] = 'original-member' if folder == 'apk' else 'report'
            continue
        if mode == 'source' and result.format == 'Electron ASAR' and entry.container == 'asar':
            # ASAR components were validated when reading the header. Preserve spaces and Unicode.
            member_path(entry.name)
            record['files'].append(write(Path('app') / entry.name, entry.payload, original=True))
            record['status'] = 'original-member'
            continue
        lua = entry.container=='lua'
        if not include_dependencies and entry.kind in (Kind.THIRD_PARTY,Kind.STDLIB,Kind.NATIVE):
            record['status']='dependency-skipped'
            continue
        try:
            # Reject traversal even if the member would otherwise become a dotted module.
            member_path(entry.name)
            if lua:
                if entry.code is not None and not entry.code.main:
                    record['status']='included-in-parent-lua-chunk'
                    continue
                if entry.content_type=='lua-source':
                    text=entry.source if entry.source is not None else entry.payload.decode('utf-8-sig')
                    record['files'].append(write(Path('src')/member_path(entry.name).with_suffix('.lua'),text.encode('utf-8')))
                    record['status']='original-source'
                else:
                    chunk=entry.code.chunk if entry.code is not None else entry.payload
                    if not chunk.startswith((b'\x1bLua',b'\x1bLJ')):
                        raise ValueError('Lua member is not a complete bytecode chunk')
                    record['files'].append(write(Path('bytecode')/member_path(entry.name).with_suffix('.luac'),chunk))
                    record['status']='original-bytecode'
                    if mode=='source':
                        from .lua_backend import decompile
                        text,warnings=decompile(chunk)
                        record['warnings']=warnings
                        record['files'].append(write(Path('src')/member_path(entry.name).with_suffix('.lua'),text.encode('utf-8')))
                        record['status']='best-effort-lua' if not any('unavailable' in w.lower() or 'failed' in w.lower() for w in warnings) else 'unresolved-lua'
                continue
            is_python = entry.kind in (Kind.ENTRYPOINT,Kind.USER_MODULE,Kind.THIRD_PARTY,Kind.STDLIB) and not entry.content_type and entry.container not in ('native-code','jvm-code','dotnet-code')
            if is_python:
                magic=magic_for(entry)
                if mode=='bytecode':
                    if entry.source is not None:
                        record['files'].append(write(Path('src')/python_path(entry,'.py'),source_bytes(entry.source)))
                        record['status']='original-source-only'
                    else:
                        extension='.pyc' if magic else '.marshal'
                        payload=pyc.build_pyc(entry.payload,magic) if magic else entry.payload
                        record['files'].append(write(Path('bytecode')/python_path(entry,extension),payload))
                        record['status']='extracted-pyc' if magic else 'raw-marshal-unknown-version'
                else:
                    key=(entry.container,entry.name)
                    if key in sources:
                        text=sources[key]; warnings=[]; status='edited-unverified'
                    elif entry.source is not None:
                        text=entry.source; warnings=[]; status='original-source'
                    else:
                        if magic is None:
                            raise ValueError('Python bytecode version is unknown; use bytecode export to preserve raw marshal data')
                        text,warnings=backend.decompile(entry.payload,magic)
                        status='partial' if output_is_incomplete(warnings) else 'verified'
                        if text is None:
                            raise ValueError('; '.join(warnings) or 'Source recovery unavailable')
                    record['files'].append(write(Path('src')/python_path(entry,'.py'),source_bytes(text)))
                    record.update(status=status,warnings=warnings)
                    if status=='partial' and magic:
                        record['files'].append(write(Path('bytecode')/python_path(entry,'.pyc'),pyc.build_pyc(entry.payload,magic)))
                continue
            if mode=='source' and entry.payload and entry.container not in ('native-analysis','native-graph','detection'):
                record['files'].append(write(Path('assets')/member_path(entry.name),entry.payload))
                record['status']='original-resource'
            else:
                record['status']='not-applicable'
        except (ValueError,TypeError,OSError,EOFError,UnicodeError,RecursionError) as exc:
            record.update(status='failed',error=str(exc))

    if mode=='bytecode':
        from .container import ArchiveError,CArchive
        try:
            with Path(result.path).open('rb') as stream:
                signature=stream.read(4)
            if signature==b'PYZ\0' or Path(result.path).suffix.lower() in ('.pyz','.pyzw'):
                path=write(Path('archives')/member_path(Path(result.path).name),Path(result.path).read_bytes())
                report['entries'].append({'name':Path(result.path).name,'status':'original-pyz','files':[path]})
            else:
                try:
                    archive=CArchive(str(result.path))
                except ArchiveError:
                    archive=None
                if archive:
                    try:
                        for entry in archive.load(expand_pyz=False):
                            if entry.payload.startswith(b'PYZ\0'):
                                path=write(Path('archives')/member_path(entry.name),entry.payload)
                                report['entries'].append({'name':entry.name,'status':'original-pyz','files':[path]})
                    finally:
                        archive.close()
        except (OSError,ValueError,ArchiveError) as exc:
            report['warnings'].append('Embedded PYZ extraction: '+str(exc))
    report['exported_files']=sum(len(e['files']) for e in report['entries'])
    report['unresolved_entries']=sum(e['status'] in ('failed','partial','unresolved-lua','raw-marshal-unknown-version') for e in report['entries'])
    write(Path('kestrel-export.json'),json.dumps(report,ensure_ascii=False,indent=2).encode('utf-8'))
    readme=('# Recovered project\n\nOpen this folder in VS Code or another IDE. Source is in `src`, original assets in `assets`, and preserved bytecode in `bytecode` / `archives`.\n\n'
            'This is a static recovery, not the original build project. Dependencies and build configuration may be missing. Partial source can contain explicit placeholders. '
            'See `kestrel-export.json` for per-file status, skipped dependencies and errors. Target code was not executed.\n')
    if result.format == 'Electron ASAR' and mode == 'source':
        readme = '# Electron ASAR\n\nPacked files are in app/. See kestrel-export.json for skipped links and external files.\n'
    write(Path('README.md'),readme.encode('utf-8'))
    return report
