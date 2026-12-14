"""Static Node.js/Next.js source, source-map and Electron ASAR inspection.

Formats: ECMA-426 and electron/asar's documented Chromium Pickle header.
No npm, Node runtime, config, project hook or source-map URL is executed/fetched.
"""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import struct

from .assets import asset_entry
from .models import Kind

SOURCE_SUFFIXES = {'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.json', '.map', '.css', '.html', '.svg',
                   '.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.woff', '.woff2', '.ttf', '.wasm'}
SKIP_DIRS = {'node_modules', '.git', '.venv', '__pycache__', '.cache'}
LIMIT = 64 << 20


def project_files(root):
    root = Path(root).resolve()
    files, total, visited = [], 0, 0
    for directory, folders, names in os.walk(root, followlinks=False):
        visited += len(folders)
        folders[:] = sorted(f for f in folders if f not in SKIP_DIRS and not (Path(directory) / f).is_symlink()
                            and (Path(directory) / f).resolve().is_relative_to(root)
                            and not getattr(Path(directory) / f, 'is_junction', lambda: False)())
        if visited > 20000:
            raise ValueError('Project directory scan exceeds limits')
        for name in sorted(names):
            visited += 1
            if visited > 20000:
                raise ValueError('Project scan exceeds 20000 directory entries')
            path = Path(directory) / name
            if path.suffix.lower() not in SOURCE_SUFFIXES or path.is_symlink() or path.name.endswith('.kestrel.json'):
                continue
            resolved = path.resolve()
            if not resolved.is_relative_to(root):
                continue
            size = path.stat().st_size
            if size > 8 << 20:
                continue
            total += size
            if len(files) >= 2000 or total > LIMIT:
                raise ValueError('JavaScript project exceeds 2000 files or 64 MiB; open a smaller build folder')
            files.append(path)
    return sorted(files)


def source_map_entries(document, origin, label, depth=0):
    if not isinstance(document, dict) or document.get('version') != 3 or depth > 12:
        raise ValueError('Unsupported or deeply nested source map')
    entries = []
    sections = document.get('sections', [])
    if not isinstance(sections, list) or len(sections) > 1000:
        raise ValueError('Source-map sections exceed limits')
    for index, section in enumerate(sections):
        if not isinstance(section, dict):
            raise ValueError('Invalid source-map section')
        if 'map' in section:
            entries += source_map_entries(section['map'], origin, label + '/section' + str(index), depth + 1)
        # Remote section URLs are deliberately not fetched.
    sources, contents = document.get('sources', []), document.get('sourcesContent', [])
    if not isinstance(sources, list) or not isinstance(contents, list) or len(sources) > 1000:
        raise ValueError('Invalid source-map source list')
    for index, (name, text) in enumerate(zip(sources, contents)):
        if text is None:
            continue
        if not isinstance(name, str) or not isinstance(text, str) or len(text.encode('utf-8')) > 8 << 20:
            raise ValueError('Source-map embedded source exceeds limits')
        entry = asset_entry(f'{label} / source {index}: {name}', text.encode('utf-8'), 'source-map', origin)
        entry.content_type, entry.source = 'text', text
        entry.confidence = 'verified'
        entry.notes = 'Original text embedded in sourcesContent; map claims are untrusted and not proof that this source built the binary.'
        entry.provenance = {'source_file': origin, 'source_map': label, 'source_index': index,
                            'claimed_source': name, 'source_root': document.get('sourceRoot', ''),
                            'offset_basis': 'JSON sourcesContent; not executable byte offsets'}
        entries.append(entry)
    if len(entries) > 2000 or sum(len(e.payload) for e in entries) > 32 << 20:
        raise ValueError('Source-map expansion exceeds limits')
    return entries


def text_entries(path, root=None):
    path = Path(path)
    if path.stat().st_size > 8 << 20:
        raise ValueError('JavaScript text/source map exceeds 8 MiB')
    payload = path.read_bytes()
    name = path.relative_to(root).as_posix() if root else path.name
    entry = asset_entry(name, payload, 'javascript', str(path.resolve()))
    if entry.content_type != 'text':
        return [entry]
    entry.confidence = 'verified'
    entry.notes = 'Original file bytes; not executed. Bundled/minified code may differ from original author source.'
    result = [entry]
    if path.suffix.lower() == '.map':
        document = json.loads(entry.source)
        result.extend(source_map_entries(document, str(path.resolve()), name))
    elif path.suffix.lower() in {'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'}:
        matches = list(re.finditer(r'(?://[#@]\s*sourceMappingURL=|/\*[#@]\s*sourceMappingURL=)([^\s*]+)', entry.source))
        if matches:
            url = matches[-1][1]
            if url.startswith('data:application/json') and ';base64,' in url:
                data = base64.b64decode(url.split(';base64,', 1)[1], validate=True)
                if len(data) > 8 << 20:
                    raise ValueError('Inline source map exceeds 8 MiB')
                result.extend(source_map_entries(json.loads(data), str(path.resolve()), name + ' inline map'))
            elif not root and not re.match(r'[a-zA-Z][\w+.-]*:', url):
                # Standalone JS: only a local map inside the selected file's directory.
                candidate = (path.parent / url).resolve()
                if candidate.is_relative_to(path.parent.resolve()) and candidate.is_file() and not candidate.is_symlink() and candidate.suffix == '.map':
                    result.extend(text_entries(candidate))
    return result


def inspect_asar(path):
    path = Path(path)
    if path.stat().st_size > 512 << 20:
        raise ValueError('ASAR exceeds 512 MiB')
    origin = str(path.resolve())
    with path.open('rb') as stream:
        raw = stream.read(16)
        if len(raw) != 16:
            raise ValueError('Truncated ASAR header')
        size_pickle, header_size, payload_size, text_size = struct.unpack('<4I', raw)
        if size_pickle != 4 or not 8 <= header_size <= 8 << 20 or payload_size + 4 != header_size or text_size > header_size - 8:
            raise ValueError('Invalid ASAR Pickle header')
        text = stream.read(text_size)
        header = json.loads(text.decode('utf-8'))
        base = 8 + header_size
        size = path.stat().st_size
        entries, warnings, total = [], [], 0
        def visit(node, prefix='', depth=0):
            nonlocal total
            if not isinstance(node, dict) or depth > 32:
                raise ValueError('Invalid or deeply nested ASAR directory')
            for name, record in node.items():
                if not isinstance(name, str) or not name or name.endswith((' ', '.')) or PureWindowsPath(name).is_reserved() or any(ord(c)<32 or c in '<>"|?*' for c in name) or name in ('.', '..') or any(c in name for c in '/\\:\0') or not isinstance(record, dict):
                    raise ValueError('Invalid ASAR member name')
                name = prefix + name
                if 'files' in record:
                    visit(record['files'], name + '/', depth + 1)
                elif record.get('unpacked') or 'link' in record:
                    warnings.append('External unpacked/link member not read: ' + name)
                else:
                    offset, length = int(record['offset']), int(record['size'])
                    total += length
                    if offset < 0 or length < 0 or base + offset + length > size or total > 512 << 20 or len(entries) >= 20000:
                        raise ValueError('ASAR member range or expansion exceeds limits')
                    stream.seek(base + offset)
                    data = stream.read(length)
                    if len(data) != length:
                        raise ValueError('ASAR changed while reading')
                    entry = asset_entry(name, data, 'asar', origin, measure=False)
                    entry.container = 'asar'
                    if name.startswith('node_modules/'):
                        entry.kind = Kind.THIRD_PARTY
                    elif entry.source is not None:
                        entry.kind = Kind.USER_MODULE
                    entry.confidence = 'verified'
                    entry.provenance = {'source_file': origin, 'archive_entry': name,
                                        'file_offset': base + offset, 'length': length}
                    integrity = record.get('integrity', {})
                    if integrity.get('algorithm') == 'SHA256' and hashlib.sha256(data).hexdigest() != integrity.get('hash'):
                        entry.confidence = 'unresolved'
                        warnings.append('ASAR integrity mismatch: ' + name)
                    entries.append(entry)
                    if name.endswith('.map'):
                        try:
                            entries.extend(source_map_entries(json.loads(data), origin, name))
                        except (ValueError, UnicodeError, RecursionError):
                            warnings.append('Unreadable source map: ' + name)
        visit(header.get('files'))
        main = 'index.js'
        manifest = next((e for e in entries if e.name == 'package.json'), None)
        if manifest and manifest.source:
            try:
                info = json.loads(manifest.source)
                if isinstance(info, dict) and isinstance(info.get('main'), str):
                    main = info['main'].removeprefix('./')
            except (ValueError, RecursionError):
                warnings.append('Unreadable package.json')
        for entry in entries:
            if entry.name == main and entry.container == 'asar':
                entry.kind = Kind.ENTRYPOINT
        entries.sort(key=lambda e: e.kind != Kind.ENTRYPOINT)
    return 'Electron ASAR', entries, warnings, {'Inspection': 'Packed original files; links and external unpacked files are not followed; no JavaScript executed'}


def inspect_javascript(path):
    path = Path(path)
    if not path.exists():
        return None
    if path.suffix.lower() == '.asar' and path.is_file():
        return inspect_asar(path)
    if path.is_dir():
        archive = path / 'resources' / 'app.asar'
        if archive.is_file() and archive.resolve().is_relative_to(path.resolve()):
            return inspect_asar(archive)
    if path.is_dir() or path.name == 'package.json':
        root = path.resolve() if path.is_dir() else path.parent.resolve()
        manifest = root / 'package.json'
        info = {}
        if manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 1 << 20:
            info = json.loads(manifest.read_text(encoding='utf-8-sig'))
        dependencies = {**info.get('dependencies', {}), **info.get('devDependencies', {})}
        nextjs = 'next' in dependencies or root.name == '.next' or (root / '.next').is_dir() or (root / 'BUILD_ID').is_file()
        kind = 'Next.js project / build' if nextjs else 'Node.js / JavaScript project'
        entries = []
        for file in project_files(root):
            entries.extend(text_entries(file, root))
            if len(entries) > 4000 or sum(len(e.payload) for e in entries) > 96 << 20:
                raise ValueError('Project and source-map expansion exceeds limits')
        return kind, entries, [], {'Project name': str(info.get('name', 'Unknown')),
            'Framework evidence': 'next dependency or .next build marker' if nextjs else 'Selected source folder / package.json',
            'Recovery': 'Original sources, bundled code, and embedded sourcesContent when available; hooks/config never executed',
            'Limits': 'No V8/bytenode/pkg snapshot decompilation; missing source maps do not establish original author source'}
    if path.suffix.lower() in {'.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.map'}:
        entries = text_entries(path)
        return 'JavaScript / TypeScript source and maps', entries, [], {'Recovery': 'Original text and embedded source-map sourcesContent; no JavaScript executed'}
    return None


def beautify(source):
    if len(source.encode('utf-8')) > 1 << 20:
        raise ValueError('Formatted JavaScript is limited to 1 MiB; original Text / Code remains available')
    import jsbeautifier
    options = jsbeautifier.default_options()
    options.indent_size = 2
    options.eval_code = False
    options.unescape_strings = False
    return jsbeautifier.beautify(source, options)


def symbols(source):
    """Conservative navigation hints, not a full JS/TS parser or call graph."""
    pattern = re.compile(r'\b(?:async\s+)?function\s+([\w$]+)\s*\(|\bclass\s+([\w$]+)|\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s+)?(?:\([^\n]*?\)|[\w$]+)\s*=>')
    return [{'name': next(g for g in match.groups() if g), 'line': source.count('\n', 0, match.start()) + 1,
             'confidence': 'guessed', 'evidence': 'Text pattern; comments or strings may resemble declarations'}
            for match in list(pattern.finditer(source))[:1000]]
