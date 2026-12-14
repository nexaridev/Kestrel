"""Optional static Ghidra/CFR adapters. Targets are data, never launch commands."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from .models import Kind, ModuleEntry, Status
from .project import fingerprint

RELEASES = {
    'jadx': ('https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip',
             '1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3', 80 << 20),
    'cfr': ('https://github.com/leibnitz27/cfr/releases/download/0.152/cfr-0.152.jar',
            'f686e8f3ded377d7bc87d216a90e9e9512df4156e75b06c655a16648ae8765b2', 3 << 20),
    'ghidra': ('https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip',
               '2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67', 600 << 20),
}


def tool_root():
    return Path(os.environ.get('LOCALAPPDATA', str(Path.home() / '.local/share'))) / 'Kestrel' / 'tools'


def backend(name):
    configured = os.environ.get('KESTREL_' + name.upper())
    roots = [Path(configured)] if configured else []
    roots += [tool_root() / name, Path(__file__).resolve().parents[2] / 'tools' / name]
    for root in roots:
        if name == 'jadx':
            candidates = [root] if root.is_file() else sorted(root.glob('lib/jadx*.jar'))
        elif name == 'cfr':
            candidates = [root] if root.is_file() else sorted(root.glob('cfr*.jar'))
        else:
            filename = 'analyzeHeadless.bat' if os.name == 'nt' else 'analyzeHeadless'
            candidates = [root] if root.is_file() else [root / 'support' / filename, *root.glob('*/support/' + filename)]
        for path in candidates:
            if path.is_file():
                return str(path.resolve())
    return None


def java():
    home = os.environ.get('JAVA_HOME')
    executable = Path(home) / 'bin/java.exe' if home and os.name == 'nt' else Path(home) / 'bin/java' if home else None
    return str(executable) if executable and executable.is_file() else shutil.which('java')


def status():
    return {'java': java(), **{name: backend(name) for name in RELEASES}, 'tools_directory': str(tool_root())}


def install(name, directory=None):
    import urllib.request
    import zipfile
    from pathlib import PurePosixPath
    if name not in RELEASES:
        raise ValueError('Unknown language backend')
    url, expected, limit = RELEASES[name]
    target = Path(directory) if directory else tool_root() / name
    if target.exists() and any(target.iterdir()):
        raise ValueError('Choose an empty backend directory; existing files were preserved')
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent, prefix='backend-') as temp:
        archive = Path(temp) / 'download'
        digest = hashlib.sha256()
        total = 0
        with urllib.request.urlopen(url, timeout=60) as response, archive.open('wb') as output:
            while chunk := response.read(1 << 20):
                total += len(chunk)
                if total > limit:
                    raise ValueError('Backend download exceeds its size limit')
                digest.update(chunk)
                output.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError('Backend checksum mismatch; installation cancelled')
        staged = Path(temp) / 'staged'
        staged.mkdir()
        if name == 'cfr':
            shutil.copyfile(archive, staged / 'cfr-0.152.jar')
            license_path = Path(__file__).resolve().parents[1] / 'licenses' / 'CFR-LICENSE.txt'
            shutil.copyfile(license_path, staged / 'CFR-LICENSE.txt')
        else:
            with zipfile.ZipFile(archive) as bundle:
                size = 0
                seen = set()
                for item in bundle.infolist():
                    path = PurePosixPath(item.filename.replace('\\', '/'))
                    size += item.file_size
                    key = str(path).casefold()
                    if (path.is_absolute() or '..' in path.parts or ':' in str(path)
                            or any(p.endswith(('.', ' ')) for p in path.parts)
                            or (item.external_attr >> 16) & 0o170000 == 0o120000
                            or key in seen or size > 2 << 30):
                        raise ValueError('Unsafe backend archive')
                    seen.add(key)
                bundle.extractall(staged)
        if target.exists():
            target.rmdir()
        staged.rename(target)
    return str(target)


def format_kind(path):
    with Path(path).open('rb') as stream:
        magic = stream.read(8)
    if magic.startswith(b'\xca\xfe\xba\xbe'):
        # Universal Mach-O also uses CAFEBABE, but nfat_arch is not a classfile version.
        return 'JVM class' if int.from_bytes(magic[6:8], 'big') >= 45 else 'Mach-O'
    if magic.startswith(b'\x7fELF'):
        return 'ELF'
    if magic[:4] in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe', b'\xbe\xba\xfe\xca'):
        return 'Mach-O'
    if magic.startswith(b'MZ'):
        return 'PE'
    if Path(path).suffix.lower() == '.jar' and magic.startswith(b'PK'):
        return 'JVM JAR'
    return None


def run_tool(command, timeout, directory, env=None):
    with tempfile.TemporaryFile() as log:
        try:
            process = subprocess.Popen(command, cwd=directory, stdin=subprocess.DEVNULL,
                stdout=log, stderr=log, env=env, start_new_session=os.name != 'nt',
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            if os.name == 'nt':
                subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            else:
                import signal
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise ValueError('Static backend exceeded its analysis time limit') from exc
        log.seek(0, 2)
        end = log.tell()
        log.seek(max(0, end - 16000))
        text = log.read(16000).decode('utf-8', 'replace')
    if process.returncode:
        raise ValueError('Static backend failed: ' + text[-12000:])
    return text


def analyze_native(path, function=None, max_functions=200, timeout=180, *, processor=None, base_address=None):
    path = Path(path).resolve()
    if processor is not None and not re.fullmatch(r'[A-Za-z0-9_+.:-]{1,128}', processor):
        raise ValueError('Use a Ghidra processor language ID, for example x86:LE:64:default')
    if base_address is not None and processor is None:
        raise ValueError('A raw base address requires an explicit processor')
    if base_address is not None and not re.fullmatch(r'(?:0x)?[0-9a-fA-F]{1,16}', str(base_address)):
        raise ValueError('Raw base address must be a hexadecimal address up to 64 bits')
    if max_functions < 1 or timeout < 1:
        raise ValueError('Function count and timeout must be positive')
    executable = backend('ghidra')
    if not executable:
        raise ValueError('Install Ghidra with backends install --backend ghidra, or configure KESTREL_GHIDRA')
    if Path(executable).resolve() == path:
        raise ValueError('Backend cannot be the input file')
    if function and not re.fullmatch(r'[0-9a-fA-F]{1,16}', function.removeprefix('0x')):
        raise ValueError('Select a function by hexadecimal address')
    before = fingerprint(path)
    with tempfile.TemporaryDirectory(prefix='kestrel-ghidra-', ignore_cleanup_errors=True) as temp:
        root = Path(temp)
        # Copy to a fixed safe name: hostile filenames cannot turn into headless options.
        sample = root / 'input.bin'
        shutil.copyfile(path, sample)
        output = root / 'result.json'
        scripts = Path(__file__).resolve().parents[1] / 'backend_scripts'
        analysis_budget = max(10, min(timeout // 3, 120))
        export_budget = max(1, timeout - analysis_budget - 25)
        command = [executable, str(root), 'Analysis', '-import', str(sample), '-deleteProject',
            '-analysisTimeoutPerFile', str(analysis_budget), '-max-cpu', '2',
            '-scriptPath', str(scripts), '-postScript', 'KestrelExport.java', str(output),
            str(max_functions), function.removeprefix('0x') if function else 'all', str(export_budget)]
        if processor:
            address = str(base_address or '0').removeprefix('0x')
            command.extend(['-loader', 'BinaryLoader', '-processor', processor,
                            '-loader-baseAddr', '0x' + address,
                            '-preScript', 'KestrelRawEntry.java', address])
        env = dict(os.environ)
        if not env.get('JAVA_HOME') and java():
            env['JAVA_HOME'] = str(Path(java()).parent.parent)
        if env.get('JAVA_HOME'):
            env['JAVA_HOME_OVERRIDE'] = env['JAVA_HOME']
        run_tool(command, timeout, root, env)
        if not output.exists() or output.stat().st_size > 32 << 20:
            raise ValueError('Ghidra did not produce a bounded analysis report')
        report = json.loads(output.read_text(encoding='utf-8'))
    if fingerprint(path) != before:
        raise ValueError('Input changed during analysis; result discarded')
    if function and not report.get('functions'):
        raise ValueError('No function starts at the selected address')
    report.update(input=str(path), sha256=before, backend='Ghidra', executed=False,
        confidence='guessed', import_mode='raw' if processor else 'auto', processor_override=processor, base_address=base_address, limits='C-like reconstruction; types, names and function boundaries may be inferred. Analysis and export are time-bounded and can be incomplete. Analysis-only aliases do not patch the executable.')
    return report


def analyze_jvm(path, timeout=90):
    path = Path(path).resolve()
    if format_kind(path) not in ('JVM class', 'JVM JAR') or path.stat().st_size > 32 << 20:
        raise ValueError('CFR expects a class or JAR file up to 32 MiB')
    executable, jar = java(), backend('cfr')
    if not executable or not jar:
        raise ValueError('Java and CFR are required. Use backends install --backend cfr')
    if Path(executable).resolve() == path or Path(jar).resolve() == path:
        raise ValueError('Backend cannot be the input file')
    before = fingerprint(path)
    with tempfile.TemporaryDirectory(prefix='kestrel-cfr-') as temp:
        root = Path(temp)
        sample = root / ('input.jar' if format_kind(path) == 'JVM JAR' else 'input.class')
        shutil.copyfile(path, sample)
        output = root / 'source'
        run_tool([executable, '-Xmx512m', '-jar', jar, str(sample), '--outputdir', str(output),
                  '--silent', 'true'], timeout, root)
        files, total = [], 0
        for source in sorted(output.rglob('*.java')):
            total += source.stat().st_size
            if total > 16 << 20 or len(files) >= 1000:
                raise ValueError('JVM source output exceeds 16 MiB or 1000 classes')
            files.append({'name': source.relative_to(output).as_posix(), 'source': source.read_text(encoding='utf-8-sig')})
        if not files:
            raise ValueError('CFR did not recover Java-like source')
    if fingerprint(path) != before:
        raise ValueError('Input changed during analysis; result discarded')
    return {'input': str(path), 'sha256': before, 'backend': 'CFR', 'executed': False,
            'confidence': 'guessed', 'classes': files,
            'limits': 'Java-like reconstruction. Kotlin/Scala source syntax and original local names are not guaranteed.'}


TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\b[A-Za-z_$][\w$]*\b', re.S)


def rename_identifiers(source, aliases):
    keywords = set('auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while class new delete true false'.split())
    for old, new in aliases.items():
        if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', old) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', new) or old in keywords or new in keywords:
            raise ValueError('Names must be valid C identifiers')
    return TOKEN.sub(lambda match: aliases.get(match[0], match[0]), source)


def report_entries(report, aliases=None, workspace_state=None):
    result = []
    workspace = None
    if 'functions' in report and workspace_state:
        from .native_workspace import NativeWorkspace
        workspace = NativeWorkspace(report, workspace_state)
    for record in report.get('functions', report.get('classes', [])):
        address = record.get('address', record['name'])
        names = (aliases or {}).get(address, {})
        source = workspace.render(address) if workspace else rename_identifiers(record.get('source', ''), names)
        label = workspace.names(address).get(record['name'], record['name']) if workspace else record['name']
        entry = ModuleEntry(name=label + (' @ ' + address if 'address' in record else ''),
            kind=Kind.NATIVE, container='native-code' if 'functions' in report else 'jvm-code',
            content_type='c-pseudocode' if 'functions' in report else 'java-source',
            payload=source.encode('utf-8'), source=source, status=Status.PARTIAL,
            origin_path=report['input'], confidence=record.get('status', 'guessed'), notes=report['limits'], size=len(source.encode('utf-8')),
            provenance={'sha256': report['sha256'], 'backend': report['backend'], 'function': address})
        result.append(entry)
        if record.get('blocks'):
            from .native_refs import NativeGraph
            blocks = record['blocks']
            ids = {b['address']: i for i, b in enumerate(blocks)}
            graph = {'blocks': [], 'edges': [], 'scope': entry.name}
            for block in blocks:
                number = ids[block['address']]
                graph['blocks'].append({'id': number, 'start': number, 'end': number,
                    'label': 'Block ' + block['address'],
                    'category': 'Condition' if len(block['edges']) > 1 else 'Return' if not block['edges'] else 'Data',
                    'explanation': ['Native instructions at ' + block['address'] + '. Branches reflect Ghidra static analysis; runtime values are unresolved.'],
                    'instructions': [{'offset': i, 'opname': text, 'argument': ''} for i, text in enumerate(block['instructions'])]})
                for edge in block['edges']:
                    if edge['target'] in ids:
                        graph['edges'].append({'source': number, 'target': ids[edge['target']],
                            'kind': 'branch' if edge['kind'].startswith('CONDITIONAL') else 'fallthrough' if 'FALL' in edge['kind'] else 'jump',
                            'explanation': edge['kind'] + ' from ' + block['address'] + ' to ' + edge['target']})
            result.append(ModuleEntry(name=entry.name + ' / CFG', kind=Kind.NATIVE, container='native-cfg',
                content_type='native-cfg', code=NativeGraph(graph), origin_path=report['input'],
                confidence='guessed', provenance=entry.provenance))
    return result


def inspect_language(path):
    if not Path(path).is_file():
        return None
    if Path(path).suffix.lower() in ('.apk', '.dex'):
        from .android import inspect_android
        return inspect_android(path)
    kind = format_kind(path)
    if kind not in ('JVM class', 'JVM JAR', 'ELF', 'Mach-O'):
        return None
    if Path(path).stat().st_size > 64 << 20:
        raise ValueError('Language inspection input exceeds 64 MiB')
    data = Path(path).read_bytes()
    note = ('Use Analyze → Recover native / JVM code, or CLI decompile-jvm.' if kind.startswith('JVM')
            else 'Use Analyze → Recover native / JVM code, or CLI decompile-native.')
    entry = ModuleEntry(name=Path(path).name, kind=Kind.NATIVE, container='language-input', payload=data,
        size=len(data), origin_path=str(path), status=Status.NATIVE, notes=note, confidence='verified')
    entries = [entry]
    if kind == 'JVM JAR':
        import zipfile
        from .assets import asset_entry
        with zipfile.ZipFile(path) as archive:
            size = 0
            for item in archive.infolist():
                if item.is_dir():
                    continue
                size += item.file_size
                if size > 64 << 20 or item.file_size > 16 << 20 or len(entries) >= 2000:
                    raise ValueError('JAR resource expansion exceeds limits')
                data = archive.read(item)
                resource = asset_entry(item.filename, data, 'jvm-archive', str(path))
                resource.provenance = {'source_file': str(path), 'archive_entry': item.filename}
                entries.append(resource)
    return kind, entries, [], {'Recovery': note, 'Confidence': 'Header recognized; source not yet recovered'}
