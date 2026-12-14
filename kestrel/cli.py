"""Machine-readable, static inspection interface for Kestrel."""
from __future__ import annotations

import argparse
import importlib.util
import json
import marshal
import subprocess
import sys
import tokenize
from pathlib import Path

from .core import pyc
from .core.analysis import analyze
from .core.decompiler import RecoveryDecompiler, output_is_incomplete
from .core.flow import control_flow, scopes


def compatible_code(entry):
    if entry.content_type in ('native-graph', 'native-cfg'):
        return entry.code
    if entry.container == 'lua':
        if entry.code is None:
            raise ValueError('Lua flow requires supported standard Lua bytecode; source text and LuaJIT are not decoded as PUC Lua.')
        return entry.code
    if entry.source is not None:
        return compile(entry.source, entry.name, "exec", dont_inherit=True)
    local = f"{sys.version_info.major}.{sys.version_info.minor}"
    if entry.pyc_magic and entry.pyc_magic != pyc.LOCAL_MAGIC:
        raise ValueError("Bytecode signature differs from the local interpreter; graph unavailable.")
    if entry.python_version not in ("Unknown", local):
        raise ValueError(f"Python {entry.python_version} bytecode needs a matching interpreter; graph unavailable.")
    return pyc.load_code(entry.payload)


def main(argv=None):
    from . import __version__
    parser = argparse.ArgumentParser(description="Kestrel static inspection CLI (JSON output; never executes package entrypoints)")
    parser.add_argument('--version',action='version',version='Kestrel '+__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    smoke = commands.add_parser("selftest", help="Test inspection and graph generation with a fixed harmless sample")
    smoke.add_argument("--build", action="store_true", help="Also build and run only the fixed generated sample")
    managed = commands.add_parser("decompile-managed", help="Read-only ILSpy C# / CIL recovery for a managed PE")
    managed.add_argument("path")
    managed.add_argument("--il", action="store_true")
    commands.add_parser("formats", help="Report inspection capabilities and explicit unsupported formats")
    hexadecimal = commands.add_parser("hex", help="Read bounded bytes without modifying the file")
    hexadecimal.add_argument("path")
    hexadecimal.add_argument("--module", help="Optional exact member name, otherwise read the input file")
    hexadecimal.add_argument("--container")
    hexadecimal.add_argument("--offset", type=lambda s: int(s, 0), default=0)
    hexadecimal.add_argument("--length", type=lambda s: int(s, 0), default=256)
    commands.add_parser("doctor", help="Report interpreter, optional build tools and decompiler discovery")
    detection = commands.add_parser('detect',help='File overview with compiler, linker, packer and protector evidence')
    detection.add_argument('path')
    evidence = commands.add_parser('evidence',help='Measured blob facts and provenance; optional extracted member')
    evidence.add_argument('path')
    evidence.add_argument('--module')
    evidence.add_argument('--container')
    for command in ("inspect", "graph", "decompile"):
        sub = commands.add_parser(command)
        sub.add_argument("path")
        if command in ("graph", "decompile"):
            sub.add_argument("--module", required=command == 'graph', help="Exact member name from inspect")
            sub.add_argument("--container", help="Disambiguate duplicate module names")
        if command == 'decompile':
            sub.add_argument('--engine', choices=['auto', 'native', 'pycdc', 'unluac'], default='auto')
        if command == 'graph':
            sub.add_argument("--scope", default="<module>", help="Scope path (listed in graph output)")
            sub.add_argument('--max-block-instructions', type=int, help='Split long Python blocks into readable display segments (8–200); added edges are fallthrough')
    check = commands.add_parser("check-source", help="Compile source to bytecode for syntax validation only; never execute it")
    check.add_argument("path")
    from . import cli_workbench
    cli_workbench.configure(commands)
    args = parser.parse_args(argv)
    try:
        if args.command=='mcp':
            cli_workbench.run(args)
            return 0
        if args.command in cli_workbench.COMMANDS:
            output={'ok':True,**cli_workbench.run(args)}
        elif args.command == "selftest":
            from .core.smoke import selftest
            output = selftest(args.build)
        elif args.command == "decompile-managed":
            result = analyze(args.path)
            if result.error or result.format != ".NET managed PE":
                raise ValueError(result.error or "Input is not a managed .NET PE assembly")
            from .core.managed import decompile, backend
            if not backend():
                raise ValueError("ILSpy is unavailable; configure KESTREL_ILSPY")
            text, warnings = decompile(args.path, args.il)
            output = {"ok": not any("failed" in w.lower() or "exited" in w.lower() for w in warnings),
                      "language": "CIL" if args.il else "C#", "text": text, "warnings": warnings}
            if not output["ok"]:
                print(json.dumps(output))
                return 1
        elif args.command == "formats":
            output = {"ok": True, "capabilities": [
                {"format": "PyInstaller", "support": "container extraction; best-effort Python recovery"},
                {"format": "Android APK / DEX", "support": "Manifest, permissions, resources and optional JADX Java / Smali"},
                {"format": "Standalone PYZ / PYC", "support": "Python archive / bytecode inspection"},
                {'format': 'Lua', 'support': 'source text; standard 5.1–5.4 chunk functions, bytecode, constants and flow; optional unluac source recovery'},
                {"format": "zipapp / PEX / wheel / egg / ZIP", "support": "ZIP members and original-source inspection; nested archives remain resources"},
                {"format": ".NET managed PE", "support": "C# / CIL through optional ILSpy; metadata, hex and strings"},
                {"format": "Native Windows PE", "support": "PE / ELF / Mach-O: optional Ghidra C-like pseudocode, functions and basic-block flow; inferred names/types"}],
                "jvm": "Optional CFR Java-like source for class/JAR files; Java, Kotlin and Scala compiled bytecode",
                "binary_inspection": "Length-prefixed zlib VFS named assets and automatic companion archives; otherwise bounded PNG/JPEG/ZIP/WAVE/WebP carving, text/image/audio views",
                "not_implemented": ["Nuitka reconstruction", "cx_Freeze reconstruction", "py2exe reconstruction", "arbitrary executable patching"],
                "coverage_note": "Support is format-specific; this is not a claim that every Python packager/version has been tested."}
        elif args.command == "hex":
            if args.offset < 0 or not 1 <= args.length <= (1 << 20):
                raise ValueError("Offset must be nonnegative and length must be 1–1048576 bytes")
            if args.module:
                result = analyze(args.path)
                if result.error:
                    raise ValueError(result.error)
                matches = [e for e in result.entries if e.name == args.module and (not args.container or e.container == args.container)]
                if len(matches) != 1:
                    raise ValueError("Select exactly one member using --module and optionally --container")
                data = matches[0].payload[args.offset:args.offset + args.length]
            else:
                with open(args.path, "rb") as stream:
                    stream.seek(args.offset)
                    data = stream.read(args.length)
            output = {"ok": True, "offset": args.offset, "length": len(data), "hex": data.hex(),
                      "offset_basis": "member payload" if args.module else "input file", "read_only": True}
        elif args.command == "doctor":
            decompiler = RecoveryDecompiler()
            from .core.lua_backend import backend as lua_backend
            import shutil
            output = {"ok": True, "python": sys.version.split()[0], "executable": sys.executable,
                      "magic": pyc.LOCAL_MAGIC.hex(), "decompiler": 'kestrel-native', "optional_pycdc": decompiler.path,
                      "pyinstaller_available": importlib.util.find_spec("PyInstaller") is not None,
                      'unluac': str(lua_backend()) if lua_backend() else None, 'java': shutil.which('java'),
                      "graph_requires": "Bytecode compatible with this interpreter, or packaged source"}
        elif args.command in ('detect','evidence'):
            if args.command == 'evidence' and not args.module:
                from .core.blob_evidence import facts
                target=Path(args.path)
                if target.stat().st_size>64 << 20:
                    raise ValueError('Evidence input exceeds 64 MiB')
                output={'ok':True,'provenance':{'source_file':str(target.resolve()),'offset':0,'offset_basis':'original file bytes'},
                        'measurements':facts(target.read_bytes())}
            else:
                result=analyze(args.path)
                if result.error:
                    raise ValueError(result.error)
                if args.command=='detect':
                    item=next((e for e in result.entries if e.content_type=='detection'),None)
                    if result.properties.get('Protector')=='PyArmor':
                        output={'ok':True,'format':result.format,'protector':'PyArmor','protector_status':'detected','properties':result.properties,'warnings':result.warnings,'evidence':[{'module':e.name,'normalization':e.provenance.get('normalization')} for e in result.entries if e.evidence.get('pyarmor')]}
                    elif item is None:
                        output={'ok':True,'format':result.format,'properties':result.properties,'warnings':result.warnings,
                                'protector_status':'unresolved; no PE detection overview for this format'}
                    else:
                        output={'ok':True,**json.loads(item.source)}
                else:
                    matches=[e for e in result.entries if e.name==args.module and (not args.container or e.container==args.container)]
                    if len(matches)!=1:
                        raise ValueError('Select exactly one entry with --module and optional --container')
                    from .core.blob_evidence import facts
                    item=matches[0]
                    output={'ok':True,'name':item.name,'confidence':item.confidence,'provenance':item.provenance,
                            'measurements':item.evidence or facts(item.payload)}
        elif args.command == "check-source":
            with tokenize.open(args.path) as stream:
                source = stream.read()
            compile(source, args.path, "exec", dont_inherit=True)
            output = {"ok": True, "path": args.path, "syntax": "valid", "executed": False}
        else:
            result = analyze(args.path)
            if result.error:
                raise ValueError(result.error)
            if args.command == "inspect":
                output = {"ok": True, "path": result.path, "format": result.format,
                    "python_version": result.python_version, "version_evidence": result.version_evidence,
                    "warnings": result.warnings, "properties": result.properties, "entries": [
                        {"name": e.name, "container": e.container, "kind": e.kind.value,
                         "size": e.size, "python_version": e.python_version,
                         "content_type": e.content_type, "origin_path": e.origin_path,
                         "confidence":e.confidence,"provenance":e.provenance,"protector":e.provenance.get("protector"),
                         "magic_type":e.evidence.get('magic_type','unknown'),
                         "entropy_bits_per_byte":e.evidence.get('entropy_bits_per_byte'),
                         "magic": e.pyc_magic.hex() or None, "original_source": e.source is not None}
                        for e in result.entries]}
            else:
                matches = [e for e in result.entries if (not args.module or e.name == args.module) and
                           (not args.container or e.container == args.container)]
                if args.command == 'decompile' and not args.module and result.format.startswith('Lua') and len(matches) > 1:
                    matches = [entry for entry in matches if entry.code is not None and entry.code.main]
                if args.command == 'decompile' and not args.module and result.format in ('Binary with Lua', 'Length-prefixed zlib archive'):
                    matches = [entry for entry in matches if entry.kind.value == 'entrypoint']
                if len(matches) != 1:
                    raise ValueError("Module must match exactly one entry; use inspect and --container to select it.")
                if args.command == 'decompile' and matches[0].content_type == 'lua-source':
                    print(json.dumps({'ok':True,'language':'Lua','source':matches[0].source,'original_source':True,
                                      'executed':False,'engine':'original-source'},ensure_ascii=True))
                    return 0
                code = compatible_code(matches[0])
                if args.command == 'decompile':
                    if matches[0].container == 'lua':
                        if args.engine not in ('auto', 'unluac'):
                            raise ValueError('Lua source recovery uses --engine unluac (or auto). Native Lua inspection is available through graph and the GUI bytecode view.')
                        from .core.lua_backend import decompile as lua_decompile
                        source, warnings = lua_decompile(code.chunk)
                        output = {'ok':not any('failed' in w or 'unavailable' in w for w in warnings),
                                  'language':'Lua', 'module':matches[0].name,'source':source,'warnings':warnings,
                                  'complete':False,'verified':False,'executed':False,'engine':'unluac','whole_chunk':True}
                        print(json.dumps(output, ensure_ascii=True))
                        return 0 if output['ok'] else 1
                    decompiler = RecoveryDecompiler(args.engine)
                    if matches[0].evidence.get('pyarmor'):
                        from .core.analysis import RenderTask
                        from dataclasses import replace
                        source,warnings=RenderTask(replace(matches[0],code=code),'approx',decompiler)._render()
                    else:
                        source, warnings = decompiler.decompile(marshal.dumps(code), pyc.LOCAL_MAGIC)
                    output = {'ok': source is not None, 'module': matches[0].name, 'source': source,
                              'warnings': warnings, 'complete': source is not None and not output_is_incomplete(warnings),
                              'executed': False, 'engine': args.engine, 'normalization':({'protector':'PyArmor','payload_decoded':not matches[0].evidence['pyarmor']['partial'],'source_view':'analysis-only'} if matches[0].evidence.get('pyarmor') else None)}
                    print(json.dumps(output, ensure_ascii=True))
                    return 0 if source is not None else 1
                available = dict(scopes(code))
                if (matches[0].container == 'lua' or matches[0].content_type=='native-graph') and args.scope == '<module>':
                    args.scope = next(iter(available))
                if args.scope not in available:
                    raise ValueError("Unknown scope. Available scopes: " + ", ".join(available))
                output = {"ok": True, "module": args.module, "scope": args.scope,
                          "scopes": list(available), **control_flow(available[args.scope], max_block_instructions=args.max_block_instructions)}
        print(json.dumps(output, ensure_ascii=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, IndexError, ImportError, SyntaxError, EOFError, subprocess.TimeoutExpired) as exc:
        error = {"ok": False, "error": type(exc).__name__, "message": str(exc)}
        if isinstance(exc, SyntaxError):
            error.update(line=exc.lineno, column=exc.offset)
        print(json.dumps(error, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
