from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, QRunnable, QThread, Signal

from . import pyc
from .container import ArchiveError, CArchive
from .decompiler import ExternalDecompiler, output_is_incomplete
from .models import Kind, ModuleEntry, Status
from .packages import read_package
from .binary import inspect_pe
from .carve import inspect_bin
from .images import inspect_image
from .lua import inspect_lua
from .bebras import inspect_archive, companion_archives
from .managed import decompile as decompile_managed
from pathlib import Path

STDLIB = set(getattr(sys, "stdlib_module_names", ()))


def _top(name: str) -> str:
    return name.replace("\\", "/").split("/")[-1].split(".")[0]


def _is_pyinstaller_runtime_script(name: str) -> bool:
    top = _top(name).casefold()
    return top == "pyiboot01_bootstrap" or top.startswith("pyi_rth_")


def _is_pyinstaller_internal(name: str) -> bool:
    top = _top(name).casefold()
    return (
        top.startswith("pyimod")
        or top == "pyiboot01_bootstrap"
        or top.startswith("pyi_rth_")
    )


def _classify(entry: ModuleEntry) -> None:
    top = _top(entry.name)
    if _is_pyinstaller_internal(entry.name):
        entry.kind = Kind.THIRD_PARTY
        return
    if top in STDLIB:
        entry.kind = Kind.STDLIB
        return
    try:
        spec = importlib.util.find_spec(top)
    except (ImportError, ValueError):
        spec = None
    origin = (getattr(spec, "origin", "") or "") if spec else ""
    if "site-packages" in origin or "dist-packages" in origin:
        entry.kind = Kind.THIRD_PARTY
    else:
        entry.kind = Kind.USER_MODULE


@dataclass
class AnalysisResult:
    path: str = ""
    entries: list[ModuleEntry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    format: str = "PyInstaller"
    properties: dict[str, str] = field(default_factory=dict)
    pyver: int = 0
    python_version: str = "Unknown"
    version_evidence: str = "No bytecode signature or container version"
    error: str | None = None


def analyze(path: str) -> AnalysisResult:
    res = AnalysisResult(path=path)
    arch = None
    try:
        from .normalize.pyarmor import inspect_file as inspect_pyarmor
        normalized=inspect_pyarmor(path)
        if normalized is not None:
            res.format,res.entries,res.warnings,res.properties=normalized
            res.python_version=res.properties['Detected Python']
            res.version_evidence='PyArmor header and statically decoded marshal stream'
            return res
        if Path(path).suffix.lower() in ('.7z','.rar','.tar','.gz','.bz2','.xz','.tgz','.cab','.iso','.zst'):
            from .unpack import inspect_archive as inspect_generic_archive
            res.format,res.entries,res.warnings,res.properties=inspect_generic_archive(path)
            return res
        if Path(path).suffix.lower()=='.pak':
            from .pak import inspect_pak
            pak=inspect_pak(path)
            if pak is not None:
                res.format,res.entries,res.warnings,res.properties=pak
                return res
        from .javascript import inspect_javascript
        javascript = inspect_javascript(path)
        if javascript is not None:
            res.format, res.entries, res.warnings, res.properties = javascript
            res.python_version = 'Not applicable'
            res.version_evidence = 'Selected JavaScript source/build, package manifest or ASAR structure; no project code executed'
            return res
        archive = inspect_archive(path)
        if archive is not None:
            res.format, res.entries, res.warnings, res.properties = archive
            res.python_version = 'Not applicable'
            res.version_evidence = 'Validated Bebras VFS directory and zlib stream; original assets'
            return res
        lua = inspect_lua(path)
        if lua is not None:
            res.format, res.entries, res.warnings, res.properties = lua
            res.python_version = 'Not applicable'
            res.version_evidence = 'Lua signature/header' if 'bytecode' in res.format else 'Lua source extension; text not executed'
            return res
        image = inspect_image(path)
        if image is not None:
            res.format, res.entries, res.warnings, res.properties = image
            res.python_version = "Not applicable"
            res.version_evidence = "Image container metadata"
            return res
        from .language_backends import inspect_language
        language = inspect_language(path)
        if language is not None:
            res.format, res.entries, res.warnings, res.properties = language
            res.python_version = 'Not applicable'
            res.version_evidence = 'Recognized file magic; static backend available separately'
            return res
        package = read_package(path)
        if package is not None:
            res.format, res.entries, res.warnings = package
        else:
            try:
                arch = CArchive(path)
            except ArchiveError:
                binary = inspect_pe(path)
                if binary is None and Path(path).suffix.lower() == ".bin":
                    binary = inspect_bin(path)
                if binary is None and Path(path).suffix.lower() in ('.pak', '.dat', '.txt', '.html', '.ks', '.json', '.css', '.md', '') and Path(path).stat().st_size <= 512 << 20:
                    from .assets import asset_entry
                    raw = asset_entry(Path(path).name, Path(path).read_bytes(), 'raw-file', str(path), measure=False)
                    binary = ('File', [raw], [], {})
                if binary is None:
                    raise
                res.format, res.entries, res.warnings, res.properties = binary
                if res.format in ('Windows PE (native inspection)', '.NET managed PE'):
                    from .native_refs import entries as native_entries
                    native, warnings = native_entries(path)
                    res.entries.extend(native)
                    res.warnings.extend(warnings)
                    companions = companion_archives(path) if res.format == 'Windows PE (native inspection)' else None
                    if companions:
                        entries, warnings, properties = companions
                        res.entries.extend(entries)
                        res.warnings.extend(warnings)
                        res.properties.update(properties)
                        res.format = 'Binary with Lua'
                res.python_version = "Not applicable"
                res.version_evidence = "No Python version inferred"
                return res
            res.pyver = arch.pyver
            res.entries = arch.load()
            res.warnings.extend(arch.warnings)
    except (ArchiveError, ValueError) as exc:
        res.error = str(exc)
        return res
    except OSError as exc:
        res.error = f"Could not read file: {exc}"
        return res
    finally:
        if arch:
            arch.close()

    versions = {pyc.version_from_magic(e.pyc_magic) for e in res.entries if e.pyc_magic}
    versions.discard("Unknown")
    cookie_version = pyc.version_from_cookie(res.pyver)
    if cookie_version != "Unknown":
        versions.add(cookie_version)
    res.python_version = ", ".join(sorted(versions)) or "Unknown"
    res.version_evidence = (
        "Container version and/or bytecode signatures" if versions
        else "Source-only or unrecognized bytecode signature"
    )
    if len(versions) > 1:
        res.warnings.append("Multiple Python versions detected; compatibility is checked per module.")
    for entry in res.entries:
        entry.python_version = pyc.version_from_magic(entry.pyc_magic) if entry.pyc_magic else cookie_version
        if entry.kind in (Kind.NATIVE, Kind.RESOURCE):
            continue
        if entry.kind is not Kind.ENTRYPOINT:
            _classify(entry)
        if entry.typecode == "s":
            entry.kind = (
                Kind.THIRD_PARTY
                if _is_pyinstaller_runtime_script(entry.name)
                else Kind.ENTRYPOINT
            )

    from .normalize.pyarmor import normalize_entries
    normalized=normalize_entries(res.entries)
    if normalized:
        res.properties['Protector']='PyArmor'
        res.properties['PyArmor modules']=str(len(normalized))
        res.properties['PyArmor normalization']='partial' if any(r['partial'] for r in normalized) else 'decoded; protection hooks remain opaque'

    scripts = [
        e for e in res.entries
        if e.kind == Kind.ENTRYPOINT
    ]
    if not scripts:
        res.warnings.append("No explicit entrypoint (script) was found.")
    elif len(scripts) > 1:
        res.warnings.append(f"Found {len(scripts)} application script entries.")

    res.entries.sort(key=lambda e: (e.kind.value, e.name.lower()))
    return res


class AnalysisWorker(QThread):
    progress = Signal(str)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, path: str) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            self.progress.emit("Parsing executable container...")
            res = analyze(self.path)
        except Exception as exc:                     # noqa: BLE001
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        if res.error:
            self.failed.emit(res.error)
        else:
            self.done.emit(res)


class _Signals(QObject):
    ok = Signal(object, str, str, list)
    err = Signal(object, str, str)


def concise_decompiler_warnings(entry: ModuleEntry, warnings: list[str]) -> list[str]:
    if warnings and warnings[0].startswith('Kestrel native recovery incomplete:'):
        return warnings[:1]
    if not output_is_incomplete(warnings):
        return warnings
    if entry.kind in (Kind.THIRD_PARTY, Kind.STDLIB):
        return [
            "Bytecode fallback: this library module cannot be reconstructed reliably "
            "with pycdc."
        ]
    return [
        "Bytecode fallback: pycdc could not reconstruct this module reliably "
        f"from {'Python ' + entry.python_version if entry.python_version != 'Unknown' else 'this Python version'} bytecode. "
        "Bytecode, Flow graph and Hex are inspection views. See Decompiler diagnostics for details; this is not a compilation failure."
    ]


class RenderTask(QRunnable):
    """Render one module in one mode on the thread pool."""

    def __init__(self, entry: ModuleEntry, mode: str, decompiler: ExternalDecompiler):
        super().__init__()
        self.entry, self.mode, self.decompiler = entry, mode, decompiler
        self.signals = _Signals()

    def run(self) -> None:
        try:
            text, warns = self._render()
        except Exception as exc:                     # noqa: BLE001
            self.signals.err.emit(self.entry, self.mode, f"{type(exc).__name__}: {exc}")
            return
        self.signals.ok.emit(self.entry, self.mode, text, warns)

    def _render(self) -> tuple[str, list[str]]:
        e = self.entry
        if self.mode == 'javascript' and e.content_type == 'text':
            from .javascript import beautify
            return beautify(e.source or ''), ['Formatted for reading; original bytes remain in Text / Code. No code executed.']
        if self.mode in ('pseudocode', 'java') and e.container in ('native-code', 'jvm-code'):
            return e.source or '', [e.notes]
        if self.mode == 'text' and e.container == 'asar':
            return e.payload.decode('utf-8-sig', errors='replace'), []
        if self.mode == 'text' and e.content_type in ('text','detection'):
            return e.source or '', []
        if e.container == 'lua':
            from .lua import disassemble, scopes, value_text
            if self.mode == 'lua':
                if e.source is not None:
                    return e.source, ['Original Lua source; displayed without executing it.']
                from .lua_backend import decompile
                text, warnings = decompile(e.code.chunk)
                e.diagnostics = '\n'.join(warnings)
                return text, warnings[:1]
            if self.mode == 'lua-bytecode':
                return disassemble(e.code), []
            if self.mode == 'strings' and e.code is not None:
                return '\n'.join(f'{name}: K{n} = {value_text(v)}' for name,p in scopes(e.code)
                    for n,v in enumerate(p.constants) if isinstance(v,bytes)), []
        if self.mode == "metadata":
            if e.content_type == "metadata":
                return e.payload.decode("utf-8"), ["Static inspection metadata. Select raw entries for original bytes."]
            return "Select Image metadata.json in the explorer.", []
        if e.container == "dotnet-code" and self.mode in ("csharp", "cil", "approx"):
            return decompile_managed(e.origin_path, il=self.mode == "cil")
        if self.mode in ("csharp", "cil"):
            return "Select the managed assembly's Recovered C# / CIL entry.", ["This view applies to managed .NET assemblies, not native DLLs."]
        if self.mode == "hex":
            return pyc.hexdump(e.payload), ["Read-only bytes. Offsets refer to this entry's payload, not the original executable."]

        if self.mode == "strings":
            if e.code is not None:
                return "\n".join(pyc.strings_of(e.code)), []
            return "\n".join(pyc.raw_strings(e.payload)), []

        if e.kind == Kind.NATIVE:
            return pyc.hexdump(e.payload[:8192]), ["Native or managed section: hex and raw strings are available; Python recovery does not apply."]
        protection=e.evidence.get('pyarmor',{})
        if self.mode=='approx' and protection.get('partial'):
            warning='PyArmor normalization incomplete: '+str(protection.get('unsupported_reason'))
            return '# '+warning+'\n# The encrypted payload has not been recovered. Inspect Bytecode or normalization metadata.\n',[warning]
        if self.mode=='approx' and protection and e.code is not None:
            from .normalize.pyarmor_projection import recover_source
            return recover_source(e.code)
        if self.mode == "approx" and e.source is not None:
            return e.source, ["Original packaged Python source."]
        if e.code is None:
            return pyc.hexdump(e.payload), self._code_note()

        if self.mode == "bytecode":
            return pyc.disassemble(e.code), []

        text, warns = self.decompiler.decompile(e.payload, e.pyc_magic or None)
        e.diagnostics = "\n".join(warns)
        if text:
            return text, concise_decompiler_warnings(e, warns)
        return self._fallback(), concise_decompiler_warnings(
            e, warns + ["Using the fallback dump."]
        )

    def _code_note(self) -> list[str]:
        if self.entry.notes:
            return [self.entry.notes]
        return ["Python code is unavailable. Inspect raw strings or the hex dump; "
                "the payload may be a resource, damaged, or incompatible with the local interpreter."]

    def _fallback(self) -> str:
        e = self.entry
        head = (f"# --- fallback dump: {e.name} ---\n"
                f"# Bytecode, strings, and imports; exact control flow was not recovered.\n\n")
        if e.code is None:
            return head + pyc.hexdump(e.payload) + "\n\n# strings:\n" + "\n".join(pyc.raw_strings(e.payload)[:300])
        imports = pyc.imports_of(e.code)
        return (head
                + "# imports:\n" + "\n".join(f"#   {i}" for i in imports) + "\n\n"
                + "# strings:\n" + "\n".join(f"#   {s!r}" for s in pyc.strings_of(e.code)[:200]) + "\n\n"
                + pyc.disassemble(e.code))
