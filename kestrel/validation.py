"""Reproducible validation matrix built solely from fixed harmless fixtures."""
from __future__ import annotations

import argparse
from collections import Counter
import importlib.metadata
import importlib.util
import json
import os
import platform
import py_compile
import struct
import subprocess
import sys
from pathlib import Path
import zipapp
import zipfile

from .core.analysis import analyze
from .core.decompiler import RecoveryDecompiler as ExternalDecompiler, output_is_incomplete
from .core.flow import control_flow, scopes
from .core import pyc

SAMPLES = [
    ("01_constants", "VALUE = 7\ndef add(a, b):\n    return a + b\n"),
    ("02_branches_loops", "def total(values):\n    result = 0\n    for value in values:\n        if value > 0:\n            result += value\n        else:\n            result -= value\n    return result\n"),
    ("03_classes", "class Counter:\n    def __init__(self, start=0):\n        self.value = start\n    def add(self, amount=1):\n        self.value += amount\n        return self.value\n    @property\n    def doubled(self):\n        return self.value * 2\n"),
    ("04_exceptions_generators", "def numbers(values):\n    for value in values:\n        try:\n            yield int(value)\n        except (ValueError, TypeError):\n            yield 0\n        finally:\n            marker = None\n"),
    ("05_closures_async", "def outer(offset):\n    def inner(values):\n        return [value + offset for value in values if value % 2]\n    return inner\n\nasync def collect(stream):\n    result = []\n    async for value in stream:\n        result.append(value)\n    return result\n"),
]
CS_SAMPLES = [
    "public static class Specimen { public static int Add(int a, int b) { return a+b; } }",
    "public static class Specimen { public static int Sum(int[] values) { int total=0; foreach(int x in values) { if(x>0) total+=x; else total-=x; } return total; } }",
    "public sealed class Specimen { private int value; public Specimen(int start) { value=start; } public int Add(int x) { return value+=x; } public int Doubled { get { return value*2; } } }",
    "using System; using System.Collections.Generic; public static class Specimen { public static IEnumerable<int> Items(int count) { for(int i=0;i<count;i++) { try { yield return i; } finally { int marker=0; } } } }",
    "using System; using System.Threading.Tasks; public static class Specimen { public static Func<int,int> Offset(int x) { return y=>x+y; } public static async Task<int> Collect(int count) { int value=0; for(int i=0;i<count;i++) { await Task.Delay(1); value+=i; } return value; } }",
]


def run(output: Path, build=False):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    decompiler = ExternalDecompiler()
    def record(path, format_label, sample, provenance, target=None, architecture="not CPU-specific", source_expected=None):
        row = {"format": format_label, "sample": sample, "architecture": architecture,
               "provenance": provenance, "path": str(path.relative_to(output)), "extraction": "failed"}
        try:
            result = analyze(str(path))
            row.update(detected_format=result.format, python=result.python_version, warnings=result.warnings, properties=result.properties)
            if result.error:
                raise ValueError(result.error)
            row["extraction"] = "passed"
            candidates = [e for e in result.entries if e.name == target] if target else []
            if target and len(candidates) != 1:
                raise ValueError(f"Expected exactly one {target!r} entry, got {len(candidates)}")
            if candidates:
                entry = candidates[0]
                if entry.source is not None:
                    row["source"] = "original source preserved" if source_expected is None or entry.source == source_expected else "MISMATCH"
                    row["decompilation"] = "not needed: original source"
                    code = compile(entry.source, entry.name, "exec", dont_inherit=True)
                elif entry.pyc_magic and entry.pyc_magic != pyc.LOCAL_MAGIC:
                    row["decompilation"] = "not attempted: foreign interpreter signature"
                    code = None
                else:
                    code = pyc.load_code(entry.payload)
                    text, warnings = decompiler.decompile(entry.payload, entry.pyc_magic or None)
                    row["decompiler_warnings"] = warnings
                    if text is None:
                        row["decompilation"] = "unavailable"
                    else:
                        row["decompilation"] = "partial" if output_is_incomplete(warnings) or "DISASSEMBLY FALLBACK" in text or "NotImplementedError" in text else "recovered"
                        try:
                            compile(text, "<recovered>", "exec", dont_inherit=True)
                            row["syntax"] = "valid (does not establish semantic equivalence)"
                        except SyntaxError as exc:
                            row["syntax"] = f"invalid: {exc}"
                        recovered = output / "recovered"
                        recovered.mkdir(exist_ok=True)
                        destination = recovered / (format_label.replace("/", "_").replace(" ", "_") + "-" + sample + ".txt")
                        destination.write_text(text, encoding="utf-8")
                        row["recovered_output"] = str(destination.relative_to(output))
                if code is not None:
                    count = 0
                    for scope, local in scopes(code):
                        graph = control_flow(local)
                        ids = {b['id'] for b in graph['blocks']}
                        if not all(e['source'] in ids and e['target'] in ids for e in graph['edges']):
                            raise ValueError("Graph references nonexistent blocks")
                        count += len(graph['blocks'])
                    row["graph"] = {"status": "passed", "blocks": count}
            else:
                row["decompilation"] = "not implemented for this format"
            row["input_executed"] = False
        except Exception as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
        rows.append(row)
        print(json.dumps({"format": format_label, "sample": sample, "extraction": row['extraction'], "decompilation": row.get('decompilation'), "error": row.get('error')}), flush=True)

    def command(args, cwd, log):
        process = subprocess.run(args, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=180)
        log.write_text(process.stdout + process.stderr, encoding="utf-8")
        if process.returncode:
            raise ValueError(f"Builder exited {process.returncode}; see {log}")

    for index, (sample, source) in enumerate(SAMPLES):
        folder = output / sample
        folder.mkdir()
        source_path = folder / "specimen.py"
        source_path.write_text(source, encoding="utf-8")
        bytecode = folder / "specimen.pyc"
        py_compile.compile(str(source_path), cfile=str(bytecode), doraise=True)
        record(bytecode, "PYC", sample, "CPython py_compile", "specimen")
        archive_source = folder / "zipapp_source"
        archive_source.mkdir()
        (archive_source / "__main__.py").write_text(source, encoding="utf-8")
        for suffix in ("pyz", "pyzw"):
            target = folder / ("app." + suffix)
            zipapp.create_archive(archive_source, target=target, interpreter="/usr/bin/env python3", compressed=True)
            record(target, "zipapp " + suffix, sample, "stdlib zipapp builder", "__main__.py", source_expected=source)
        target = folder / "app.zip"
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(source_path, "specimen.py")
            archive.write(bytecode, "specimen.pyc")
        record(target, "ZIP source", sample, "stdlib ZIP builder", "specimen.py", source_expected=source)
        record(target, "ZIP bytecode", sample, "stdlib ZIP builder", "specimen.pyc")
        target = folder / "layout.pex"
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("PEX-INFO", json.dumps({"entry_point": "specimen"}))
            archive.write(source_path, "specimen.py")
        record(target, "PEX layout fixture", sample, "synthetic ZIP layout; NOT an actual PEX-tool build", "specimen.py", source_expected=source)
        if importlib.util.find_spec("PyInstaller"):
            from PyInstaller.archive.writers import ZlibArchiveWriter
            target = folder / "modules.pyz"
            ZlibArchiveWriter(str(target), [("specimen", str(source_path), "PYMODULE")], {"specimen": compile(source, str(source_path), "exec", dont_inherit=True)})
            record(target, "PyInstaller PYZ", sample, "PyInstaller ZlibArchiveWriter", "specimen")
        if build:
            setup = folder / "setup.py"
            setup.write_text("from setuptools import setup\nsetup(name='kestrel_fixture',version='1.0',py_modules=['specimen'])\n", encoding="utf-8")
            for builder, pattern, label in [("bdist_wheel", "*.whl", "wheel"), ("bdist_egg", "*.egg", "egg")]:
                try:
                    destination = folder / builder
                    command([sys.executable, str(setup), builder, "--dist-dir", str(destination)], folder, folder / (builder + ".log"))
                    target = next(destination.glob(pattern))
                    record(target, label, sample, "setuptools " + builder, "specimen.py", source_expected=source)
                except Exception as exc:
                    rows.append({"format": label, "sample": sample, "build": "failed", "error": str(exc)})
            for layout in ("onefile", "onedir"):
                try:
                    destination = folder / ("pyinstaller-" + layout)
                    destination.mkdir()
                    command([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--" + layout,
                        "--distpath", str(destination / "dist"), "--workpath", str(destination / "work"),
                        "--specpath", str(destination), str(source_path)], folder, destination / "build.log")
                    exe = destination / "dist" / ("specimen.exe" if layout == "onefile" else "specimen/specimen.exe")
                    record(exe, "PyInstaller " + layout, sample, "real PyInstaller build", "specimen", platform.machine())
                except Exception as exc:
                    rows.append({"format": "PyInstaller " + layout, "sample": sample, "build": "failed", "error": str(exc)})
            compiler = Path(os.environ.get("WINDIR", "C:/Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            if compiler.is_file():
                cs = folder / "Specimen.cs"
                cs.write_text(CS_SAMPLES[index], encoding="utf-8")
                for architecture in ("x86", "x64", "anycpu"):
                    target = folder / ("Specimen-" + architecture + ".dll")
                    try:
                        command([str(compiler), "/nologo", "/target:library", "/platform:" + architecture, "/out:" + str(target), str(cs)], folder, folder / (architecture + ".log"))
                        record(target, ".NET metadata", sample, "real C# compiler build; metadata inspection only", architecture=architecture)
                    except Exception as exc:
                        rows.append({"format": ".NET metadata", "sample": sample, "architecture": architecture, "build": "failed", "error": str(exc)})
    corpus = Path(__file__).resolve().parents[2] / "pycdc/tests/compiled"
    if corpus.is_dir():
        import shutil
        foreign = output / "foreign-pyc"
        foreign.mkdir()
        for version in ("2.7", "3.3", "3.5", "3.7", "3.9", "3.10", "3.11", "3.13"):
            for original in sorted(corpus.glob("*." + version + ".pyc"))[:5]:
                target = foreign / original.name
                shutil.copyfile(original, target)
                record(target, "foreign PYC " + version, original.stem, "vendored pycdc corpus; local interpreter cannot unmarshal it", target.stem)
    versions = {}
    for package in ("PyInstaller", "setuptools", "wheel"):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            pass
    report = {"environment": {"python": sys.version, "executable": sys.executable, "architecture": platform.machine(), "tools": versions},
              "rows": rows, "counts": dict(Counter(r.get('decompilation', r.get('build', 'error')) for r in rows)),
              "limitations": [f"Primary Python builders used {sys.version_info.major}.{sys.version_info.minor} with {struct.calcsize('P') * 8}-bit pointers; see supplemental architecture results if present.",
                  "x86/x64/AnyCPU coverage applies to compiled C# metadata inspection, not Python decompilation.",
                  "PEX cases are synthetic layout tests, not PEX-tool builds; the PEX builder is not installed.",
                  "Foreign Python bytecode is inspected without local unmarshalling or decompilation.",
                  "Source-preservation passes are not decompilation passes. Recovered syntax is not a proof of semantic equivalence.",
                  "Nuitka, cx_Freeze and py2exe reconstruction are not implemented and have not been claimed as tested."]}
    (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = ["# Kestrel validation", "", "Five fixed harmless programs, from constants to closures and async code. Input artifacts were not executed.", "", "| Format | Sample | Architecture | Extraction | Recovery |", "|---|---|---|---|---|"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(key, "—")).replace("|", "/") for key in ('format', 'sample', 'architecture', 'extraction', 'decompilation')) + " |")
    lines += ["", "## Limits", ""] + ["- " + limit for limit in report['limitations']]
    (output / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="A new directory; existing directories are never overwritten")
    parser.add_argument("--build", action="store_true", help="Also invoke installed package builders and the C# compiler")
    args = parser.parse_args()
    report = run(args.output, args.build)
    print(json.dumps({"report": str(args.output / 'report.json'), "counts": report['counts']}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
