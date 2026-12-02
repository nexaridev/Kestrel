"""End-to-end checks using only a fixed, harmless sample generated here."""
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from .analysis import analyze
from .build import pyinstaller_arguments
from .flow import control_flow, scopes

SAMPLE = "def classify(value):\n    if value > 10:\n        return 'large'\n    return 'small'\n\nprint('KESTREL_SMOKE_OK')\n"


def selftest(build=False):
    checks = []
    with tempfile.TemporaryDirectory(prefix="kestrel-smoke-") as directory:
        root = Path(directory)
        source = root / "kestrel_smoke.py"
        source.write_text(SAMPLE, encoding="utf-8")
        archive = root / "sample.pyz"
        with zipfile.ZipFile(archive, "w") as package:
            package.writestr("__main__.py", SAMPLE)
        result = analyze(str(archive))
        if result.error or len(result.entries) != 1 or result.entries[0].source != SAMPLE:
            raise ValueError("Packaged-source inspection smoke check failed")
        checks.append("zipapp inspection and original-source preservation")
        code = compile(SAMPLE, str(source), "exec", dont_inherit=True)
        graph = control_flow(scopes(code)[1][1])
        if not any(edge['kind'] == 'branch' for edge in graph['edges']):
            raise ValueError("Control-flow graph smoke check failed")
        checks.append("source syntax and branch graph")
        from .recovery import recover
        recovery = recover(code)
        if not recovery.complete:
            raise ValueError('Kestrel native bytecode recovery smoke check failed')
        checks.append('Kestrel native recovery with verified bytecode round trip')
        if build:
            output = root / "output"
            output.mkdir()
            process = subprocess.run([sys.executable, *pyinstaller_arguments(source, output, [])],
                cwd=root, capture_output=True, text=True, errors="replace", timeout=180)
            if process.returncode:
                raise ValueError("PyInstaller smoke build failed: " + (process.stdout + process.stderr)[-6000:])
            executable = output / (source.stem + (".exe" if os.name == "nt" else ""))
            if not executable.is_file():
                raise ValueError("Build reported success but the sample executable is missing")
            packed = analyze(str(executable))
            if packed.error or not packed.entries:
                raise ValueError("Generated executable cannot be inspected: " + str(packed.error))
            checks.append("PyInstaller build and CArchive inspection")
            # Only run our fixed generated sample; never a supplied executable.
            run = subprocess.run([str(executable)], capture_output=True,
                text=True, errors="replace", timeout=30)
            if run.returncode or run.stdout.strip() != "KESTREL_SMOKE_OK":
                raise ValueError("Generated sample execution check failed: " + run.stderr[-2000:])
            checks.append("fixed generated sample prints expected output")
    return {"ok": True, "checks": checks, "build_tested": build}
