"""Optional ILSpy backend, invoked without loading the target assembly as code."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def backend():
    configured = os.environ.get("KESTREL_ILSPY")
    if configured and Path(configured).suffix.lower() == ".exe" and Path(configured).is_file():
        return configured
    found = shutil.which("ilspycmd.exe")
    if found:
        return found
    root = Path.home() / ".dotnet/tools/.store/ilspycmd"
    if root.is_dir():
        candidates = sorted(root.glob("**/ilspycmd.exe"))
        if candidates:
            return str(candidates[-1])
    return None


def decompile(path, il=False):
    executable = backend()
    if not executable:
        return "ILSpy backend is unavailable. Configure KESTREL_ILSPY with the path to ilspycmd.exe.", ["Managed decompilation unavailable; metadata and hex remain available."]
    env = dict(os.environ)
    env["DOTNET_ROLL_FORWARD"] = "Major"
    try:
        with tempfile.TemporaryDirectory(prefix="kestrel-ilspy-") as directory:
            output_directory = Path(directory) / "source"
            args = [executable, "--outputdir", str(output_directory)]
            if il:
                args.append("--ilcode")
            args.append(str(Path(path).resolve()))
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                result = subprocess.run(args, stdout=output, stderr=errors, timeout=60, env=env,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                output.seek(0)
                errors.seek(0)
                diagnostic = (errors.read(12000) or output.read(12000)).decode("utf-8", "backslashreplace")
            if result.returncode:
                return diagnostic, [f"ILSpy exited with code {result.returncode}."]
            extension = "*.il" if il else "*.cs"
            files = sorted(output_directory.rglob(extension))
            if not files:
                return diagnostic, ["ILSpy failed to produce a source file."]
            parts = []
            remaining = 2_000_000
            truncated = False
            for source in files:
                if remaining <= 0:
                    truncated = True
                    break
                with source.open("r", encoding="utf-8-sig", errors="strict") as stream:
                    text = stream.read(remaining + 1)
                if len(text) > remaining:
                    truncated = True
                parts.append(text[:remaining])
                remaining -= len(parts[-1])
            warnings = ["Best-effort ILSpy output; input assembly was not executed."]
            if truncated:
                warnings.append("Output truncated to two million characters.")
            return "\n".join(parts), warnings
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        return str(exc), ["ILSpy failed; no source recovery was established."]
