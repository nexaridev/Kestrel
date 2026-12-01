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
    args = [executable] + (["--ilcode"] if il else []) + [str(Path(path).resolve())]
    env = dict(os.environ)
    env["DOTNET_ROLL_FORWARD"] = "Major"
    try:
        with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            result = subprocess.run(args, stdout=output, stderr=errors, timeout=60, env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            output.seek(0)
            errors.seek(0)
            result.stdout = output.read(2_000_001).decode("utf-8", "replace")
            result.stderr = errors.read(12000).decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc), ["ILSpy failed; no source recovery was established."]
    if result.returncode:
        return (result.stderr or result.stdout)[-12000:], [f"ILSpy exited with code {result.returncode}."]
    text = result.stdout
    return text[:2_000_000], ["Best-effort ILSpy output; input assembly was not executed."] + (["Output truncated to two million characters."] if len(text) > 2_000_000 else [])
