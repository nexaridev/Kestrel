# Kestrel BC-to-Code

A standalone Python bytecode recovery tool powered by Kestrel's native engine.
`kestrel-bc-to-c.exe` writes **Python source**, despite the shortened executable
name. It does not produce C code. The Windows executable includes its Python
runtime and needs neither the Kestrel GUI nor pycdc.

```powershell
.\kestrel-bc-to-c.exe module.pyc
.\kestrel-bc-to-c.exe module.pyc -o recovered.py
.\kestrel-bc-to-c.exe module.pyc --json
.\kestrel-bc-to-c.exe extracted.marshal --marshal -o recovered.py
.\kestrel-bc-to-c.exe --version
```

Source goes to stdout; diagnostics go to stderr. `-o` creates a new UTF-8 file
and refuses to overwrite an existing file, including the input. JSON output
includes source, verified scope names, unresolved scopes and `executed: false`.

Exit status is `0` for fully verified recovery, `2` for partial recovery and `1`
for an input/output or decoding error. Invalid command-line usage also exits
with `2`. Partial output is inspection material; unresolved scopes may contain
explicit placeholders.

Bytecode must match the build's CPython version. The current Windows build uses
**CPython 3.12**. Other `.pyc` signatures are rejected before unmarshaling, with
the detected and required versions in the diagnostic. Raw marshal input has no
version header; `--marshal` is an explicit assertion that it matches this build.
Input is limited to 64 MiB. Target code is read and recompiled for comparison;
it is never executed. The tool is a static decoder, not an execution sandbox.

To use it from source or build a separate executable:

```powershell
python -m kestrel.bc_to_code module.pyc
python -m PyInstaller --noconfirm --distpath dist/bytecode installer/KestrelBytecode.spec
```

Kestrel is Copyright 2026 Nexaridev, licensed under Apache License 2.0. The
executable also includes the CPython license and PyInstaller's license with its
bootloader exception. These notices are supplied alongside the executable in
the standalone ZIP.
# Parent scopes and project context

JSON output includes `scope_analysis`: actual lexical parents/children, independent
verification status, possible missing-child cascades and static import names.
An unresolved parent never causes its children to be marked verified.

Use `--json --project-root C:/path/to/project` to inspect local `.py`/`.pyc` import
candidates for additional context. This does not import or execute them and does
not alter the target's verification result. The selected directory bounds reads;
external, relative and dynamic imports can remain unresolved. Context inspection
is bounded to 32 module requests, 8 MiB total file bytes and 500 scopes.
