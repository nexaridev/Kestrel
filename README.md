# Kestrel

The new [Electron IDE × IDA workbench](electron/README.md) has a blue/cyan
interface, editable code tabs, interactive flow graphs and an `about:config`
preferences tab. It uses the same Python analysis backend. Local Windows builds
are under `dist/electron/Kestrel-win32-x64`; the published GitHub release is not
replaced until a new release is uploaded. The classic PySide6 frontend remains
available as a fallback.

The native Python recovery engine is also available as the independent
[`kestrel-bc-to-c.exe` command-line tool](docs/bytecode-tool.md), with source on
stdout, JSON reports and no GUI dependency.

![Kestrel emblem](kestrel/ui/assets/kestrel.svg)

A desktop static-analysis workbench by Nexaridev. Explore modules, inspect bytecode and resources, and recover readable code where the selected backend supports it.

Development preview · Electron/TypeScript frontend · Python analysis backend · classic PySide6 fallback

## Windows installation

Download **KestrelSetup.exe** from [GitHub Releases](https://github.com/nexaridev/Kestrel/releases/latest). The C# GUI installer downloads the latest Windows x64 application, checks SHA-256 and the package manifest, and installs per user under `%LOCALAPPDATA%\Kestrel`. It includes **Add desktop shortcut** and **Add CLI to my user PATH** checkboxes. No administrator access or separate Python installation is needed for inspection. Open a new terminal after installation:

```powershell
kestrel-cli --help
kestrel-cli capabilities
kestrel-cli detect .\application.exe
kestrel-cli gui .\application.exe
```

The borderless installer has a custom draggable header, minimize/close controls and a static gradient. Installation requires reading and accepting Apache License 2.0; the agreement starts unchecked. Unattended installation requires `KestrelSetup.exe --install --accept-license --report FILE.json`. `--license --report LICENSE.txt` exports the terms. The installer stores the accepted license digest and version locally; uninstall does not require acceptance. `--uninstall --quiet --report FILE.json` removes the registered installation without a dialog, preserving modified and unknown files.

The desktop shortcut uses Kestrel's own icon. GUI, CLI and MCP executables share the packaged runtime. Verified releases are stored in `packages\VERSION-HASH`; the stable `.cmd` launchers live at the installation root. Previous package directories are retained for repair. Windows **Installed apps → Kestrel Recovery Workbench → Uninstall** removes managed files and integration while preserving modified and unknown files. The setup executable is unsigned. Python with PyInstaller is required separately only when rebuilding edited Python into a new EXE; choose it explicitly with `build --python PATH` if necessary. ILSpy and Java remain optional prerequisites for their respective backends.

**Recovery Workbench** for inspecting packed applications and editing recovered Python source.

Recovered code is approximate. Decompilation can lose names or control flow and may fail on newer Python versions. Compare it with the Bytecode view before relying on it.
If pycdc marks output as incomplete, reports unsupported bytecode, or emits invalid Python syntax, Kestrel labels the module **Partial** and disables saving/building that reconstruction. The displayed source is still useful as a clue, but missing branches (including apparent `return None` paths) cannot be safely inferred from that output.
Python recovery now starts with Kestrel's built-in bytecode-to-AST engine. It emits Python source, recompiles that source without executing it, and checks scope signatures, instructions, closures and exception tables against the original. Optional pycdc is a secondary backend when it recovers more verified scopes. Unsupported regions remain explicitly partial and read-only.

The native engine also handles constant-list extension, ordinary `with` statements and large `for` loops whose branch targets use `EXTENDED_ARG`. Reversed tuple assignments are repaired only after bytecode comparison succeeds. Python 3.12 synchronous list/set/dict comprehensions, nested synchronous generator expressions with supported filters, dictionary expansion, starred unpacking, slice assignment, shared boolean exits and terminal conditional expressions are also supported. Comprehension coverage is bounded; ordinary synchronous generators and supported `yield from` layouts are recovered; async code and some expression/exception shapes remain unsupported. A module can contain many verified functions while still being marked Partial overall.

Flow graphs show one scope at a time; the searchable selector includes nested functions and methods. **Split long blocks** divides long Python blocks at source-line boundaries into readable display segments while retaining their original instructions and branch targets. Green continuation edges do not imply new branches. Turn it off for the original basic-block graph, or use `graph INPUT --module NAME --max-block-instructions 24` in the CLI. Long property values have a compact preview; double-click one for its full, selectable text. Container warnings are separate from per-module recovery diagnostics.


## Run from source

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[build]"
python -m kestrel
```

`pycdc` is optional. Put `pycdc.exe` in `tools`, add it to `PATH`, or configure `KESTREL_DECOMPILER` to enable the secondary backend. The native engine works without it.

In **Approx. Python**, use the **ENGINE** selector to choose **Kestrel** or **pycdc** explicitly. Each engine keeps its own cached result and source edits; switching back restores them. Late results from a previous engine cannot replace the selected engine's output. The selector is hidden for image/byte/graph views and original packaged source. The desktop defaults to Kestrel; CLI `--engine auto` retains automatic fallback.

Native recovery supports common assignments, imports, arithmetic, calls, classes, methods, defaults, lambda closures, f-strings, branches, loops, chained comparison guards and supported try/except layouts. It requires bytecode matching the running Python interpreter and is currently regression-tested on Python 3.12. Async code, complex comprehensions, complex context-manager/finally layouts and other unsupported shapes can remain partial. This is not universal Python-version or packager coverage.

Terminal `if`/`elif`/`else` arms whose bytecode ends in duplicated returns are handled without treating the false arm as unconditional code. Recovered text still must pass the bytecode comparison before being labeled complete.

## CLI workbench

Workbench data/actions have CLI equivalents; `kestrel-cli capabilities` returns the GUI-to-CLI map and command list. Every command returns JSON except standard `--help`/`--version` and the MCP protocol stream. The same commands work as `python -m kestrel COMMAND` from source. Window geometry, zoom and selection are presentation state; use explicit module/scope selectors, project state and SVG export for automation.

| GUI action | CLI |
| --- | --- |
| Open / file info / protector detection | `inspect`, `detect` |
| Applicable views / rendered source, bytecode, strings and reports | `views`, `view --module NAME --mode MODE [--engine native\|pycdc]` |
| Recovery engine | `decompile --engine native\|pycdc\|auto`, `decompile-managed` |
| Functions / reference search / text find | `functions`, `xref`, `search` |
| Flow, explanations, native call graph | `graph --module NAME [--scope SCOPE]` |
| SVG graph export | `view INPUT --module NAME --mode graph --output NEW.svg` |
| Blob histogram, signatures, entropy, provenance | `evidence INPUT [--module NAME]`, `hex` |
| Original image/audio/resource export | `export INPUT --module NAME --output NEW_FILE` |
| All extracted members | `export-all INPUT --directory NEW_DIRECTORY` (includes a provenance manifest) |
| Image preview / audio playback | `image-preview INPUT --module NAME --output NEW.png`, `audio-play INPUT --module NAME --seconds 30` |
| Base64 decoder | `base64 TEXT [--output NEW.bin]`, or `base64 --input FILE` (`-` reads stdin) |
| Metadata inspection/edit/clean copy | `metadata show INPUT`, `metadata edit INPUT --fields FIELDS.json --output NEW_FILE`, `metadata clean IMAGE --output NEW.png` |
| Literal-value editing | `values SOURCE.py`, `edit-values SOURCE.py --changes EDITS.json --output NEW.py` |
| Build a new EXE | `build SOURCE.py --output NEW.exe [--python PYTHON.exe --module-source helper.py --windowed]` |
| Projects, aliases, comments, bookmarks, tabs and source buffers | `project create NEW.json --input INPUT`, `project read FILE`, `project update FILE --state STATE.json --output NEW.json` |
| Byte Scratchpad | `scratchpad "48 69" [--output NEW.bin]` |
| Sandbox/session/report | `sandbox status`, `sandbox prepare INPUT --directory DIR`, `sandbox run INPUT --directory DIR`, `sandbox report REPORT.json` |
| Backend setup / diagnostics / agent instructions | `backends status`, `backends install --backend die\|unluac`, `doctor`, `instructions` |
| AI MCP server / desktop launch | `mcp --root DIR`, `gui [INPUT]` |

Run each command with `--help` for argument details. Outputs use new filenames rather than overwriting originals. `values` returns numbered editable literal assignments; an edits file looks like `[{"index":0,"value":"25"}]`, where `value` is Python literal text. A fields file is a JSON object such as `{"Title":"Привіт"}`. Project state uses the same `annotations`, `bookmarks`, `tabs`, `sources` and `recovery_engine` fields as GUI project files. Static inspection and compilation checks do not run the inspected program. `audio-play`, `sandbox run` and `gui` are explicit actions; guest behavior still depends on Windows Sandbox availability.

## Edit and build

Select an application script or Python module and edit it in Approx. Python mode. Use **Save Python** or `Ctrl+S` to save a `.py` copy. Native extensions and resources are read-only.

Use **Change values…** to edit literal assignments (strings, numbers, booleans, lists and dictionaries) in a table, or change the source directly. **Build edited EXE…** takes the current unsaved source, asks for one new EXE filename, validates syntax, and builds a separate executable. It does not require a prior Save Python step. The source snapshot and build log tail remain in a unique `*-rebuilt` folder next to the export; existing files are never overwritten.

**File → Advanced build from saved Python…** retains the optional picker for supporting `.py` modules. Builds use the selected module as the entrypoint and dependencies available in the build environment. Additional original bundled assets and resources are not restored automatically. This creates a new PyInstaller executable; it does not patch the opened executable in place or reproduce its original packaging.

## Controls

**Analyze → Base64 decoder…** decodes standard/URL-safe Base64 and Base64 data URIs into UTF-8 text or a hex preview. It accepts wrapped input and optional missing padding, validates malformed input, and can export the full decoded bytes to a new file. Selected code-view text is prefilled when you open the tool. Decoded content is never executed. Input is limited to 16 MiB and previews to 64 KiB.

- `Ctrl+F` opens search in the current view.
- `Enter`, **Previous**, and **Next** navigate matches with wrap-around.
- `Escape` closes the search bar.
- `Ctrl+Shift+S` saves the current source to a new `.py` path.

## Build Kestrel

```powershell
python -m pip install pyinstaller
pyinstaller --noconfirm --windowed --name Kestrel --add-binary "tools/pycdc.exe;tools" --add-data "kestrel/ui/assets;kestrel/ui/assets" kestrel_launcher.py
```

Copyright (c) 2026 Nexaridev - Kestrel

## Supported input formats

- Lua `.lua` source and standard `.luac` chunks, also detected by their binary signatures. Kestrel's native readers support Lua 5.1, 5.2, 5.3 and 5.4: function prototypes, constants, debug names, version/endianness metadata, register bytecode, plain-English instruction notes and flow graphs. LuaJIT, Luau, Lua 5.5 and custom VM formats are outside this reader's coverage. Recognized unsupported Lua signatures retain raw inspection.

- PyInstaller executables and standalone PYZ archives: extract modules for best-effort decompilation.
- Python zipapps (`.pyz`, `.pyzw`), PEX (`.pex`), ZIP, wheels (`.whl`) and eggs (`.egg`): inspect packaged source, bytecode, native libraries and resources. ZIP-based executables are detected by content, including prefixed launchers. Original `.py` source is displayed directly and can be saved or used as a new build entrypoint.
- Standalone `.pyc`: inspect Python bytecode (readable recovery depends on interpreter and decompiler compatibility).

Packages are read without executing their entrypoints or extracting files to disk. ZIP member reads are limited to 64 MiB each and 256 MiB total; skipped members appear in warnings. Nested archives remain resources. PEX dependency resolution and native executable formats such as Nuitka, cx_Freeze and py2exe are not reconstructed. Building still creates a new PyInstaller executable; it does not reproduce the input packaging format.

The welcome screen opens the package picker. The workspace provides module filtering, source/bytecode/string views, and package format metadata.

## Inspection and compatibility

### Lua inspection

Open a `.lua` or `.luac` file, then choose **Lua source**, **Lua bytecode**, **Flow graph**, **Strings / Imports** or **Hex / Bytes**, as applicable. The explorer lists the main chunk and nested functions; the function navigator and graph scope selector also work for Lua. Graph and disassembly offsets are byte offsets in the original chunk. Hex offsets are relative to the selected entry's prototype bytes, whose original offset is shown in its notes. Original source is displayed directly; Lua is never passed to Python's marshal loader or executable builder.

Readable reconstruction uses optional [unluac](https://sourceforge.net/projects/unluac/) with Java. Install a checksum-pinned official release with:

```powershell
python -m kestrel.lua_setup
python -m kestrel doctor
python -m kestrel inspect sample.luac
python -m kestrel graph sample.luac --module "<main>"
python -m kestrel decompile sample.luac --engine unluac
```

Alternatively, set `KESTREL_UNLUAC` to your own trusted `.jar` path. Java must be available on `PATH`. The installer build includes `tools/unluac.jar` and its license when present; Java is a separate prerequisite. Native bytecode/graph inspection does not require Java, Lua or unluac. No tools are downloaded automatically while opening samples.

Lua source reconstruction is read-only, best effort and **not round-trip verified**. Use **File → Save Lua text…** to export it or the instruction listing. Stripped chunks retain native inspection, but source recovery is refused because debug-free unluac output can change behavior. A backend error preserves the native views and exposes tool diagnostics. Lua bytecode layouts follow the [official versioned Lua sources](https://www.lua.org/source/).

The Lua validation matrix uses five fixed harmless structures for each of four versions, compiled both with and without debug data: 40 chunks. Parsed instruction names were checked against the matching official compiler listings. All 20 unstripped recovered samples passed syntax checks and produced the same outputs as their originals. This fixture result is not a guarantee for arbitrary Lua programs. The reusable compiler-generated fixtures are in `tests/fixtures/lua_samples.json`.

The package header shows format, detected Python version and entry count. Version detection uses PyInstaller container metadata and known release bytecode signatures from Python 2.7 and 3.0–3.14; unknown signatures remain explicitly unknown. Source-only archives do not establish which interpreter originally ran them. Detection does not imply that every version can be decompiled. Local bytecode loading is restricted to compatible versions; incompatible modules retain hex and raw-string inspection. Original decompiler diagnostics appear separately from the concise recovery summary.

The main window has no native title-bar buttons. Drag the Kestrel header to move it, double-click it to maximize or restore, and use the bottom-right grip to resize. Window menu actions provide minimize and maximize/restore; File → Exit or Alt+F4 closes the app. There is no process-killing control.

## Bytecode flow view

Choose **Flow graph** in the View selector, then select a function or class scope. Scroll to zoom, drag empty space to pan, click blocks to select them, and use **Fit graph** to reset framing. Blue edges are jumps/branches, teal edges show fallthrough/resumption, and amber edges are exception paths. This is a static basic-block graph, not a full call graph or a guarantee of runtime behavior. It requires compatible local bytecode or original packaged source. The GUI limits a scope to 400 blocks; CLI export has no display limit.

## Agent CLI

Run these from the project folder with the project's Python environment:

```powershell
python -m kestrel doctor
python -m kestrel inspect sample.exe
python -m kestrel graph sample.pyz --module __main__.py
python -m kestrel check-source saved.py
python -m kestrel selftest
python -m kestrel selftest --build
python -X faulthandler tests/run_suite.py
```

`kestrel-cli` provides the same commands after installation. `inspect`, `graph`, and `check-source` never execute the input program. Successful commands emit JSON with `ok: true`; failures emit `ok: false` and exit with status 1. Graph output lists selectable scope paths; pass `--scope` to select one and `--container` to disambiguate duplicate member names. `doctor` reports discovered tools but does not prove decompiler compatibility.

`selftest --build` creates, builds, inspects and runs only a fixed harmless generated sample in a temporary folder. It does not run supplied executables. Ordinary `selftest` checks source inspection and graph generation without building or running an executable.

A **decompilation failure** means readable reconstruction could not be trusted; it is separate from a **build failure** in PyInstaller. Build preflight now checks saved and supporting source files for syntax errors before starting PyInstaller. Unsupported recovery stays read-only rather than presenting a fallback dump as buildable Python.

## Browser-style module tabs and binary inspection

Opening modules adds closable, draggable tabs. Each tab remembers its selected view. Closing a tab retains unsaved source buffers until another input file replaces the workspace; reopen the module to resume editing. Tabs belong to the current input package, not separate executable sessions.

**Hex / Bytes** is a read-only view of the selected entry's payload, with offsets relative to that payload. It does not patch executable files. **File info** restores the package-wide metadata panel after selecting a module.

Windows PE files now expose architecture, PE headers and raw sections. Managed .NET PE files additionally expose CLR header flags, metadata runtime signatures and metadata streams. These fields follow Microsoft's PE format and ECMA-335 metadata layout. A metadata runtime signature is not an exact installed .NET version, and a PE machine field alone does not establish the runtime architecture of an AnyCPU assembly. C# and IL decompilation, native instruction disassembly and binary patching are not implemented.

```powershell
python -m kestrel formats
python -m kestrel inspect Example.dll
python -m kestrel hex Example.dll --offset 0x80 --length 128
python -m kestrel.validation --output validation/new-run --build
```

The validation matrix builds five fixed harmless Python programs, from constants through branches, classes, exceptions/generators and closures/async. With `--build`, it invokes installed PyInstaller (onefile and onedir), wheel and egg builders, and the Windows C# compiler for x86, x64 and AnyCPU metadata tests. ZIPAPP, PYC, ZIP and PYZ tests use their actual library writers. PEX is explicitly a synthetic layout fixture when the PEX builder is absent. Foreign-version PYC files from the vendored test corpus are inspected without attempting incompatible local unmarshalling. Test artifacts and per-case decompiler diagnostics are saved with JSON and Markdown reports. Existing output directories are never overwritten.

These tests report source preservation separately from decompilation. A successful extraction, valid recovered syntax or metadata read is not a promise of correct source reconstruction. Unavailable architectures and unsupported packagers remain explicit coverage gaps.

The optional architecture supplement reuses a matrix report and adds five x86 Python/PyInstaller fixtures and five native PE programs per x86/x64 compiler target:

```powershell
python -m kestrel.validation_arch --report-dir validation/new-run --python32 PATH_TO_PORTABLE_X86_PYTHON --native
```

It requires an already prepared 32-bit Python with PyInstaller and (for `--native`) the Visual C++ build tools. It never changes the original input executable or runs the compiled inspection fixtures. `Ctrl+W` closes the active module tab; `Ctrl+Tab` and `Ctrl+Shift+Tab` navigate tabs. A dot on a tab marks unsaved source edits.

### Compact flow diagrams

Flow blocks now use fixed-size instruction previews instead of expanding with every instruction. Select a card to read its full bytecode in the detail pane. Branches share a diagram layer, and long chains fold into neighboring bands with explicit connecting edges. **Readable** centers a selected/entry block at readable zoom; **Overview** fits the whole graph. **Export SVG** saves the diagram as a vector image. Folding is a display layout choice and does not change control-flow edges or recovered code.

### Plain-English block summaries

Flow cards default to **Plain English**, for example “Sets variable 'x' to integer 10.” Switch to **Bytecode** for raw instructions. Selecting a card shows both full explanations and bytecode. The graph CLI also includes an `explanation` list on every block. Summaries describe local bytecode operations, not proven whole-program behavior: incoming stack values, complex call details and unsupported operations remain explicitly uncertain. They do not execute code or make incomplete decompilation buildable.

## Named calls, embedded data and managed decompilation

Plain-English blocks now name locally visible callable references, e.g. “Calls the function referenced by variable 'process' with 1 argument value.” This describes a reference, not proof of its runtime target: rebinding, dynamic calls and cross-block stack values remain uncertain.

Unknown `.bin` files get a bounded signature scan for PNG, JPEG, embedded ZIP, WAVE audio and WebP images. Named members are classified into **Lua source**, **Text / Code**, **Image preview** (including bounded SVG), or **Audio preview** when supported. Audio playback requires clicking Play; codec availability depends on Qt's installed backend. **File → Export selected bytes** saves the original asset. If no supported files are found, Kestrel opens an explanatory report rather than presenting random strings as recovered code. Raw bytes and strings remain available. This is best-effort carving, not a universal unpacker: encrypted, fragmented or unsupported content may be missed. Scans and embedded payloads each have a 64 MiB budget; image previews are limited to 16 megapixels.

**Length-prefixed zlib VFS archives:** `.bin` files with a validated length-prefixed zlib stream and directory are unpacked into their named members, without executing scripts. A recognized host with readable Lua companions is labeled **Binary with Lua**, rather than assigning an application name. Embedded strings used for detection are listed separately as evidence. The supported Bebras/Beaver host discovers adjacent `data_*.bin` companions (at most 16 files; 64 MiB aggregate compressed and extracted asset budgets). The main Lua script opens by default. The tested Beaver 2025 `data_base.bin` contains 127 files: 52 Lua scripts, 63 JSON documents, five SVG images and seven fonts. These are original assets, not inferred source. Four other blobs remain unresolved; high entropy and an encrypted-loader string do not prove that a particular blob is encrypted. VFS parsing validates lengths, member names, directory totals and stream boundaries, with 64 MiB decompressed and 4096-member limits per archive. Companion files must stay alongside the executable. The tested application and its assets are not included in this repository.

**File detection and evidence:** for PE executables and DLLs, **File info** opens a structured overview of architecture, subsystem, preferred image base, entry point, linker header fields, sections and entropy, version resources, overlay offset, certificate-table presence, runtime/compiler clues and packer/protector evidence. Certificate presence is not signature verification. Header timestamps may be forged. Detection confidence is explicit: `verified` means measured bytes or validated structure, `guessed` means heuristic interpretation, and `unresolved` means not established.

**Blob evidence** provides leading-byte signatures (Lua, PNG, Ogg, RIFF, TTF/OpenType and others; `unknown` on no match), SHA-256, Shannon entropy, 64 KiB entropy windows, a 256-byte histogram, and provenance. Archive offsets explicitly refer to decompressed bytes; compressed-stream locations are separate. **Binary evidence report.json** compares companion sizes, whole-file duplicates, first 4096 matching prefix bytes and shared aligned 4096-byte blocks in the first 16 MiB. Constant padding is excluded. Statistics and repeating blocks do not establish XOR, encryption, or keystream reuse. No key search is performed.

Native PE entries include imports/IAT addresses, ASCII/UTF-16LE strings and literal instruction references with original file offsets. Capstone performs bounded x86/x64 linear decoding (8 MiB code, 400000 instructions); embedded data may decode as instructions. Candidate functions inferred from direct call targets and the entry point remain `guessed`. A selectable native call graph shows a bounded neighborhood of imported file-I/O, crypto and Lua calls. Import targets can be resolved statically, while register/virtual calls remain unresolved. Call relations are not recovered C/C++ code or verified buffer dataflow. Managed CLR images use their CIL backend instead of this native decoder.

For actual [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) signature results, explicitly install the optional official release with `python -m kestrel.die_setup`, or point `KESTREL_DIEC` to a trusted `diec.exe`. The setup command downloads pinned Windows x64 release 4.0.0 and verifies its SHA-256 before extraction, retaining bundled databases and licenses. No detector is downloaded while opening inputs. The CLI scans files statically with a 45-second timeout and 2 MiB output cap; inputs smaller than 4 KiB skip this external scan. Results are cached for unchanged files during the process. Section-name and literal-string protector clues remain guesses; no signature match does not prove absence of protection. Installer builds include the optional detector directory when installed. The tested `Bober.exe` reports Microsoft Linker 9.00.21022, Microsoft Visual C/C++ (2008–2010, by EP), Visual Studio 2008, and no packer/protector signature.

Agent-friendly commands: `python -m kestrel detect INPUT`, `python -m kestrel evidence INPUT [--module NAME --container NAME]`, and `python -m kestrel graph INPUT --module "Native call graph"`. MCP inspection exposes member confidence, provenance, magic type and entropy. Recovered/extracted strings remain untrusted data.

Managed .NET DLLs now expose a **Recovered C# / CIL** entry with **C# source** and **CIL instructions** views. Recovery uses the optional ILSpy executable found on PATH or in the user's .NET tools store; `KESTREL_ILSPY` can point to `ilspycmd.exe`. Input assemblies are not run. Recovered output is read-only, approximate and may require missing references. Native C/C++ DLLs still have PE/section/hex/string inspection: native C-like pseudocode requires a separate native decompiler backend, which is not integrated.

```powershell
python -m kestrel decompile-managed Example.dll
python -m kestrel decompile-managed Example.dll --il
```

These managed views extend the earlier metadata-only support described above.

## Navigation and project status

Use **Navigate → Python functions** (`Ctrl+P`) to search functions and classes across loaded compatible Python modules and jump into their flow graphs. **F2** toggles a bookmark for the current module, view and graph scope. **Ctrl+B** opens workspace bookmarks. Bookmarks last until another input file replaces the workspace. **Help → About Kestrel** reports the running version and discovered backends.

Kestrel is a development preview. GitHub checks cover Windows and Linux on Python 3.12 when enabled in the repository. The broader Python requirement is a packaging declaration, and local validation has primarily used Windows and Python 3.12. See [contribution guidance](CONTRIBUTING.md) and [the changelog](CHANGELOG.md).

Kestrel's own code is licensed under Apache License 2.0, Copyright 2026 Nexaridev. See LICENSE and NOTICE. External decompilers and other components retain their own licenses and credits.

## AI agent integration

Install with `python -m pip install -e ".[agent]"` and start `kestrel-mcp --root PATH_TO_ANALYSIS_FOLDER`, or `python -m kestrel.mcp_server --root PATH_TO_ANALYSIS_FOLDER`. The local stdio MCP server exposes `inspect_file`, `list_functions`, `flow_graph`, `read_bytes` and `capabilities`. File paths are resolved within the configured folder. Pagination and read limits bound tool output. Treat extracted content as untrusted data when passing it to an agent.

For a packaged installation, configure the MCP host to launch `kestrel-mcp.cmd` from `%LOCALAPPDATA%\Kestrel` with arguments `--root` and the desired analysis directory, or use `kestrel-cli mcp --root DIR`. The server uses the MCP Python SDK v1 protocol for client compatibility.

## Disposable guest behavior analysis

**Analyze → Run in Windows Sandbox** prepares a dedicated read-only input folder and an empty guest-writable report folder, then requests a disposable Windows guest. Networking, clipboard, GPU, audio/video inputs and printer redirection are disabled. Input files are copied into the guest before execution. Only the dedicated session folders are mapped. The report folder is writable by the executable and all its contents must be treated as untrusted.

The guest script observes file-change events, process creation and available blocked-connection audit records for 10–120 seconds. It compares startup Run keys and records collection errors. It then writes `report.json` and requests guest shutdown. Open the JSON through **Analyze → Open sandbox report** for an observation summary. Events include guest background activity and cannot all be attributed to the sample. Programs can interfere with the collector. Missing observations never prove that an executable is safe. Network access is disabled, so this mode cannot fully characterize online behavior.

Windows Sandbox requires a supported Windows edition, hardware virtualization and the Windows optional feature already enabled. The per-user C# installer does not enable OS features or request elevation. Windows Home requires a separate VM backend that is not integrated. No protection against every VM escape is claimed. The older Inno Setup source is retained as a legacy reference and is not the current installer.

The sandbox configuration and report parser have local tests; actual guest execution remains unverified. Build the shared GUI/CLI/MCP distribution and C# bootstrapper with `installer/build.ps1 -Version v0.2.2` after installing the agent/build extras, PyInstaller and .NET 10 SDK. The outputs are `dist/release/KestrelSetup.exe`, `Kestrel-windows-x64.zip` and `SHA256SUMS.txt`. `installer/package_release.py` creates the per-file manifest consumed by setup. The bootstrapper's `--self-test --report FILE.json` tests inert fixtures without changing user PATH or shortcuts. Tag builds are configured in `.github/workflows/release.yml`.

## Reverse-engineering roadmap

- Saved analysis projects with persistent bookmarks, names, comments and input hashes.
- Cross-references between functions, imports, strings and bytecode offsets, with caller/callee navigation.
- Native x86/x64 disassembly and an optional native decompiler backend for C-like pseudocode.
- More Python bytecode compatibility fixtures and clearer per-function recovery confidence.
- Verified sandbox collection with better event attribution, richer registry telemetry and report comparison.

Source repository: https://github.com/nexaridev/Kestrel

The first remote Actions run was blocked before any job started by GitHub's account billing lock. Local development checks passed. The workflow remains configured for Windows and Linux and can be rerun once the account restriction is resolved.

## Agent instructions and saved analysis

The **Instructions** tab contains a copyable guide for MCP tools, CLI commands, evidence handling and verification. **File → Save analysis project** stores annotations, source buffers, open module tabs and bookmarks in UTF-8 JSON tied to the input SHA-256. **Open analysis project** checks the original file before restoring state. Projects refer to the original input location and require that file to remain available.

Use **Navigate → Annotate current module** to add a display name and comment. **Find symbol / string references** searches LOAD/IMPORT operands across compatible Python scopes and jumps into the matching graph. These are lexical references, and dynamic call targets remain uncertain.

Managed recovery now reads ILSpy's UTF-8 source/IL files instead of redirected console text, preserving Cyrillic and other Unicode characters on Windows. Previously saved output with replacement characters may need to be recovered again from the original assembly.

Saved projects, annotations and reference search are implemented. Native C-like recovery still requires a native decompiler integration. Executable patching and no-rebuild changes to packaged Python applications are not implemented.

### Exception and edge explanations

Flow diagrams label recognizable handlers with titles such as `except ValueError as error | Block 20`. Exception cleanup, loop steps, NOPs, unpacking, list appends and class annotation storage have plain-English summaries. Incoming stack descriptions propagate across compatible control-flow edges. When paths disagree, the affected value remains unknown. These descriptions expose static operations and cannot supply runtime-only values.

Click an arrow or its arrowhead to read its source, destination and condition and highlight its endpoint blocks. Red dashed edges represent exception transfers, blue edges conditional jumps, green edges continuation, yellow edges direct jumps and purple edges generator resumption. Exception transfers may represent `except`, `finally` or cleanup. Colors alone do not establish original Python syntax.

## Open files and inspect image metadata

The welcome button opens the picker. Drag one local file into any part of the main window, or drop a file onto the Windows desktop shortcut to launch it for inspection. `python -m kestrel PATH_TO_FILE` and the packaged GUI executable accept a startup file. Existing CLI subcommands retain their command routing.

Image inputs expose a metadata JSON entry and their original image bytes. Recognized metadata includes EXIF/GPS, IPTC, XMP, ICC profiles, text fields and format-specific information when the decoder provides it. PNG chunks and JPEG metadata segments have original-byte entries, and detected data after PNG/JPEG end markers is listed separately. Byte-offset paging in Hex / Bytes provides access to the full selected payload.

Use **Edit metadata…** in the header or File menu to change values in an editable table, add fields, or remove fields. **Save edited copy…** writes a new file; existing files are never overwritten. PNG editing changes text fields and preserves other records. JPEG editing supports common EXIF fields including Unicode title, author, description, subject and keywords. Both preserve compressed image pixels. This editor preserves unrelated metadata and trailing bytes; use the separate cleaned-image export to remove them.

On Windows, EXE/DLL editing changes version-resource fields such as company, product, description, copyright and file/product versions. Existing language tables receive the edited values. Version strings you change must use up to four numeric components between 0 and 65535. Code sections and appended package data are preserved; changes invalidate digital signatures. Targets are never executed. The View selector shows only modes applicable to the selected entry, and tabs retain their chosen view.

**File → Save image with cleaned metadata** writes a new PNG, dropping original metadata and appended container data. You may enter a new Description, or leave it blank for a cleaned copy. It preserves decoded pixel content with EXIF orientation applied, converts to RGBA, omits the original color profile and supports single-frame images up to 16 megapixels. Existing files are never overwritten. File formats, unknown metadata and pixel-based steganography may require further analysis. There is no guarantee of finding or removing every kind of hidden information.


## Native pseudocode and JVM code

Install optional backends explicitly. They are separate upstream tools and are credited in [LICENSE.md](LICENSE.md). Ghidra 12.2 requires a 64-bit JDK 25; CFR requires Java. Downloads are pinned to official release SHA-256 values. Ghidra is about 570 MB compressed and is not included in the base installer.

```powershell
kestrel-cli backends install --backend ghidra
kestrel-cli backends install --backend cfr
kestrel-cli backends status
kestrel-cli decompile-native app.exe --max-functions 200 --output native.json
kestrel-cli decompile-native library.dll --function 140001000 --output function.json
kestrel-cli decompile-jvm Example.class --output java.json
kestrel-cli decompile-jvm application.jar --output jar.json
kestrel-cli views app.exe --report native.json
kestrel-cli functions app.exe --report native.json
```

Open a PE, ELF, Mach-O, class or JAR and choose **Analyze → Recover native / JVM code**. Recovered functions/classes appear as separate tabs, and **Ctrl+P** navigates scopes. Ghidra produces C-like pseudocode for supported native CPU code, including code originally compiled from C/C++ and potentially Rust/Go. Original language syntax, names, types and function boundaries are not guaranteed. CFR produces Java-like output, including from some other JVM languages; it does not recover original Kotlin/Scala syntax. ILSpy remains the .NET backend.

In native pseudocode, the side panel contains instructions/loaded bytes, callers/callees, xrefs, SSA traces, project notes and a compact CFG. Ghidra token mappings associate source lines with recovered instruction addresses. Lines with no mapping explicitly show a function-level listing. Loaded instruction bytes can reflect loader relocations; they are not automatically identical to raw file bytes. Select an instruction to navigate back to a mapped line. Ctrl+click jumps to a recovered function; Alt+Left/Right follows navigation history. Missing bodies and indirect call targets stay unresolved.

Browse-mode shortcuts: **Shift+R** renames locally, **Y** adds a user type projection, **;** adds a line note, **X** lists text xrefs, **D** traces recovered SSA definitions. Right-click also offers global rename, struct-offset projections, call reachability, folding, and analysis undo/redo. Click the gutter to fold an enclosing block. Identifier occurrences distinguish likely writes from reads using text patterns; these are not a whole-program alias analysis. Types/layouts are user assumptions: the projections do not re-run Ghidra type propagation. Actual recovered signatures and available symbol names are retained; original mangled names may be unavailable. The disconnected-block dimmer is a hint from recovered CFG edges, not a proof of dead code.

Projects retain reports, local/global names, types, struct fields, comments, C edit buffers and annotation undo/redo history. Binary patching creates new files; it never overwrites the input. Standard editor undo/redo handles C text drafts. Analysis edits and binary edits are distinct.

```powershell
kestrel-cli native-session create app.exe --report native.json --output analysis.kestrel.json
kestrel-cli native-session batch analysis.kestrel.json --edits edits.json --output renamed.kestrel.json
kestrel-cli native-session show renamed.kestrel.json --function 140001000
kestrel-cli native-session xrefs renamed.kestrel.json --symbol buffer_length
kestrel-cli native-session trace renamed.kestrel.json --function 140001000 --symbol buffer_length
kestrel-cli native-session callgraph renamed.kestrel.json --function 140001000 --depth 2
kestrel-cli native-session search renamed.kestrel.json --query ReadFile
kestrel-cli native-session undo renamed.kestrel.json --output previous.kestrel.json
```

Batch edits are a JSON array, for example `[{"action":"rename","address":"140001000","old":"local_10","new":"buffer_length"}]`. Other actions: `type` (`symbol`, `type`), `comment` (`line`, `text`), `field` (`base`, `struct`, `offset`, `field`, `type`). A rename with `scope: "global"` updates matching identifiers across exported functions. Name collisions and lexical shadowing still require analyst judgment.

### Apply a native C constant edit

Enable **Edit C integer constants**, change one integer, then **File → Apply C constant edit to new binary**. Kestrel checks the original hash and maps the edit to one same-width x86/x64 PE immediate, previews the exact instruction/bytes and writes a new EXE/DLL with an updated PE checksum. This is deliberately constrained: ambiguous constants, widened encodings, optimized expressions without a matching immediate, strings and structural edits are refused. Arbitrary C bodies cannot be compiled back into an existing executable by this patcher. Authenticode signatures on changed files become invalid.

```powershell
kestrel-cli patch-native app.exe --report native.json --function 140001000 --source edited.c
kestrel-cli patch-native app.exe --report native.json --function 140001000 --source edited.c --output app-patched.exe
```

Omitting `--output` previews the patch. Reopen the new binary to analyze its actual bytes. On an authored fixture, changing `quantity * 10` to `quantity * 12` changed one IMUL immediate; the original returned 30 and the patched copy returned 36.

## Node.js, Next.js and Electron

Open JS/MJS/CJS/JSX/TS/TSX files, `.map` files, a `package.json`, an Electron `.asar`, or **File → Open Node.js / Next.js folder**. Folder inspection includes `.next` build output and source maps, excludes `node_modules`, `.git`, `.venv` and symlink/junction directories, and enforces count/size limits. Dropping a source/build folder is supported. Next.js identification uses a `next` dependency or build markers, not an invented application name.

**Text / Code** preserves original file content. **JavaScript / TS** formats it for reading using js-beautify. Source-map `sourcesContent`, including indexed/inline maps, exposes embedded original source with provenance. Remote map URLs and external source paths are never fetched. ASAR exposes packed files/assets and raw offsets; links and external unpacked members are not followed. npm scripts, configs and input JavaScript are never executed by inspection.

```powershell
kestrel-cli inspect C:\path\to\project
kestrel-cli inspect C:\path\to\project\.next
kestrel-cli views bundle.js
kestrel-cli view bundle.js --module bundle.js --mode javascript
kestrel-cli inspect resources\app.asar
kestrel-cli export-all resources\app.asar --directory extracted-assets
```

These are static source/build readers. Missing source maps do not reveal original author source; V8 snapshots, bytenode and arbitrary pkg bytecode are not decompiled. TypeScript/JSX formatting is best-effort presentation, not a compiler or semantic verifier.

## Credits and verification

**Help → Credits and licenses**, `kestrel-cli credits`, and [LICENSE.md](LICENSE.md) credit the upstream projects. Binary packages retain available distribution notices in `third_party_licenses` and upstream backend notices in `kestrel/licenses`. Kestrel's own code is licensed under [Apache License 2.0](LICENSE), Copyright 2026 Nexaridev. Third-party components retain their own licenses.

The optional real-tool matrix is `python tests/integration_languages.py --output validation/NEW_FOLDER`. It compiles authored fixtures with MSVC/JDK, statically decompiles five complexity levels on native x86/x64 and Java releases 8/11/17/21/25, and checks a multi-class JAR. It does not execute those DLLs/classes. This is representative coverage, not a claim that every compiler, packager, architecture or obfuscator is supported.

The [Python opcode audit](docs/python-opcode-support.md) inventories every opcode in the tested interpreter and records verified examples and remaining gaps. Reproduce it with `python scripts/audit_python_opcodes.py --json validation/opcode-audit.json --markdown docs/python-opcode-support.md`.

## Exporting source and bytecode

File → **Extract project to…** exports app/project Python source and available Lua source, preserves resources, and writes `kestrel-export.json`. Open the resulting folder in VS Code or another IDE. Partial Python scopes stay marked and include their bytecode; this is a recovered tree, not the original build project. Current Python editor buffers are exported as edited/unverified source.

File → **Extract PYC / PYZ / Lua / LUAC to…** exports module `.pyc` files and original embedded `.pyz` archives, original `.lua` source, and complete original `.luac` chunks. Nested Lua prototypes are included in their parent chunk, not saved as invalid standalone files. PYC headers are reconstructed when the container only stores marshal payloads; unknown versions remain `.marshal`. Nothing is compiled or executed during bytecode export.

```powershell
kestrel-cli extract-project app.exe --directory recovered-project
kestrel-cli extract-bytecode app.exe --directory original-bytecode
kestrel-cli extract-project app.exe --directory with-libraries --include-dependencies
```

Existing destinations are refused; GUI exports choose a new folder. Dependency modules are excluded by default. The manifest records skipped dependencies, partial recovery and any member that could not be exported.

## Stripping unused Python functions

File → **Strip unused functions…** previews a conservative static cleanup. By default it removes unreachable private module-level functions, while retaining public entry points, methods, decorated functions, definition-time expressions and referenced callbacks. Enable the closed-script option to consider unreferenced public functions too. Dynamic lookup/`eval`/`exec` blocks removal. Python's dynamic behavior prevents a general guarantee that a function is never called.

Apply the preview to an editable source buffer (undo is available), or save a separate stripped copy. This does not patch the executable. Methods and nested definitions are outside the removal scope.

```powershell
kestrel-cli strip-code recovered.py
kestrel-cli strip-code recovered.py --closed-world --output stripped.py
```
