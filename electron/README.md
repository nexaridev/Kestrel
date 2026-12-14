# Kestrel Electron workbench

The desktop interface uses Electron, React and TypeScript. The Python recovery
engine and CLI remain the source of analysis results. The classic PySide6 GUI is
retained as a fallback; Qt is also still required by some backend rendering tools.

## Use

Open the updated Desktop shortcut. The current local build is
`dist/electron-final/Kestrel-win32-x64/Kestrel.exe`; standard `npm run package`
builds use `dist/electron/Kestrel-win32-x64/Kestrel.exe`.
Keep the whole directory together: Electron resources, the Python CLI/MCP and
their `_internal` dependencies are required. This is a local build, not a new
published GitHub release.

- **Ctrl+O:** open a package. Files can also be dropped into the workbench or
  passed to the EXE as an argument.
- **Ctrl+P:** command palette. Search for `about:config` to open preferences.
- **Ctrl+,:** open `about:config` directly; the bottom gear does the same.
- **Ctrl+S:** save the current text to a new copy.
- **Ctrl+F:** editor search. Code folding, bracket matching and undo/redo are
  provided by CodeMirror. Editor state and undo history survive tab changes.
- **F12:** look up references for the selected identifier.

The workbench includes module tabs, an explorer, syntax-highlighted editing,
resizable inspector/output panels, bytecode, hex, strings, image/audio previews,
metadata, file/protector detection and Python/Lua/native/managed views exposed by
the backend. Only applicable modes appear in a module's selector. Optional native
or managed decompilers still have to be installed through the existing backend.

Flow view supports scope selection, pan/zoom, a minimap, movable blocks, clickable
edges with explanations and per-block colours through the context menu. Selecting
a block shows its full explanation; the selection panel can jump to its bytecode.
Graphs are static analysis and do not execute package entrypoints.

Tools includes Base64 decoding, metadata edits/clean copies, constant values,
source/bytecode extraction, source stripping, backend checks and AI instructions.
The advanced CLI console exposes additional backend workflows without a shell:

```json
{"command":"inspect","args":["@file"]}
```

`@file`, `@module` and `@container` refer to the current selection. Output arguments
must use `--output`, `@output` or `--directory`, `@directory`; native dialogs choose
new destinations. Full option names are required. Long-running MCP servers and
the interactive sandbox runner remain external CLI workflows.

Edits do not silently change the inspected input. Python EXE building is enabled
only after a module has completely verified; partial recovery remains inspectable
and exportable. Editing native pseudocode alone does not compile C back into the
binary: use the existing bounded patching workflow through CLI tools.

## about:config

17 searchable preferences control editor size/tabs/wrapping/gutters, animation,
graph layout/detail/minimap/legend, default engine, backend request limits and
workspace saving. Modified values are marked and can be filtered or reset.
Unknown keys, invalid types and out-of-range numbers are rejected in the main
process. Renderer isolation and bytecode verification cannot be disabled here.

Preferences are stored under Electron's per-user Kestrel data directory (normally
`%APPDATA%/Kestrel/preferences.json`). `workspace.json` stores recent files, panel
sizes and autosaved edited buffers. Reopening their modules restores pending edits.
Buffers are local files, not uploaded to a service. Graph block colours currently
last for the current graph view; they are not part of the persisted analysis project.

## Build

Node 24 and CPython 3.12 are used by the local build. Versions are locked in
`package-lock.json`; all renderer assets ship locally.

```powershell
.venv/Scripts/python.exe -m PyInstaller --noconfirm --distpath dist/electron-backend installer/KestrelBundle.spec
cd electron
npm ci
npm run build
npm test
npm run package
```

`npm start` runs the built interface in development Electron. `npm run package`
creates a Windows x64 directory, adds the CLI/MCP bundle and copies upstream
licenses. The C# release pipeline now selects this directory by default:

```powershell
./installer/build.ps1 -Version v0.2.2
# Use -Classic for the retained PySide6 frontend.
```

That script creates artifacts; publishing them is a separate action. The existing
installer's root EXE/CLI/MCP layout and Apache 2.0 acceptance step are preserved.

## Verification

The Electron smoke test launches the real application and checks renderer
isolation, command palette, preference edit/reset/persistence/validation, a harmless
generated PYC, source recovery, syntax checks, editing/undo across tab changes,
function graphs, saving a copy and a real file drop into PNG preview. It also
checks that Python/flow modes do not appear for PNG files. Test processes use a
separate temporary profile and never open or run an unknown executable.

Set `KESTREL_PACKAGED_EXE` to the packaged EXE to run the same checks on the actual
distribution. Screenshots and local logs are saved under ignored `validation/`.

Electron uses a sandboxed, context-isolated renderer with Node integration off,
a local custom protocol, restrictive CSP, denied navigation/popups and a narrow
validated IPC bridge. These follow the [Electron security guidance](https://www.electronjs.org/docs/latest/tutorial/security).
Backend processes use argument arrays without a shell, output/time limits and at
most two concurrent requests. None of this is an execution sandbox for target files.

Kestrel code is Apache-2.0. React, React Flow, Dagre, CodeMirror, Lucide and their
runtime dependencies retain their upstream licenses. The package includes
`resources/JAVASCRIPT-NOTICES.txt`, per-library licenses, Electron/Chromium notices
and the existing Python backend notices. Tools → Licenses & credits shows both
backend and frontend attribution.
