# Kestrel 0.2.3

## Commands and builds

Open the bottom Output panel and type at the command prompt. Press Enter to run; use ↑/↓ for history, `help` for commands and `clear` to clear the transcript. Drafts, history and output stay with each file tab. Presets are available beside the prompt. Ctrl+P → Focus output console focuses it. Supported commands:

```
inspect .
detect .
risk-scan .
evidence .
values .
pyinstaller . --onefile
pyinstaller . --onefile --noconsole
```

The dot identifies the selected input. For a build, it identifies the edited Python source of the selected module. A save dialog chooses a new EXE filename. Kestrel never overwrites or launches the inspected executable. This console is a Kestrel command dispatcher, not an operating-system shell. Custom presets can be saved locally. Advanced JSON CLI requests remain available.

Rebuilding requires a verified Python module and an installed Python interpreter with PyInstaller. The existing CLI also accepts an explicit build interpreter and additional source modules. Assets and external dependencies must be supplied separately; a new source build does not preserve an arbitrary executable's original packaging.

## Static risk analysis

Analysis tools → Static risk scan runs 66 rules across available application bytes, decoded Python names/constants and UTF-16 strings. It uses already-normalized PyArmor bytecode when that profile is supported. Matches include the module, evidence, location, category and severity. The scanner never executes the inspected program.

Findings describe static references, not proven runtime behavior. Libraries legitimately contain network, cryptography and debugger APIs. Missing findings do not establish safety. The report lists budget-limited, encrypted and excluded dependency coverage. Unknown obfuscation and dynamically generated code cannot be inspected as plaintext. Dependency scanning, byte budgets and evidence limits are configurable.

CLI:

```
kestrel-cli risk-scan application.exe --max-mib 64 --max-findings 150
kestrel-cli risk-scan application.exe --include-dependencies
```

## Internal pages

Use Ctrl+P or links in about:config:

- `about:config`: 29 validated, resettable preferences for editor, graph, Explorer, console, scanner, backend and workspace.
- `about:engines`: installed backends and availability.
- `about:diagnostics`: session-only request durations, failures and queue counters. No paths or source are logged in this page.
- `about:support`: actual runtime, architecture, version, packaging and request limits.
- `about:kestrel`: version, license and upstream credits.

## PyArmor

Bundled PyInstaller wrappers are normalized per module, resolving their runtime from archive entries. Detection reports both PyInstaller and PyArmor. The original wrapper and a normalization receipt remain in Resources. The decoded bytecode retains opaque protection hooks. Source may show an explicitly incomplete analysis-only projection with matching hooks omitted from the display; this is not verified source and cannot be directly rebuilt. Unsupported profiles remain explicit failures.
