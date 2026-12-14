# Decompiler IDE workflow update

This update adds working analysis controls without changing the bytecode verifier.

- Flow uses an orthogonal visibility-grid router in a worker. Node rectangles are hard obstacles. Existing wires have crossing/overlap penalties. Dedicated ports avoid shared entry/exit bottlenecks. Crossing wires get a background separation stroke. Non-planar graphs can still require crossings; these are not claimed to be eliminated. If a path cannot be routed within the budget, the view reports it instead of drawing through a block.
- Normal execution drives block placement; exception paths can be hidden separately. Edges highlight on selection, labels appear on hover, and initial zoom favors readable blocks. Double-click a block to navigate to bytecode.
- Select a Python identifier and press F2 (or Refine symbol). A module-wide token edit preserves strings and comments and rejects conflicting identifiers. This is an explicit analyst edit, not scope-sensitive program refactoring. Flow summaries use the stored alias. Original executable bytes remain unchanged.
- Type hints and comments are analyst metadata. They are not inferred runtime types or type propagation through an IR. Blocks can also be named/commented; block bookmarks persist with scope and offset.
- Analysis autosaves in the local app profile against the input SHA-256. Save/Open analysis project exports/imports a portable .kestrel.json database containing annotations, bookmarks, ignored warnings and source buffers. Projects for a different input are rejected. No target file is overwritten.
- Compare edits shows the recovered baseline and current source side by side with differing lines highlighted. This is a line comparison, not a structural AST diff.
- Search and xrefs cover original strings, names, constants and bytecode instructions across selected/all modules. Optional recovered-text search runs recovery and can be slow. Bytecode hits retain module, scope and offset. Native xrefs keep their existing evidence-specific confidence.
- Call/import graph covers available application/project Python code. Imports come from import instructions. Named call links are symbolic candidates and explicitly not proven runtime bindings. Unsupported modules are listed in CLI output.
- Diagnostics with offsets navigate to bytecode. Right-click a warning to hide it in the analysis project; Show all restores it. Hiding warnings never changes verification or recovery completeness.
- Windows Sandbox preparation is a separate tool from decompiler commands. It creates a .wsb session with networking/device/clipboard redirection disabled, read-only sample input and a separate writable telemetry folder. Preparation never executes the target. Windows Sandbox is required to launch the session; there is no host-execution fallback.
- CALL_FUNCTION_EX explains *args/**kwargs, tracks dictionary merges, and identifies PyArmor entry/exit marker calls as opaque protection hooks.

Still architectural work: exact bidirectional mappings from unverified recovered source to original bytecode/marshal bytes, scope-sensitive cross-language refactoring, IR type propagation and semantic engine-to-engine diffs. Original source line numbers in bytecode search are not presented as recovered-editor line mappings. Dynamic or obfuscated call targets can remain unresolved. No protection/recovery failure is hidden by these UI overlays.

CLI additions:

```
kestrel-cli analysis-graph target.exe
kestrel-cli rename-source recovered.py --old old_name --new meaningful_name
kestrel-cli search target.exe QUERY --decompiled
kestrel-cli xref target.exe SYMBOL
```

Validation artifacts: ide-workflow-tests.log, ide-workflow-electron-tests.log, ide-protected-flow-tests.log and ide-protected-flow.png in validation/. The routing unit test covers forward branches, exception transfers, back edges and self-loops in both orientations. The protected-demo UI test checks rendered edge geometry against rendered block bounds.
# Comparing source changes

In Compare edits, Apply changes keeps the editor text and returns to the editor.
Deny changes restores the comparison's recovered original and replaces the
persisted editor buffer. Neither action patches or rebuilds the input executable.
Keeping edited text does not grant it the engine's original bytecode verification.
