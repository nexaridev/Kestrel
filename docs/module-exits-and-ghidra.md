# Module exits and native recovery

Module/class exception reconstruction previously emitted `return None` for
implicit terminal paths, causing `return outside function` and discarding the
whole generated module. These exits now become `pass` outside function scopes.
Nested functions are not rewritten. The emitted source must still compile and
pass the existing bytecode and exception-table verifier.

In Electron, open a PE, ELF or Mach-O file, then choose Analyze >
Ghidra · Native C pseudocode > Run tool (also available through Ctrl+P).
Recovered functions appear under Project modules. Select a function to read its
C pseudocode. No PyInstaller signature is required. Missing Ghidra/Java produces
setup guidance; no inspected program is launched. The existing CLI remains:

```
kestrel-cli decompile-native input.exe --output native.json
kestrel-cli views input.exe --report native.json
kestrel-cli view input.exe --report native.json --module "name @ address" --container native-code --mode pseudocode
```

Reports are hash-bound to the original input. Electron keeps the report for the
current session; rerun analysis after restarting. Names/types are inferred,
not guaranteed original source. Analysis is bounded to 200 functions and the
backend time limit; CLI options can narrow or extend these limits.

Validation: 320 Python tests; 141 authored opcode fixtures; real Ghidra headless
analysis of the local authored C fixture, recovering `estimate` with its branches
and integer arithmetic without executing the target.
