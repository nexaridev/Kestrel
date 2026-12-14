# Recovery root causes and Ghidra access

Fixed-input measurements (Python 3.12; targets never executed):

| Corpus | Before | After |
| --- | --- | --- |
| User recovery module | 63/87 | 74/87 |
| Later recovery module | 67/91 | 78/91 |
| decompiler.py | 50/74 | 53/74 |
| pyc.py | 16/16 | 16/16 |

The 87- and 91-scope modules are different saved inputs. Measurements use their
embedded code objects from earlier Kestrel bundles, not a moving source target.
No previously verified scopes regressed on the 91/74/16 fixed-input corpus.
The current engine source has additional helper scopes; its denominator differs.

## Changes

- Multi-line short-circuit conditions are bounded by control flow instead of a
  physical source line. A one-time outer guard is kept separate from a nested
  loop's repeated test. Generator arguments remain inside their expression.
- Nested else arms sharing a containing join stop at their own boundary.
  EXTENDED_ARG prefixes before branch targets are excluded from branch bodies.
- Loop-exit jumps remain breaks instead of being mistaken for else clauses.
- Duplicated constant returns after a chained comparison become one return guard.
- Try fragments split around terminal returns/continues are joined, and
  exception-only comprehension restoration code is not parsed as normal flow.
- Bounded straight-line finally restoration is reconstructed only when its
  exceptional and normal instruction sequences match exactly.

Verification was not relaxed: source compilation, instruction comparison,
metadata and exception-table comparisons remain required. EXTENDED_ARG/COPY/
MAKE_CELL mismatches are still reported; they are not ignored as harmless.

## Remaining issues

13 scopes remain unresolved in the 87-scope input. The main roots are a nested
backward loop edge in Scope.region, divergent exception/control-flow layout in
Scope.try_except and Scope.raising_guard, and source-shape/NOP differences in
Engine.scope and conditional_chain. Missing generator/helper scopes below an
unresolved parent remain explicit cascading diagnostics. No completeness claim
is made for those scopes.

## Ghidra

The editor has a Ghidra action regardless of the current view. Analysis tools
allow whole-file or selected module/resource input. Provenance retains the
original parent file and selected member. Auto import delegates format detection
to Ghidra rather than requiring PE/ELF/Mach-O signatures. Raw import accepts a
processor and hexadecimal base/entry address; selecting them explicitly seeds
one disassembly/function entry. Correct architecture and entry are required.
Static data, encrypted content or bytecode without a matching processor do not
become meaningful C merely because the raw loader accepts their bytes.

```
kestrel-cli decompile-native firmware.bin --processor x86:LE:64:default --base-address 0x1000 --output report.json
```

The classic Qt dialog exposes the same raw processor/base controls; Electron and
the CLI support whole-file analysis, and Electron can export selected resource
bytes directly into its Ghidra session. Reports remain hash-bound to the actual
analyzed bytes. Results are inferred pseudocode, never proof of original source.
Ghidra/Java are optional external backends; sessions are not retained on restart.

Loader options follow the [Ghidra headless documentation](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/RuntimeScripts/support/analyzeHeadlessREADME.md).

Evidence: validation/root-pass/final-benchmark.json, suite-final.log, raw-ghidra.json,
and the packaged UI/standalone reports in that directory.

Final checks: 327/327 Python tests passed; standalone parity 146/146 authored fixtures.
