# Python 3.12: root-cause investigation and recovery pass

## Baseline and problem map

Measurements use CPython 3.12.4. Original saved marshal payloads remain unchanged;
current source files have additional functions and therefore different denominators.
Target and recovered code are compiled/inspected, never executed.

The original remaining problems were:

| Mechanism / diagnostic | decompiler (45 unresolved) | recovery (27 unresolved) |
|---|---:|---:|
| Missing child code after parent recovery | 27 | 20 |
| Branch expression stack merge | 4 | 3 |
| Unstructured jumps / loop boundaries | 6 | 2 |
| Explicit stack underflow / SWAP boundary | 1 | 0 |
| Other structural recovery failures | 2 | 2 |
| Verification mismatch | 5 | 0 |

These are diagnostic categories, not 72 independent unsupported opcodes. A missing
child may be a consequence of its parent failing. It is not automatically proven
to be a cascade, and remains unresolved until independently verified.

### Root causes confirmed before changing the engine

1. **Comprehension rejection edges.** `_code_objects` failed at CALL 210 because
   its generator's filter jumped forward to the shared JUMP_BACKWARD at 74,
   rather than directly to FOR_ITER at 8. Single-line and multiline spellings of
   the same comprehension exposed different compiler layouts. Ordinary if/else
   recovery was incorrectly used for a loop filter. This affected parents and
   their nested generators together.
2. **Loop entry and duplicated terminal exits.** `_nodes_in_scope` and a minimal
   `while pending: ... continue` example reached a backward jump without the
   correct loop context. The entry test's false path and the repeated test's
   false path can have separate implicit RETURN_CONST copies. RESUME/NOP also
   made the recorded expression boundary differ from the executable loop header.
3. **Exception-table fragments cutting an expression.** `Scope.conditional_chain`
   stopped at BUILD_TUPLE 668 because the try range ended before RETURN_VALUE.
   The other conditional arm was in another range with the same handler. Parsing
   only the first range caused an apparent stack merge failure.
4. **EXTENDED_ARG inside recognized constructs.** `Engine.scope` had
   CHECK_EXC_MATCH 856, EXTENDED_ARG 858, then POP_JUMP_IF_FALSE 860. The handler
   parser assumed the conditional was immediately adjacent to CHECK_EXC_MATCH.
   This was an instruction-navigation bug, not a missing LOAD_GLOBAL handler.
5. **Remaining genuine limits.** Complex while decision trees, nested exception
   cleanup, class closure cells, compiler folding and unsupported async/match/
   PEP 695 constructs remain separate from those four confirmed causes.

## Implemented changes

- Recognize a comprehension filter's rejection through its shared back edge.
- Retain filter line breaks when they affect CPython jump threading. The emitted
  text is still recompiled and compared; AST-only agreement is insufficient.
- Recognize bounded duplicated terminal while exits and use the executable loop
  header for continue. Preserve implicit versus explicit terminal returns.
- Join protected return-expression fragments only when all intervening gaps
  consist of RETURN_VALUE/EXTENDED_ARG and share the same handler/depth. Other
  fragmented regions remain unsupported.
- Step over EXTENDED_ARG when locating an exception-match branch. Verification
  still compares EXTENDED_ARG; it was not removed from the checker.
- Report lexical parents/children from actual co_consts relationships, import
  names, independent verification and possible missing-child cascades in the
  standalone JSON field `scope_analysis`.
- Add explicit, optional `--project-root DIR --json` context analysis. It inspects
  local .py/.pyc import candidates without importing them. Limits: 32 module
  requests, 8 MiB total file bytes and 500 inspected scopes. Paths must resolve
  inside the selected root. Relative/dynamic imports and external dependencies
  remain unresolved. A local filename is only a candidate for runtime import
  resolution. Related files never approve or replace a target scope's bytecode.

## Fixed-input results

| Original payload | Before this pass | After this pass |
|---|---:|---:|
| pyc | 16/16 | 16/16 |
| decompiler | 29/74 | 45/74 |
| recovery | 35/62 | 41/62 |
| bytecode CLI | 2/2 | 2/2 |

The separate 106 unchanged benchmark inputs retain 76 fully verified files.
**No previously verified scope was lost**, including scopes within partial files.
This pass improves partial-file scope coverage rather than increasing that
benchmark's fully verified file count. Do not compare current source denominators
with the saved original payload denominators.

## Remaining work, in order

1. Natural-loop and join analysis across compound conditions. Existing bounded
   recognizers cannot represent every valid loop header, break/continue edge or
   shared continuation. `_normalized_instructions` (back edge 620 -> 252),
   `_bytecode_mismatches` (898 -> 134), and `Scope.region` (472 -> 74) remain useful
   fixed regression targets. Build a CFG with stack effects and explicit exits
   before attempting broader AST recovery; avoid guessed jump clipping.
2. Typed stack states at joins and exception boundaries. `_verify_and_fallback`,
   `Scope.raising_guard` and nested comprehension expressions still fail. Join
   values must retain their origin and evaluation order; matching stack length
   alone cannot establish a valid merge.
3. Exception cleanup spanning nested regions. `ExternalDecompiler.decompile`
   retains unresolved handler values; `Engine.scope` progresses past exception
   matching but now exposes an unsupported jump inside nested exception handling.
   Fixing the first boundary did not prove the whole region recoverable.
4. Preserve closure cells and constant/compiler shapes. Class `__class__` cells,
   missing nested function bindings, folded frozensets, NOP and jump-size
   differences remain real verification failures. The first differing instruction
   is a locator, not necessarily the cause. Do not ignore those mismatches.
5. Separate structural support for async, match, exception groups and PEP 695
   annotation/type scopes. These require new AST/control-flow models rather than
   treating RETURN_GENERATOR or CALL_INTRINSIC as generic stack operations.

The opcode inventory remains 140 dis.opmap entries plus 64 runtime specializations.
78 opcode entries have verified examples through direct handlers and another 12
through recognized patterns; those figures do not imply support for every operand
or control-flow layout. Runtime instrumentation and compiler pseudo-ops are
reported separately.

## Reproduction and private evidence

```powershell
.venv/Scripts/python.exe -X faulthandler tests/run_suite.py
.venv/Scripts/python.exe scripts/audit_python_opcodes.py --json validation/root-cause-final-audit.json --markdown validation/root-cause-final-audit.md --executable dist/bytecode/kestrel-bc-to-c.exe
dist/bytecode/kestrel-bc-to-c.exe module.pyc --json --project-root C:/path/to/project
```

Local validation artifacts (ignored, not for publication):
`root-cause-original-baseline.json`, `root-cause-original-after.json`,
`root-cause-fixed-corpus.json`, `root-cause-final-audit.json`,
`root-cause-tests-final.log`, `root-cause-frozen-checks.json` in `validation/`.
Private input payloads and recovered user source are not included in this document.

## Final checks

- Full suite: 272 tests passed; the three context-analysis tests were rerun after a bounded lifetime fix.
- Final standalone parity: 123/123 fixtures match the source engine (baseline 120/120).
- New standalone: original saved modules 16/16, 45/74, 41/62 and 2/2; project-context static smoke passed.
- GUI distribution CLI: original saved pyc/decompiler/recovery payloads match those scope counts and complete/partial states.
- The GUI was built in `dist/root-cause/Kestrel` because a running old distribution locked its library files. The Desktop shortcut now targets the new build; the running window was not closed.
- New standalone SHA-256: `440fe9a9f7df5ad4cf40a0bbdf3ba10a95ce649a3799acbd7e101bc04c331986`.
