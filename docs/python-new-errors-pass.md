# Python 3.12 recovery: follow-up to the 46/73 report

This pass saved the original input bytecode before changing the engine. All
before/after numbers below compare those same bytes, not a growing engine source
file. Target code and recovered source were never executed.

## Results on the reported modules

| Original input | Before | After |
|---|---:|---:|
| recovery.py | 46/73 | 59/73 |
| decompiler.py | 45/74 | 50/74 |
| pyc.py | 16/16 | 16/16 |

No previously verified scope was lost in these inputs. The separate fixed corpus
improved from 76 to 78 fully recovered files out of 106, also without losing any
previously verified scope inside partial files. Newly complete feature cases are
unconditional loops and tuple/set unpacking.

The newly edited recovery.py is a different input: its source audit reports
60/84 verified scope groups. Extra helper functions increase its denominator;
that figure must not be compared directly with the original 73 groups.

## Root mechanisms addressed

- **Extended operands in loop structure.** Back edges and their repeated
  conditional tests may be separated by EXTENDED_ARG. Recognition now navigates
  those prefixes and counts effective test instructions. Verification continues
  to compare the original instructions, including extended operands.
- **Captured comprehension variables.** PEP 709 setup may interleave
  LOAD_FAST_AND_CLEAR and MAKE_CELL. The cell must correspond to a saved local;
  arbitrary setup sequences are still rejected. The AST recreates the closure
  and its bytecode is checked normally.
- **Comprehension cleanup inside exception handlers.** Normal control may jump
  over the comprehension's dedicated RERAISE cleanup. Recognition requires the
  actual exception-table target, a restricted cleanup instruction sequence and
  the saved-local restoration order.
- **Boolean filter decisions.** A bounded forward decision tree distinguishes
  accept/reject exits for mixed `and`/`or` predicates. It preserves ordinary
  single-filter recognition and line-break hints that affect jump threading.
- **Comparison values.** Chained comparisons retain an intermediate operand and
  short-circuit boolean on the stack. The parser now recognizes their cleanup
  and shared/duplicated straight-line continuations. Tests include side-effecting
  calls and comparisons consumed by a generator.
- **Starred expressions.** INTRINSIC_LIST_TO_TUPLE is handled for a list literal
  under construction. CALL_FUNCTION_EX preserves positional elements and starred
  elements; LIST_APPEND/SET_ADD also support literal construction. Other intrinsic
  arguments remain explicitly unsupported.
- **Nested loop break edges.** CPython can jump directly to an outer loop header
  when breaking an inner loop whose normal continuation is that same outer edge.
  This alias is recognized only in that enclosing loop context.
- **Terminal unconditional loops.** A NOP-marked loop with a known back edge can
  be reconstructed without inventing an entry predicate. Implicit fallthrough
  edges and explicit continue statements must preserve the original jump layout.
- **Folded membership sets.** A frozenset constant used by CONTAINS_OP is emitted
  as a set literal for the compiler to fold, instead of inventing a runtime
  `frozenset(...)` call. This fixes the reported `unpack_target` mismatch.

In particular, `_SourceUnparser` and its method now verify, as do
`analyze_scope_dependencies` and its generators, several `raising_guard` nested
functions, `_repair_module_return_markers` and `_bytecode_mismatches`.

## What remains partial

- `Engine.scope` progresses past comprehension setup/cleanup but still encounters
  unsupported nested exception-region boundaries.
- `Scope.region` retains an unresolved large forward continuation.
- `Scope.try_except` is no longer blocked by MAKE_CELL setup or its chained
  comparison generator, but its emitted region still differs and contains only
  six of eight expected generator code objects.
- `Scope.conditional_chain`, `Scope.chained_ternary`, `Scope.raising_guard` and
  several decompiler repair functions retain real instruction/closure/continuation
  mismatches. A MAKE_CELL mismatch here does not establish that MAKE_CELL itself
  is unsupported; an omitted child binding can remove the parent's cell.
- Complex exception cleanup and general joins still require broader CFG/stack
  analysis. Async, match and generic-type recovery are not solved by this pass.

No mismatch was ignored, no missing scope was marked verified, and no verification
normalization was relaxed. The complete emitted source is still compiled and
checked against instructions, metadata and exception tables.

## Validation

- Full test suite: **280 tests passed**.
- Targeted recovery/standalone tests: **67 passed**.
- Source opcode audit: **136 fixtures**, **112 fully recovered**. All 140 local
  dis.opmap entries and 64 runtime specializations remain inventoried. Verified
  examples demonstrate layouts, not universal support for every opcode argument.
- Both standalone and GUI distributions were rebuilt. Frozen checks reproduce
  the original module counts and preserve complete/partial status.
- Desktop Kestrel shortcut now points to `dist/new-errors/Kestrel/Kestrel.exe`;
  the standalone EXE on Desktop and its ZIP were also refreshed. The running
  application was not closed.

Private/local evidence is retained under `validation/new-errors-*`: original
marshal snapshots, before/after scope lists, fixed-corpus comparison, audit,
test/build logs and frozen checks. Those input payloads are not published here.

Final standalone EXE parity: **136/136** fixtures match the source engine.
