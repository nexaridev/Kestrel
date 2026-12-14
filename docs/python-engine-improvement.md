# Recovery improvements: previous-error regression pass

Original saved bytecode from the reported failures:

| Module | Before verified | After verified |
|---|---:|---:|
| `pyc` | 10/16 | 16/16 |
| `decompiler` | 26/74 | 29/74 |
| `recovery` | 28/62 | 35/62 |
| `bc_to_code` | 1/2 | 2/2 |

On **106 byte-identical earlier benchmark inputs**, Kestrel improved from **65 to 76 fully verified files**, with **no previously verified file regressing**.

One earlier corpus copy of `recovery.py` had already changed and is excluded from this fixed-input benchmark; its original saved bytecode is measured separately in the table above. Original scope denominators are retained.

Timing is not used to measure this improvement because application builds ran concurrently. The comparison below records the new binaries and raw output checks. General async support and complex control-flow/exception layouts remain incomplete.
# Kestrel vs pycdc: local Python 3.12 comparison

Runtime: `3.12.4 (tags/v3.12.4:8e8a4ba, Jun  6 2024, 19:30:16) [MSC v.1940 64 bit (AMD64)]`. Inputs: **106 identical .pyc files**. Target/recovered code was never executed.

| Metric | Kestrel | pycdc |
|---|---:|---:|
| Fully verified files | 76 | 44 |
| Partially verified files | 20 | 36 |
| Valid Python, no verified scopes | 10 | 4 |
| Invalid Python output | 0 | 22 |
| No output | 0 | 0 |
| Timeouts | 0 | 0 |
| Verified scope groups | 318/441 | 132/441 |
| Median executable time | 0.898s | 0.037s |

## Full recovery by corpus group

| Corpus | Files | Kestrel fully verified | pycdc fully verified |
|---|---:|---:|---:|
| features | 65 | 41 | 29 |
| regression | 32 | 32 | 15 |
| self | 3 | 2 | 0 |
| stdlib | 5 | 0 | 0 |
| private | 1 | 1 | 0 |

## Method and limits

- Both standalone executables receive the same header, marshal payload and input path. Invocation order alternates between cases.
- Raw pycdc output is checked directly; no Kestrel syntax repairs or fallback source are applied to it.
- Both outputs are compiled, not executed, and checked with the same normalized instructions, exception tables, argument metadata, local names, closure cells and compiler flags. Missing/extra scopes prevent full verification.
- A bytecode mismatch can reject behaviorally equivalent source. These figures measure strict reconstruction, not a proof of behavioral correctness or readable-output quality.
- The feature/regression corpus was developed for Kestrel, so it favors cases Kestrel has worked on. Five independent standard-library modules and Kestrel itself are reported separately. This is not a representative benchmark of all software.
- Only CPython 3.12 is tested. The pycdc binary is the locally available build, not a verified latest upstream release. Its exact SHA-256 is recorded below.
- Timing is one end-to-end executable invocation per file. Kestrel includes Python startup, one-file extraction and its internal verification; pycdc is a native executable and does not perform that verification. These are not isolated algorithm timings.
- A private extra sample, when present, contributes only measurements; no private source is published here.

## Executable identity

- Kestrel: SHA-256 `b86937bb1d448e6717f0010bab6792901328873758b8fe0e97cf353f477a7b14`
- pycdc: SHA-256 `534c125452caa89861a96ab680a480ea4b3bf1fe6eb3501a7dcbc8201939eb12`

## Per-file results

| Corpus / case | Kestrel | pycdc |
|---|---|---|
| features / `global_read_and_builtin_call` | verified (2/2) | verified (2/2) |
| features / `global_write_delete` | verified (2/2) | verified (2/2) |
| features / `nonlocal_write_delete` | verified (3/3) | partial (1/3) |
| features / `local_delete_check` | verified (2/2) | verified (2/2) |
| features / `class_closure` | partial (1/3) | verified (3/3) |
| features / `slice_assignment` | verified (2/2) | verified (2/2) |
| features / `slice_read` | verified (2/2) | verified (2/2) |
| features / `class_type_alias` | partial (1/3) | invalid Python (0/3) |
| features / `slice_read_step` | verified (2/2) | verified (2/2) |
| features / `delete_attribute_subscript` | verified (2/2) | verified (2/2) |
| features / `unpack_star` | verified (2/2) | partial (1/2) |
| features / `mapping_expansion` | verified (2/2) | partial (1/2) |
| features / `keyword_expansion` | partial (1/2) | partial (1/2) |
| features / `positional_expansion` | verified (2/2) | partial (1/2) |
| features / `tuple_set_expansion` | partial (1/2) | partial (1/2) |
| features / `unary_ops` | partial (1/2) | partial (1/2) |
| features / `comparison_ops` | verified (2/2) | verified (2/2) |
| features / `assertion` | partial (1/2) | partial (1/2) |
| features / `import_star` | valid Python; no verified scopes (0/1) | valid Python; no verified scopes (0/1) |
| features / `annotations` | verified (2/2) | verified (2/2) |
| features / `list_comprehension_filter` | verified (2/2) | verified (2/2) |
| features / `set_comprehension` | verified (2/2) | partial (1/2) |
| features / `dict_comprehension` | verified (2/2) | partial (1/2) |
| features / `generator_function` | verified (2/2) | verified (2/2) |
| features / `generator_delegate` | verified (2/2) | partial (1/2) |
| features / `generator_send_cleanup` | verified (2/2) | partial (1/2) |
| features / `generator_expression_filters` | verified (3/3) | partial (2/3) |
| features / `async_await` | partial (1/2) | partial (1/2) |
| features / `async_iteration` | partial (1/2) | partial (1/2) |
| features / `async_context` | partial (1/2) | partial (1/2) |
| features / `async_comprehension` | partial (1/2) | partial (1/2) |
| features / `async_generator` | partial (1/2) | partial (1/2) |
| features / `match_mapping` | partial (1/2) | partial (1/2) |
| features / `match_sequence` | partial (1/2) | partial (1/2) |
| features / `match_class` | partial (1/2) | partial (1/2) |
| features / `except_star` | valid Python; no verified scopes (0/1) | valid Python; no verified scopes (0/1) |
| features / `try_finally` | partial (1/2) | partial (1/2) |
| features / `exception_chaining` | verified (2/2) | invalid Python (0/2) |
| features / `bare_reraise` | verified (1/1) | invalid Python (0/1) |
| features / `type_alias` | valid Python; no verified scopes (0/2) | valid Python; no verified scopes (0/2) |
| features / `generic_function` | valid Python; no verified scopes (0/3) | invalid Python (0/3) |
| features / `generic_class` | valid Python; no verified scopes (0/3) | invalid Python (0/3) |
| features / `generic_bound` | valid Python; no verified scopes (0/4) | invalid Python (0/4) |
| features / `generic_constraints` | valid Python; no verified scopes (0/4) | invalid Python (0/4) |
| features / `context_return` | verified (2/2) | partial (1/2) |
| features / `loop_break_continue` | verified (2/2) | partial (1/2) |
| features / `infinite_loop` | partial (1/2) | invalid Python (0/2) |
| features / `chained_assignment` | valid Python; no verified scopes (0/1) | valid Python; no verified scopes (0/1) |
| features / `augmented_subscript` | verified (2/2) | verified (2/2) |
| features / `augmented_attribute` | verified (2/2) | verified (2/2) |
| features / `format_conversions` | verified (2/2) | verified (2/2) |
| features / `extended_arguments` | verified (2/2) | verified (2/2) |
| features / `binary_+` | verified (2/2) | verified (2/2) |
| features / `binary_-` | verified (2/2) | verified (2/2) |
| features / `binary_*` | verified (2/2) | verified (2/2) |
| features / `binary_/` | verified (2/2) | verified (2/2) |
| features / `binary_//` | verified (2/2) | verified (2/2) |
| features / `binary_%` | verified (2/2) | verified (2/2) |
| features / `binary_**` | verified (2/2) | verified (2/2) |
| features / `binary_<<` | verified (2/2) | verified (2/2) |
| features / `binary_>>` | verified (2/2) | verified (2/2) |
| features / `binary_|` | verified (2/2) | verified (2/2) |
| features / `binary_&` | verified (2/2) | verified (2/2) |
| features / `binary_^` | verified (2/2) | verified (2/2) |
| features / `binary_@` | verified (2/2) | verified (2/2) |
| regression / `regression_line_26` | verified (3/3) | partial (1/3) |
| regression / `regression_line_29` | verified (2/2) | partial (1/2) |
| regression / `regression_line_32` | verified (2/2) | verified (2/2) |
| regression / `regression_line_35` | verified (3/3) | verified (3/3) |
| regression / `regression_line_36` | verified (3/3) | verified (3/3) |
| regression / `regression_line_39` | verified (2/2) | partial (1/2) |
| regression / `regression_line_40` | verified (2/2) | verified (2/2) |
| regression / `regression_line_43` | verified (2/2) | verified (2/2) |
| regression / `regression_line_44` | verified (2/2) | partial (1/2) |
| regression / `regression_line_47` | verified (2/2) | partial (1/2) |
| regression / `regression_line_48` | verified (4/4) | verified (4/4) |
| regression / `regression_line_51` | verified (2/2) | verified (2/2) |
| regression / `regression_line_65` | verified (2/2) | partial (1/2) |
| regression / `regression_line_66` | verified (2/2) | verified (2/2) |
| regression / `regression_line_67` | verified (2/2) | partial (1/2) |
| regression / `regression_line_83` | verified (2/2) | verified (2/2) |
| regression / `regression_line_86` | verified (2/2) | verified (2/2) |
| regression / `regression_line_87` | verified (2/2) | verified (2/2) |
| regression / `regression_line_94` | verified (2/2) | partial (1/2) |
| regression / `regression_line_106` | verified (1/1) | verified (1/1) |
| regression / `regression_line_109` | verified (2/2) | invalid Python (0/2) |
| regression / `regression_line_112` | verified (4/4) | invalid Python (0/4) |
| regression / `regression_line_115` | verified (2/2) | invalid Python (0/2) |
| regression / `regression_line_118` | verified (1/1) | invalid Python (0/1) |
| regression / `regression_line_120` | verified (1/1) | invalid Python (0/1) |
| regression / `regression_line_125` | verified (2/2) | verified (2/2) |
| regression / `regression_line_127` | verified (2/2) | verified (2/2) |
| regression / `regression_line_130` | verified (2/2) | partial (1/2) |
| regression / `regression_line_133` | verified (2/2) | partial (1/2) |
| regression / `regression_line_136` | verified (2/2) | partial (1/2) |
| regression / `regression_line_139` | verified (1/1) | invalid Python (0/1) |
| regression / `regression_line_142` | verified (5/5) | verified (5/5) |
| self / `self:kestrel/core/pyc.py` | verified (16/16) | partial (1/16) |
| self / `self:kestrel/core/decompiler.py` | partial (29/74) | invalid Python (0/74) |
| self / `self:kestrel/bc_to_code.py` | verified (2/2) | invalid Python (0/2) |
| stdlib / `textwrap.py` | partial (12/19) | invalid Python (0/19) |
| stdlib / `json/decoder.py` | partial (8/12) | invalid Python (0/12) |
| stdlib / `heapq.py` | valid Python; no verified scopes (0/16) | invalid Python (0/16) |
| stdlib / `bisect.py` | valid Python; no verified scopes (0/5) | invalid Python (0/5) |
| stdlib / `csv.py` | partial (19/28) | invalid Python (0/28) |
| private / `local extra sample` | verified (63/63) | invalid Python (0/63) |

Reproduce:

```powershell
python scripts/compare_python_engines.py --kestrel dist/bytecode/kestrel-bc-to-c.exe --pycdc tools/pycdc.exe --json validation/engine-comparison.json --markdown docs/python-engine-comparison.md
```
