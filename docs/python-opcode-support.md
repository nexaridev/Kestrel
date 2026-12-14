# Python opcode recovery audit

Runtime: `3.12.4 (tags/v3.12.4:8e8a4ba, Jun  6 2024, 19:30:16) [MSC v.1940 64 bit (AMD64)]`.

Inventoried all 140 entries in `dis.opmap`, plus 64 runtime specializations.
Compiled 120 authored fixtures; target code was never executed.

A verified example proves that a containing scope round-trips through the recovery engine. It does not prove that every argument, stack state or control-flow layout using that opcode works.

Recognized-pattern support can consume instructions inside a larger construct without a standalone opcode handler. Runtime specialization and instrumentation are separate from ordinary on-disk bytecode.

| Opcode | Status | Verified scopes / unresolved scopes in fixtures |
|---|---|---|
| `CACHE` | verified in fixtures | 181 / 128 |
| `POP_TOP` | verified in fixtures | 104 / 104 |
| `PUSH_NULL` | verified in fixtures | 30 / 29 |
| `INTERPRETER_EXIT` | reserved/internal runtime instruction | 0 / 0 |
| `END_FOR` | verified in fixtures | 57 / 72 |
| `END_SEND` | verified only through a recognized pattern | 5 / 4 |
| `NOP` | verified in fixtures | 12 / 16 |
| `UNARY_NEGATIVE` | handler present; no verified fixture | 0 / 2 |
| `UNARY_NOT` | verified in fixtures | 3 / 6 |
| `UNARY_INVERT` | handler present; no verified fixture | 0 / 1 |
| `RESERVED` | reserved/internal runtime instruction | 0 / 0 |
| `BINARY_SUBSCR` | verified in fixtures | 21 / 45 |
| `BINARY_SLICE` | verified in fixtures | 10 / 18 |
| `STORE_SLICE` | verified in fixtures | 3 / 6 |
| `GET_LEN` | unsupported in tested fixtures | 0 / 2 |
| `MATCH_MAPPING` | unsupported in tested fixtures | 0 / 1 |
| `MATCH_SEQUENCE` | unsupported in tested fixtures | 0 / 1 |
| `MATCH_KEYS` | unsupported in tested fixtures | 0 / 1 |
| `PUSH_EXC_INFO` | verified only through a recognized pattern | 17 / 14 |
| `CHECK_EXC_MATCH` | verified only through a recognized pattern | 11 / 10 |
| `CHECK_EG_MATCH` | unsupported in tested fixtures | 0 / 1 |
| `WITH_EXCEPT_START` | verified only through a recognized pattern | 8 / 2 |
| `GET_AITER` | unsupported in tested fixtures | 0 / 2 |
| `GET_ANEXT` | unsupported in tested fixtures | 0 / 2 |
| `BEFORE_ASYNC_WITH` | unsupported in tested fixtures | 0 / 1 |
| `BEFORE_WITH` | verified in fixtures | 8 / 1 |
| `END_ASYNC_FOR` | unsupported in tested fixtures | 0 / 2 |
| `CLEANUP_THROW` | verified only through a recognized pattern | 5 / 4 |
| `STORE_SUBSCR` | verified in fixtures | 17 / 9 |
| `DELETE_SUBSCR` | verified in fixtures | 2 / 3 |
| `GET_ITER` | verified in fixtures | 45 / 33 |
| `GET_YIELD_FROM_ITER` | verified in fixtures | 5 / 0 |
| `LOAD_BUILD_CLASS` | verified in fixtures | 9 / 4 |
| `LOAD_ASSERTION_ERROR` | unsupported in tested fixtures | 0 / 1 |
| `RETURN_GENERATOR` | verified only through a recognized pattern | 33 / 54 |
| `RETURN_VALUE` | verified in fixtures | 107 / 73 |
| `SETUP_ANNOTATIONS` | verified in fixtures | 12 / 1 |
| `LOAD_LOCALS` | unsupported in tested fixtures | 0 / 3 |
| `POP_EXCEPT` | verified only through a recognized pattern | 17 / 14 |
| `STORE_NAME` | verified in fixtures | 131 / 12 |
| `DELETE_NAME` | verified in fixtures | 1 / 1 |
| `UNPACK_SEQUENCE` | verified in fixtures | 18 / 25 |
| `FOR_ITER` | verified in fixtures | 57 / 72 |
| `UNPACK_EX` | verified in fixtures | 2 / 1 |
| `STORE_ATTR` | verified in fixtures | 13 / 19 |
| `DELETE_ATTR` | verified in fixtures | 2 / 0 |
| `STORE_GLOBAL` | verified in fixtures | 4 / 0 |
| `DELETE_GLOBAL` | verified in fixtures | 2 / 0 |
| `SWAP` | verified in fixtures | 27 / 30 |
| `LOAD_CONST` | verified in fixtures | 255 / 105 |
| `LOAD_NAME` | verified in fixtures | 32 / 7 |
| `BUILD_TUPLE` | verified in fixtures | 29 / 43 |
| `BUILD_LIST` | verified in fixtures | 24 / 41 |
| `BUILD_SET` | verified in fixtures | 2 / 5 |
| `BUILD_MAP` | verified in fixtures | 10 / 8 |
| `LOAD_ATTR` | verified in fixtures | 83 / 92 |
| `COMPARE_OP` | verified in fixtures | 43 / 56 |
| `IMPORT_NAME` | verified in fixtures | 8 / 4 |
| `IMPORT_FROM` | verified in fixtures | 7 / 2 |
| `JUMP_FORWARD` | verified in fixtures | 13 / 20 |
| `POP_JUMP_IF_FALSE` | verified in fixtures | 61 / 57 |
| `POP_JUMP_IF_TRUE` | verified in fixtures | 44 / 49 |
| `LOAD_GLOBAL` | verified in fixtures | 83 / 84 |
| `IS_OP` | verified in fixtures | 4 / 6 |
| `CONTAINS_OP` | verified in fixtures | 16 / 29 |
| `RERAISE` | verified only through a recognized pattern | 62 / 77 |
| `COPY` | verified in fixtures | 35 / 44 |
| `RETURN_CONST` | verified in fixtures | 212 / 79 |
| `BINARY_OP` | verified in fixtures | 42 / 38 |
| `SEND` | verified only through a recognized pattern | 5 / 4 |
| `LOAD_FAST` | verified in fixtures | 161 / 120 |
| `STORE_FAST` | verified in fixtures | 93 / 92 |
| `DELETE_FAST` | verified in fixtures | 9 / 4 |
| `LOAD_FAST_CHECK` | verified in fixtures | 4 / 3 |
| `POP_JUMP_IF_NOT_NONE` | verified in fixtures | 4 / 12 |
| `POP_JUMP_IF_NONE` | verified in fixtures | 3 / 13 |
| `RAISE_VARARGS` | verified in fixtures | 19 / 11 |
| `GET_AWAITABLE` | unsupported in tested fixtures | 0 / 2 |
| `MAKE_FUNCTION` | verified in fixtures | 140 / 36 |
| `BUILD_SLICE` | verified in fixtures | 1 / 4 |
| `JUMP_BACKWARD_NO_INTERRUPT` | verified in fixtures | 5 / 4 |
| `MAKE_CELL` | verified in fixtures | 13 / 21 |
| `LOAD_CLOSURE` | verified in fixtures | 14 / 22 |
| `LOAD_DEREF` | verified in fixtures | 24 / 54 |
| `STORE_DEREF` | verified in fixtures | 9 / 17 |
| `DELETE_DEREF` | verified in fixtures | 2 / 0 |
| `JUMP_BACKWARD` | verified in fixtures | 64 / 81 |
| `LOAD_SUPER_ATTR` | verified in fixtures | 2 / 2 |
| `CALL_FUNCTION_EX` | verified in fixtures | 1 / 1 |
| `LOAD_FAST_AND_CLEAR` | verified in fixtures | 12 / 17 |
| `EXTENDED_ARG` | verified in fixtures | 9 / 20 |
| `LIST_APPEND` | verified only through a recognized pattern | 7 / 16 |
| `SET_ADD` | verified only through a recognized pattern | 1 / 5 |
| `MAP_ADD` | verified in fixtures | 5 / 2 |
| `COPY_FREE_VARS` | verified in fixtures | 22 / 40 |
| `YIELD_VALUE` | verified in fixtures | 33 / 54 |
| `RESUME` | verified in fixtures | 306 / 142 |
| `MATCH_CLASS` | unsupported in tested fixtures | 0 / 1 |
| `FORMAT_VALUE` | verified in fixtures | 18 / 8 |
| `BUILD_CONST_KEY_MAP` | verified in fixtures | 4 / 2 |
| `BUILD_STRING` | verified in fixtures | 15 / 8 |
| `LIST_EXTEND` | verified in fixtures | 2 / 5 |
| `SET_UPDATE` | verified in fixtures | 1 / 1 |
| `DICT_MERGE` | handler present; no verified fixture | 0 / 1 |
| `DICT_UPDATE` | verified in fixtures | 2 / 1 |
| `CALL` | verified in fixtures | 125 / 101 |
| `KW_NAMES` | verified in fixtures | 17 / 26 |
| `CALL_INTRINSIC_1` | verified only through a recognized pattern | 33 / 61 |
| `CALL_INTRINSIC_2` | unsupported in tested fixtures | 0 / 4 |
| `LOAD_FROM_DICT_OR_GLOBALS` | unsupported in tested fixtures | 0 / 1 |
| `LOAD_FROM_DICT_OR_DEREF` | unsupported in tested fixtures | 0 / 2 |
| `INSTRUMENTED_LOAD_SUPER_ATTR` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_POP_JUMP_IF_NONE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_POP_JUMP_IF_NOT_NONE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_RESUME` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_CALL` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_RETURN_VALUE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_YIELD_VALUE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_CALL_FUNCTION_EX` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_JUMP_FORWARD` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_JUMP_BACKWARD` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_RETURN_CONST` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_FOR_ITER` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_POP_JUMP_IF_FALSE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_POP_JUMP_IF_TRUE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_END_FOR` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_END_SEND` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_INSTRUCTION` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `INSTRUMENTED_LINE` | runtime instrumentation (not implemented directly) | 0 / 0 |
| `SETUP_FINALLY` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `SETUP_CLEANUP` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `SETUP_WITH` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `POP_BLOCK` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `JUMP` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `JUMP_NO_INTERRUPT` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `LOAD_METHOD` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `LOAD_SUPER_METHOD` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `LOAD_ZERO_SUPER_METHOD` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `LOAD_ZERO_SUPER_ATTR` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |
| `STORE_FAST_MAYBE_NULL` | compiler pseudo-op (not stored in .pyc) | 0 / 0 |

## Runtime specializations

| Opcode | Base instruction |
|---|---|
| `BINARY_OP_ADD_FLOAT` | `BINARY_OP` |
| `BINARY_OP_ADD_INT` | `BINARY_OP` |
| `BINARY_OP_ADD_UNICODE` | `BINARY_OP` |
| `BINARY_OP_INPLACE_ADD_UNICODE` | `BINARY_OP` |
| `BINARY_OP_MULTIPLY_FLOAT` | `BINARY_OP` |
| `BINARY_OP_MULTIPLY_INT` | `BINARY_OP` |
| `BINARY_OP_SUBTRACT_FLOAT` | `BINARY_OP` |
| `BINARY_OP_SUBTRACT_INT` | `BINARY_OP` |
| `BINARY_SUBSCR_DICT` | `BINARY_SUBSCR` |
| `BINARY_SUBSCR_GETITEM` | `BINARY_SUBSCR` |
| `BINARY_SUBSCR_LIST_INT` | `BINARY_SUBSCR` |
| `BINARY_SUBSCR_TUPLE_INT` | `BINARY_SUBSCR` |
| `CALL_PY_EXACT_ARGS` | `CALL` |
| `CALL_PY_WITH_DEFAULTS` | `CALL` |
| `CALL_BOUND_METHOD_EXACT_ARGS` | `CALL` |
| `CALL_BUILTIN_CLASS` | `CALL` |
| `CALL_BUILTIN_FAST_WITH_KEYWORDS` | `CALL` |
| `CALL_METHOD_DESCRIPTOR_FAST_WITH_KEYWORDS` | `CALL` |
| `CALL_NO_KW_BUILTIN_FAST` | `CALL` |
| `CALL_NO_KW_BUILTIN_O` | `CALL` |
| `CALL_NO_KW_ISINSTANCE` | `CALL` |
| `CALL_NO_KW_LEN` | `CALL` |
| `CALL_NO_KW_LIST_APPEND` | `CALL` |
| `CALL_NO_KW_METHOD_DESCRIPTOR_FAST` | `CALL` |
| `CALL_NO_KW_METHOD_DESCRIPTOR_NOARGS` | `CALL` |
| `CALL_NO_KW_METHOD_DESCRIPTOR_O` | `CALL` |
| `CALL_NO_KW_STR_1` | `CALL` |
| `CALL_NO_KW_TUPLE_1` | `CALL` |
| `CALL_NO_KW_TYPE_1` | `CALL` |
| `COMPARE_OP_FLOAT` | `COMPARE_OP` |
| `COMPARE_OP_INT` | `COMPARE_OP` |
| `COMPARE_OP_STR` | `COMPARE_OP` |
| `FOR_ITER_LIST` | `FOR_ITER` |
| `FOR_ITER_TUPLE` | `FOR_ITER` |
| `FOR_ITER_RANGE` | `FOR_ITER` |
| `FOR_ITER_GEN` | `FOR_ITER` |
| `LOAD_SUPER_ATTR_ATTR` | `LOAD_SUPER_ATTR` |
| `LOAD_SUPER_ATTR_METHOD` | `LOAD_SUPER_ATTR` |
| `LOAD_ATTR_CLASS` | `LOAD_ATTR` |
| `LOAD_ATTR_GETATTRIBUTE_OVERRIDDEN` | `LOAD_ATTR` |
| `LOAD_ATTR_INSTANCE_VALUE` | `LOAD_ATTR` |
| `LOAD_ATTR_MODULE` | `LOAD_ATTR` |
| `LOAD_ATTR_PROPERTY` | `LOAD_ATTR` |
| `LOAD_ATTR_SLOT` | `LOAD_ATTR` |
| `LOAD_ATTR_WITH_HINT` | `LOAD_ATTR` |
| `LOAD_ATTR_METHOD_LAZY_DICT` | `LOAD_ATTR` |
| `LOAD_ATTR_METHOD_NO_DICT` | `LOAD_ATTR` |
| `LOAD_ATTR_METHOD_WITH_VALUES` | `LOAD_ATTR` |
| `LOAD_CONST__LOAD_FAST` | `LOAD_CONST` |
| `LOAD_FAST__LOAD_CONST` | `LOAD_FAST` |
| `LOAD_FAST__LOAD_FAST` | `LOAD_FAST` |
| `LOAD_GLOBAL_BUILTIN` | `LOAD_GLOBAL` |
| `LOAD_GLOBAL_MODULE` | `LOAD_GLOBAL` |
| `STORE_ATTR_INSTANCE_VALUE` | `STORE_ATTR` |
| `STORE_ATTR_SLOT` | `STORE_ATTR` |
| `STORE_ATTR_WITH_HINT` | `STORE_ATTR` |
| `STORE_FAST__LOAD_FAST` | `STORE_FAST` |
| `STORE_FAST__STORE_FAST` | `STORE_FAST` |
| `STORE_SUBSCR_DICT` | `STORE_SUBSCR` |
| `STORE_SUBSCR_LIST_INT` | `STORE_SUBSCR` |
| `UNPACK_SEQUENCE_LIST` | `UNPACK_SEQUENCE` |
| `UNPACK_SEQUENCE_TUPLE` | `UNPACK_SEQUENCE` |
| `UNPACK_SEQUENCE_TWO_TUPLE` | `UNPACK_SEQUENCE` |
| `SEND_GEN` | `SEND` |

## Fixtures with incomplete recovery

- `class_closure`: outer.<locals>.Child: LOAD_LOCALS at offset 12 is not supported yet. [LOAD_LOCALS at offset 12]; outer: Verification mismatch at MAKE_CELL at offset 0: expected ('MAKE_CELL', ('str', "'x'")); recovered ('RESUME', ('int', '0')). This is the first difference, not necessarily its cause.
- `class_type_alias`: C: LOAD_LOCALS at offset 12 is not supported yet. [LOAD_LOCALS at offset 12]; C.Alias: LOAD_FROM_DICT_OR_GLOBALS at offset 6 is not supported yet. [LOAD_FROM_DICT_OR_GLOBALS at offset 6: tuple]
- `keyword_expansion`: call: Verification mismatch at LOAD_FAST at offset 10: expected ('LOAD_FAST', ('str', "'b'")); recovered ('BUILD_MAP', ('int', '0')). This is the first difference, not necessarily its cause.
- `tuple_set_expansion`: build: LIST_APPEND at offset 10 is not supported yet. [LIST_APPEND at offset 10]
- `unary_ops`: unary: CALL_INTRINSIC_1 at offset 8 is not supported yet. [CALL_INTRINSIC_1 at offset 8: INTRINSIC_UNARY_POSITIVE]
- `assertion`: check: LOAD_ASSERTION_ERROR at offset 6 is not supported yet. [LOAD_ASSERTION_ERROR at offset 6]
- `import_star`: <module>: CALL_INTRINSIC_1 at offset 8 is not supported yet. [CALL_INTRINSIC_1 at offset 8: INTRINSIC_IMPORT_STAR]
- `async_await`: fetch: Async function recovery is not supported yet. [RETURN_GENERATOR at offset 0]
- `async_iteration`: fetch: Async function recovery is not supported yet. [RETURN_GENERATOR at offset 0]
- `async_context`: fetch: Async function recovery is not supported yet. [RETURN_GENERATOR at offset 0]
- `async_comprehension`: fetch: Async function recovery is not supported yet. [RETURN_GENERATOR at offset 0]
- `async_generator`: fetch: Async function recovery is not supported yet. [RETURN_GENERATOR at offset 0]
- `match_mapping`: match_it: MATCH_MAPPING at offset 4 is not supported yet. [MATCH_MAPPING at offset 4]
- `match_sequence`: match_it: MATCH_SEQUENCE at offset 4 is not supported yet. [MATCH_SEQUENCE at offset 4]
- `match_class`: match_it: MATCH_CLASS at offset 16 is not supported yet. [MATCH_CLASS at offset 16]
- `except_star`: <module>: Unstructured jump to offset 72. [JUMP_FORWARD at offset 58: to 72]
- `try_finally`: protect: Except handler has no supported cleanup boundary. [POP_TOP at offset 22]
- `type_alias`: <module>: Expected a source expression; stack contains an interpreter-only value. [BUILD_TUPLE at offset 10]; Pair: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `generic_function`: <module>: Expected a source expression; stack contains an interpreter-only value. [CALL at offset 8]; <generic parameters of identity>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; identity: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `generic_class`: <module>: Expected a source expression; stack contains an interpreter-only value. [CALL at offset 8]; <generic parameters of Box>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Box: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `generic_bound`: <module>: Expected a source expression; stack contains an interpreter-only value. [CALL at offset 8]; <generic parameters of identity>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; identity: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; T: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `generic_constraints`: <module>: Expected a source expression; stack contains an interpreter-only value. [CALL at offset 8]; <generic parameters of identity>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; identity: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; T: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `infinite_loop`: loop: Unstructured jump to offset 4. [JUMP_BACKWARD at offset 24: to 4]
- `chained_assignment`: <module>: Verification mismatch at COPY at offset 14: expected ('COPY', ('int', '1')); recovered ('STORE_NAME', ('str', "'a'")). This is the first difference, not necessarily its cause.
- `self:kestrel/core/decompiler.py`: _code_objects: Branch expression stacks cannot be merged. [LOAD_FAST at offset 66 in generator] [CALL at offset 210]; _normalized_instructions: Unstructured jump to offset 252. [JUMP_BACKWARD at offset 620: to 252]; _bytecode_mismatches: Unstructured jump to offset 134. [JUMP_BACKWARD at offset 898: to 134]; _repair_reversed_tuple_assignments: Unstructured jump to offset 314. [JUMP_BACKWARD at offset 1492: to 314]; _nodes_in_scope: Unstructured jump to offset 12. [JUMP_BACKWARD at offset 200: to 12]; _repair_module_return_markers.<locals>.visit_body: Unstructured jump to offset 8. [JUMP_BACKWARD at offset 102: to 8]; _normalize_fstring_expression_quotes: SWAP reaches outside the expression stack. [SWAP at offset 646]; _repair_generated_ast.<locals>.Repairer._normalize_loop_body: Unstructured jump to offset 36. [JUMP_BACKWARD at offset 584: to 36]; _repair_generated_ast.<locals>.Repairer.generic_visit: Comprehension expression contains statements. [LOAD_FAST at offset 294: statement]; _repair_generated_ast: Branch expression stacks cannot be merged. [BINARY_OP at offset 818: +]; _parse_recovered_source: Branch expression stacks cannot be merged. [BUILD_STRING at offset 118 in generator] [CALL at offset 444]; _verify_and_fallback: Branch expression stacks cannot be merged. [LOAD_FAST at offset 314: name]; ExternalDecompiler.decompile: Unresolved values in exception handler. [BUILD_TUPLE at offset 1624]; <module>: Verification mismatch at NOP at offset 206: expected ('NOP', ('NoneType', 'None')); recovered ('LOAD_CONST', ('tuple', '((\'str\', "\'code\'"), (\'str\', "\'types.CodeType\'"), (\'str\', "\'return\'"), (\'str\', "\'tuple[tuple[int, int, int, int, bool.... This is the first difference, not necessarily its cause.; RecoveryDecompiler.decompile: Verification mismatch at POP_JUMP_IF_FALSE at offset 518: expected ('POP_JUMP_IF_FALSE', ('target', 166)); recovered ('POP_JUMP_IF_FALSE', ('target', 168)). This is the first difference, not necessarily its cause.; ExternalDecompiler.decompile.<locals>.<genexpr>: Verification failed: expected 5 code object(s), recovered 0; no instruction comparison is available.; _verify_and_fallback.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _verify_and_fallback.<locals>.<lambda>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _parse_recovered_source.<locals>.<genexpr>: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; _repair_verified_scope_shapes: Verification mismatch at EXTENDED_ARG at offset 396: expected ('EXTENDED_ARG', ('int', '7')); recovered ('EXTENDED_ARG', ('int', '5')). This is the first difference, not necessarily its cause.; _repair_verified_scope_shapes.<locals>.unpack_target: Verification mismatch at LOAD_CONST at offset 72: expected ('LOAD_CONST', ('frozenset', '[(\'str\', "\'STORE_DEREF\'"), (\'str\', "\'STORE_FAST\'"), (\'str\', "\'STORE_NAME\'")]')); recovered ('LOAD_GLOBAL', ('str', "'frozenset'")). This is the first difference, not necessarily its cause.; _repair_generated_ast.<locals>.<genexpr>: Verification failed: expected 3 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.generic_visit.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_While: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_For: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_If: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_If.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_Try: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_Try.<locals>.<genexpr>: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer._is_none_return: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_Call: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer._appends_item: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer._appends_item.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer._is_blur_kind: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_ExceptHandler: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_ClassDef: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_AsyncFunctionDef: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_FunctionDef: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_generated_ast.<locals>.Repairer.visit_Continue: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _normalize_fstring_expression_quotes.<locals>.<genexpr>: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; _repair_module_return_markers: Verification mismatch at MAKE_CELL at offset 2: expected ('MAKE_CELL', ('str', "'is_marker'")); recovered ('RESUME', ('int', '0')). This is the first difference, not necessarily its cause.; _repair_reversed_tuple_assignments.<locals>.is_reversed_pair: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _repair_reversed_tuple_assignments.<locals>.same_expression: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; _code_objects.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.
- `self:kestrel/core/recovery.py`: Engine.scope: Branch expression stacks cannot be merged. [LOAD_ATTR at offset 230 in generator] [CALL at offset 802]; Scope.raising_guard: Branch expression stacks cannot be merged. [CALL at offset 246]; Scope.raising_guard.<locals>.visit: Branch expression stacks cannot be merged. [COMPARE_OP at offset 200 in generator] [CALL at offset 278]; Scope.comprehension: Comprehension expression contains statements. [LOAD_FAST at offset 410 in generator] [CALL at offset 190]; Scope.conditional_chain: Branch expression stacks cannot be merged. [BUILD_TUPLE at offset 668]; Scope.region: Unstructured jump to offset 78. [JUMP_BACKWARD at offset 574: to 78]; Scope.try_except: Unstructured jump to offset 3630. [JUMP_FORWARD at offset 1460: to 3630]; Scope.try_except.<locals>.<genexpr>: Verification failed: expected 6 code object(s), recovered 0; no instruction comparison is available.; Scope.region.<locals>.<genexpr>: Verification failed: expected 13 code object(s), recovered 0; no instruction comparison is available.; Scope.region.<locals>.signature: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.region.<locals>.take: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.region.<locals>.pop: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.visit: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.visit.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.branch: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.combine: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.negate: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.conditional_chain.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.chained_ternary: Verification mismatch at RETURN_CONST at offset 1340: expected ('RETURN_CONST', ('NoneType', 'None')); recovered ('NOP', ('NoneType', 'None')). This is the first difference, not necessarily its cause.; Scope.comprehension.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.<genexpr>: Verification failed: expected 2 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.state: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.visit.<locals>.<genexpr>: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.branch: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.combine: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.conjunction: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Scope.raising_guard.<locals>.negate: Verification failed: expected 1 code object(s), recovered 0; no instruction comparison is available.; Engine.scope.<locals>.<genexpr>: Verification failed: expected 4 code object(s), recovered 0; no instruction comparison is available.

Reproduce:

```powershell
python scripts/audit_python_opcodes.py --json validation/opcode-audit.json --markdown docs/python-opcode-support.md
# Add --executable dist/bytecode/kestrel-bc-to-c.exe to test the standalone EXE too.
```
