"""Conservative local explanations, not reconstructed executable source."""
import dis


def explain_block(instructions):
    stack = []
    lines = []
    def pop():
        return stack.pop() if stack else "a value carried into this block"
    def shorten(value):
        text = repr(value)
        return text if len(text) <= 80 else text[:77] + "…"
    for item in instructions:
        op, arg = item.opname, item.argval
        if op in {"RESUME", "CACHE", "NOP", "EXTENDED_ARG", "COPY_FREE_VARS", "PRECALL", "PUSH_NULL"}:
            continue
        if op == "LOAD_CONST":
            label = {int:"integer", float:"number", str:"text", bool:"boolean", type(None):"None", tuple:"tuple"}.get(type(arg), "constant")
            stack.append("None" if arg is None else f"{label} {shorten(arg)}")
        elif op in {"LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_NAME", "LOAD_GLOBAL", "LOAD_DEREF", "LOAD_CLASSDEREF"}:
            stack.append(f"variable {arg!r}")
        elif op in {"STORE_FAST", "STORE_NAME", "STORE_GLOBAL", "STORE_DEREF"}:
            lines.append(f"Sets variable {arg!r} to {pop()}.")
        elif op in {"DELETE_FAST", "DELETE_NAME", "DELETE_GLOBAL", "DELETE_DEREF"}:
            lines.append(f"Deletes the binding for variable {arg!r}.")
        elif op in {"LOAD_ATTR", "LOAD_METHOD"}:
            stack.append(f"attribute {arg!r} of {pop()}")
        elif op == "STORE_ATTR":
            obj, value = pop(), pop()
            lines.append(f"Sets attribute {arg!r} of {obj} to {value}.")
        elif op == "BINARY_OP":
            right, left = pop(), pop()
            stack.append(f"({left} {item.argrepr} {right})"[:180])
        elif op in {"COMPARE_OP", "IS_OP", "CONTAINS_OP"}:
            right, left = pop(), pop()
            operator = item.argrepr if op == "COMPARE_OP" else ("is not" if arg else "is") if op == "IS_OP" else ("not in" if arg else "in")
            stack.append(f"({left} {operator} {right})"[:180])
        elif op.startswith("UNARY_"):
            value = pop()
            stack.append(f"{op[6:].lower()} of {value}"[:180])
        elif op == "RETURN_CONST":
            lines.append(f"Returns {shorten(arg)}.")
        elif op == "RETURN_VALUE":
            lines.append(f"Returns {pop()}.")
        elif "JUMP" in op and ("IF" in op):
            condition = pop()
            test = "is not None" if "NOT_NONE" in op else "is None" if "NONE" in op else "is false" if "FALSE" in op else "is true"
            lines.append(f"If {condition} {test}, jumps to offset {arg}.")
        elif op in {"JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP_ABSOLUTE"}:
            lines.append(f"Continues at offset {arg}.")
        elif op == "IMPORT_NAME":
            pop(); pop()
            lines.append(f"Imports module {arg!r}.")
            stack.append(f"imported module {arg!r}")
        elif op == "FOR_ITER":
            stack.clear()
            lines.append(f"Advances the iterator; jumps to offset {arg} when exhausted.")
        elif op == "GET_ITER":
            value = pop()
            stack.append(f"iterator over {value}")
        elif op in {"CALL", "CALL_FUNCTION", "CALL_METHOD", "CALL_FUNCTION_EX", "CALL_FUNCTION_KW"}:
            count = item.arg if op in {"CALL", "CALL_FUNCTION"} else None
            if count is not None and len(stack) >= count + 1:
                arguments = [pop() for _ in range(count)][::-1]
                callable_name = pop()
                if callable_name.startswith(("variable ", "attribute ")):
                    lines.append(f"Calls the function referenced by {callable_name} with {count} argument value(s). The runtime target may differ.")
                else:
                    lines.append("Calls a computed function; its runtime target is not known.")
            else:
                lines.append("Calls a function or method; inspect bytecode for the exact callable and arguments.")
                stack.clear()
            stack.append("the call result")
        elif op == "POP_TOP":
            lines.append(f"Discards {pop()}.")
        elif op == "YIELD_VALUE":
            lines.append(f"Yields {pop()} to the caller.")
            stack.clear()
        elif op in {"RAISE_VARARGS", "RERAISE"}:
            lines.append("Raises or re-raises an exception; inspect bytecode for its exact value.")
            stack.clear()
        elif op == "MAKE_FUNCTION":
            lines.append("Creates a function object; defaults and closure details are in the bytecode.")
            stack.clear()
            stack.append("the new function object")
        else:
            lines.append(f"Performs {op}; its exact effect is not inferred here.")
            stack.clear()
    if stack:
        lines.append(f"Prepares {stack[-1]} for later instructions.")
    return lines or ["Interpreter bookkeeping; no higher-level action inferred."]


def explain_graph(code, graph):
    by_offset = {item.offset:item for item in dis.get_instructions(code)}
    return {block['id']: explain_block([by_offset[i['offset']] for i in block['instructions']]) for block in graph['blocks']}
