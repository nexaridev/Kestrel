"""Conservative local explanations, not reconstructed executable source."""
import dis
import ast
import re
import types


def _callable_label(value):
    if value.startswith("variable "):
        return str(ast.literal_eval(value[len("variable "):]))
    if value.startswith("callable "):
        return value[len("callable "):]
    attribute = re.fullmatch(r"attribute (.+?) of (.+)", value)
    if attribute:
        name = str(ast.literal_eval(attribute[1]))
        owner = _callable_label(attribute[2])
        if owner is not None:
            return f"{owner}.{name}"
        if attribute[2].startswith("the result of calling "):
            return f"method {name!r} on {attribute[2]}"
    return None


def explain_block(instructions, initial_stack=None, return_stack=False):
    instructions = list(instructions)
    stack = list(initial_stack or [])
    lines = []
    import_actions = {}
    keyword_names = None
    def pop():
        return stack.pop() if stack else "a value carried into this block"
    def shorten(value):
        text = repr(value)
        return text if len(text) <= 80 else text[:77] + "…"
    for index, item in enumerate(instructions):
        op, arg = item.opname, item.argval
        if op in {"RESUME", "CACHE", "EXTENDED_ARG", "COPY_FREE_VARS", "PRECALL", "PUSH_NULL"}:
            continue
        if op == "NOP":
            lines.append("Does nothing here (NOP). Execution continues to the next instruction.")
        elif op == "LOAD_BUILD_CLASS":
            stack.append("the Python class builder")
        elif op == "MAKE_CELL":
            lines.append(f"Prepares shared storage for variable {arg!r}, so nested functions can access it.")
        elif op == "LOAD_CLOSURE":
            stack.append(f"shared storage for variable {arg!r}")
        elif op == "LOAD_CONST":
            if isinstance(arg, types.CodeType):
                stack.append(f"code for function {arg.co_name!r}")
                continue
            label = {int:"integer", float:"number", str:"text", bool:"boolean", type(None):"None", tuple:"tuple"}.get(type(arg), "constant")
            stack.append("None" if arg is None else f"{label} {shorten(arg)}")
        elif op in {"LOAD_FAST", "LOAD_FAST_CHECK", "LOAD_NAME", "LOAD_GLOBAL", "LOAD_DEREF", "LOAD_CLASSDEREF"}:
            stack.append(f"variable {arg!r}")
        elif op in {"STORE_FAST", "STORE_NAME", "STORE_GLOBAL", "STORE_DEREF"}:
            value = pop()
            if value in import_actions:
                sentence, name = import_actions[value]
                combined = sentence[:-1] + (f" as {arg!r}." if arg != name else ".")
                if lines and lines[-1] == sentence:
                    lines[-1] = combined
                else:
                    lines.append(combined)
            else:
                lines.append(f"Sets variable {arg!r} to {value}.")
        elif op in {"DELETE_FAST", "DELETE_NAME", "DELETE_GLOBAL", "DELETE_DEREF"}:
            lines.append(f"Deletes the binding for variable {arg!r}.")
        elif op in {"LOAD_ATTR", "LOAD_METHOD"}:
            stack.append(f"attribute {arg!r} of {pop()}")
        elif op == "LOAD_SUPER_ATTR":
            instance, cls, super_function = pop(), pop(), pop()
            if super_function == "variable 'super'":
                owner = f"super({_callable_label(cls) or cls}, {_callable_label(instance) or instance})" if item.arg & 2 else "super()"
                stack.append(f"callable {owner}.{arg}")
            else:
                stack.append(f"attribute {arg!r} of the result of calling {super_function}")
                lines.append(f"Looks up {arg!r} through {super_function} using {cls} and {instance}.")
        elif op == "SETUP_ANNOTATIONS":
            lines.append("Initializes storage for variable type annotations.")
        elif op == "STORE_SUBSCR":
            key, collection, value = pop(), pop(), pop()
            if collection == "variable '__annotations__'" and key.startswith('text '):
                name = ast.literal_eval(key[5:])
                type_name = value[len('variable '):] if value.startswith('variable ') else value
                lines.append(f"Annotates {name!r} with type {type_name}.")
            else:
                lines.append(f"Sets item {key} in {collection} to {value}.")
        elif op == "BINARY_SUBSCR":
            key, collection = pop(), pop()
            value=f"item at {key} in {collection}"
            stack.append(value)
            lines.append(f"Reads {value}.")
        elif op == "KW_NAMES":
            keyword_names = arg if isinstance(arg,tuple) else ()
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
        elif op == "PUSH_EXC_INFO":
            exception = pop() if stack else "the raised exception"
            stack.extend(["the previous exception state", exception])
            lines.append("Begins exception handling and saves the previous exception state.")
        elif op == "CHECK_EXC_MATCH":
            match_type = pop()
            stack.append(f"exception match against {match_type}")
            lines.append(f"Checks whether the raised exception matches {match_type} for this except handler.")
        elif op == "POP_EXCEPT":
            pop()
            lines.append("Finishes exception handling and restores the previous exception state.")
        elif op in {"COPY", "SWAP"}:
            depth = item.arg or 1
            while len(stack) < depth:
                stack.insert(0, "a value carried into this block")
            if op == "COPY":
                value = stack[-depth]
                stack.append(value)
                lines.append(f"Copies {value} from stack position {depth} to the top.")
            else:
                first, other = stack[-1], stack[-depth]
                stack[-1], stack[-depth] = other, first
                lines.append(f"Swaps {first} with {other} at stack position {depth}.")
        elif op == "UNPACK_SEQUENCE":
            sequence = pop()
            count = item.arg or 0
            values = [f"item {index + 1} of {sequence}" for index in range(count)]
            if sequence.startswith("tuple "):
                try:
                    literal = ast.literal_eval(sequence[6:])
                    if isinstance(literal, tuple) and len(literal) == count:
                        values = [f"constant {shorten(value)}" for value in literal]
                except (ValueError, SyntaxError):
                    pass
            stack.extend(reversed(values))
            lines.append(f"Unpacks {sequence} into {count} values, in order.")
        elif op in {"BUILD_TUPLE", "BUILD_LIST", "BUILD_SET"}:
            count = item.arg or 0
            values = [pop() for _ in range(count)][::-1]
            kind = op[6:].lower()
            stack.append((f"{kind} containing " + (", ".join(values) if values else "no items"))[:180])
            lines.append(f"Builds a {kind} from {count} values.")
        elif op == "LIST_APPEND":
            value = pop()
            depth = item.arg or 1
            collection = stack[-depth] if len(stack) >= depth else "the loop's result list"
            lines.append(f"Appends {value} to {collection}.")
        elif op in {"LIST_EXTEND", "SET_UPDATE"}:
            value = pop()
            depth = item.arg or 1
            collection = stack[-depth] if len(stack) >= depth else 'the collection being built'
            kind = 'list' if op == 'LIST_EXTEND' else 'set'
            combined = f"{kind} containing the items from {value}"
            if len(stack) >= depth:
                stack[-depth] = combined[:180]
            lines.append(f"Adds the items from {value} to {collection}.")
        elif op in {"BUILD_MAP", "BUILD_CONST_KEY_MAP"}:
            count = item.arg or 0
            if op == 'BUILD_CONST_KEY_MAP':
                keys = pop()
                values = [pop() for _ in range(count)][::-1]
                value = f"dictionary with keys {keys} and values " + ', '.join(values)
            else:
                pairs = [pop() for _ in range(count * 2)][::-1]
                value = 'dictionary containing ' + (', '.join(f'{pairs[n]}: {pairs[n+1]}' for n in range(0,len(pairs),2)) or 'no entries')
            stack.append(value[:300])
            lines.append(f"Builds a dictionary with {count} entries.")
        elif op in {"DICT_MERGE", "DICT_UPDATE"}:
            value = pop()
            depth = item.arg or 1
            original = stack[-depth] if len(stack)>=depth else "the dictionary being built"
            if len(stack)>=depth:
                stack[-depth]=(f"{original}, merged with {value}")[:300]
            lines.append(f"Merges the entries from {value} into {original}." + (" Duplicate keyword names raise TypeError." if op=='DICT_MERGE' else " Existing keys are replaced."))
        elif op == "RETURN_CONST":
            lines.append(f"Returns {shorten(arg)}.")
        elif op == "RETURN_VALUE":
            lines.append(f"Returns {pop()}.")
        elif "JUMP" in op and ("IF" in op):
            condition = pop()
            test = "is not None" if "NOT_NONE" in op else "is None" if "NONE" in op else "is false" if "FALSE" in op else "is true"
            if condition.startswith("exception match against ") and ("FALSE" in op or "TRUE" in op):
                match_type = condition[len("exception match against "):]
                match = "does not match" if "FALSE" in op else "matches"
                lines.append(f"If the raised exception {match} {match_type}, continues at offset {arg}.")
            else:
                lines.append(f"If {condition} {test}, jumps to offset {arg}.")
        elif op in {"JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_BACKWARD_NO_INTERRUPT", "JUMP_ABSOLUTE"}:
            lines.append(f"Continues at offset {arg}.")
        elif op == "IMPORT_NAME":
            fromlist = pop()
            level = pop()
            relative = int(level[8:]) if level.startswith("integer ") else 0
            module = "." * max(0, relative) + str(arg)
            bound_module = module.split(".")[0] if fromlist == "None" else module
            value = f"imported module {bound_module!r}"
            sentence = f"Imports module {module!r}."
            import_actions[value] = (sentence, bound_module)
            if index + 1 == len(instructions) or instructions[index + 1].opname != "IMPORT_FROM":
                lines.append(sentence)
            stack.append(value)
        elif op == "IMPORT_FROM":
            module = stack[-1] if stack else "the module carried into this block"
            source = module.removeprefix("imported ")
            sentence = f"Imports {arg!r} from {source}."
            value = f"imported name {arg!r} from {source}"
            import_actions[value] = (sentence, arg)
            lines.append(sentence)
            stack.append(value)
        elif op == "FOR_ITER":
            lines.append(f"Gets the next item in the loop. When no items remain, exits to offset {arg}.")
        elif op == "GET_ITER":
            value = pop()
            stack.append(f"iterator over {value}")
        elif op == "CALL_FUNCTION_EX":
            keywords = pop() if (item.arg or 0) & 1 else None
            arguments = pop()
            target = pop()
            display_name = _callable_label(target)
            hook = None
            if target.startswith("text "):
                try:
                    marker = ast.literal_eval(target[5:])
                    if isinstance(marker,str) and marker.startswith(('__pyarmor_enter_', '__pyarmor_exit_', '__pyarmor_leave_')):
                        hook = marker
                except (SyntaxError,ValueError):
                    pass
            if hook:
                role = 'enters' if hook.startswith('__pyarmor_enter_') else 'leaves'
                lines.append(f"Calls the opaque PyArmor protection hook {hook!r}; {role} the protected function using unpacked protection metadata. The hook's internal behavior is not inferred.")
            else:
                callable_text = display_name or target
                lines.append(f"Calls {callable_text} with positional arguments unpacked from {arguments}" + (f" and keyword arguments unpacked from {keywords}" if keywords is not None else '') + ". Equivalent call form: function(*args" + (", **kwargs" if keywords is not None else '') + ").")
            stack.append(f"the result of calling {display_name or hook}" if display_name or hook else "the call result")
            keyword_names = None
        elif op in {"CALL", "CALL_FUNCTION", "CALL_METHOD", "CALL_FUNCTION_KW"}:
            count = item.arg if op in {"CALL", "CALL_FUNCTION"} else None
            display_name = None
            if count == 0 and len(stack) >= 2 and stack[-1].startswith(('function ', 'the result of calling class ')) and _callable_label(stack[-2]):
                decorated, decorator = pop(), pop()
                display_name = _callable_label(decorator)
                lines.append(f"Applies decorator {display_name} to {decorated}.")
                stack.append(f"the result of calling {display_name}")
                keyword_names = None
                continue
            if count is not None and len(stack) >= count + 1:
                arguments = [pop() for _ in range(count)][::-1]
                callable_name = pop()
                display_name = _callable_label(callable_name)
                if callable_name == "the Python class builder" and len(arguments) >= 2:
                    class_name = arguments[1].removeprefix('text ')
                    bases = arguments[2:]
                    lines.append(f"Creates class {class_name}" + (" inheriting from " + ", ".join(bases) if bases else "") + "; its body has a separate flow graph.")
                    display_name = 'class ' + class_name
                elif display_name is not None:
                    if count == 0:
                        lines.append(f"Calls {display_name}() with no arguments.")
                    else:
                        if keyword_names and len(keyword_names) <= count:
                            first_keyword = count - len(keyword_names)
                            arguments = arguments[:first_keyword] + [f"{name}={value}" for name,value in zip(keyword_names,arguments[first_keyword:])]
                        lines.append(f"Calls {display_name} with " + ", ".join(arguments) + ".")
                else:
                    lines.append("Calls a computed function whose runtime target is unknown.")
            else:
                lines.append("Calls a function or method; inspect bytecode for the exact callable and arguments.")
                stack.clear()
            keyword_names = None
            result = f"the result of calling {display_name}" if display_name else "the call result"
            stack.append(result if len(result) <= 180 else result[:177] + "…")
        elif op == "POP_TOP":
            value = pop()
            if not value.startswith("imported module "):
                lines.append("Ignores the returned value." if value == "the call result" or value.startswith("the result of calling ") else f"Discards {value}.")
        elif op == "YIELD_VALUE":
            lines.append(f"Yields {pop()} to the caller.")
            stack.clear()
        elif op == "RERAISE":
            lines.append("Re-raises the active exception so outer exception handling can continue.")
            stack.clear()
        elif op == "RAISE_VARARGS":
            if item.arg == 0:
                lines.append("Re-raises the active exception.")
            elif item.arg == 2:
                cause, exception = pop(), pop()
                lines.append(f"Raises {exception}, with {cause} as its explicit cause.")
            else:
                lines.append(f"Raises {pop()}.")
            stack.clear()
        elif op == "MAKE_FUNCTION":
            code = pop()
            for flag in (8, 4, 2, 1):
                if (item.arg or 0) & flag:
                    pop()
            name = code.removeprefix('code for function ') if code.startswith('code for function ') else 'an unnamed function'
            lines.append(f"Creates function {name}; its body has a separate flow graph in the function selector.")
            stack.append(f"function {name}")
        else:
            lines.append(f"Performs {op}; its exact effect is not inferred here.")
            stack.clear()
    cleanup = [item.opname for item in instructions] == ["COPY", "POP_EXCEPT", "RERAISE"]
    if cleanup:
        lines = ["Restores the previous exception state, then re-raises the active exception."]
    if stack and not cleanup:
        lines.append(f"Prepares {stack[-1]} for later instructions.")
    lines = lines or ["Interpreter bookkeeping; no higher-level action inferred."]
    return (lines, stack) if return_stack else lines


def resolved_instructions(code):
    for item in dis.get_instructions(code):
        if item.opname == 'KW_NAMES' and item.arg is not None:
            names = code.co_consts[item.arg]
            item = item._replace(argval=names, argrepr=repr(names))
        yield item


def explain_graph(code, graph):
    by_offset = {item.offset: item for item in resolved_instructions(code)}
    blocks = graph['blocks']
    if not blocks:
        return {}
    unknown = "a value carried into this block"
    incoming = {blocks[0]['id']: []}
    exceptions = getattr(dis.Bytecode(code), 'exception_entries', ())
    for _ in range(32):
        changed = False
        for block in blocks:
            node = block['id']
            if node not in incoming:
                continue
            instructions = [by_offset[i['offset']] for i in block['instructions']]
            _, outgoing = explain_block(instructions, incoming[node], True)
            last = instructions[-1]
            for edge in graph['edges']:
                if edge['source'] != node:
                    continue
                state = list(outgoing)
                if edge['kind'] == 'exception':
                    entries = [entry for entry in exceptions if entry.target == edge['target'] and any(entry.start <= i.offset < entry.end for i in instructions)]
                    depth = min((entry.depth for entry in entries), default=0)
                    state = state[:depth] + [unknown] * max(0, depth-len(state))
                    if any(entry.lasti for entry in entries):
                        state.append('the saved instruction offset')
                    state.append('the raised exception')
                elif last.opname == 'FOR_ITER':
                    if edge['kind'] == 'branch':
                        state = state[:-1]
                    else:
                        state.append('the next loop item')
                elif 'OR_POP' in last.opname:
                    state = []
                state = state[-64:]
                previous = incoming.get(edge['target'])
                if previous is None:
                    merged = state
                elif len(previous) != len(state):
                    merged = [unknown] * max(len(previous),len(state))
                else:
                    merged = [a if a == b else unknown for a,b in zip(previous,state)]
                if merged != previous:
                    incoming[edge['target']] = merged
                    changed = True
        if not changed:
            break
    else:
        incoming = {node:[unknown]*len(values) for node,values in incoming.items()}
    return {block['id']:explain_block([by_offset[i['offset']] for i in block['instructions']],incoming.get(block['id'],[])) for block in blocks}


def annotate_graph(code, graph):
    explanations = explain_graph(code,graph)
    by_id = {block['id']:block for block in graph['blocks']}
    raw = {i.offset:i for i in resolved_instructions(code)}
    for block in graph['blocks']:
        block['explanation'] = explanations[block['id']]
        names = [i['opname'] for i in block['instructions']]
        title = 'Code'
        if names == ['NOP']:
            title = 'No operation'
        elif 'CHECK_EXC_MATCH' in names:
            index = names.index('CHECK_EXC_MATCH')
            previous = raw[block['instructions'][index-1]['offset']] if index else None
            exception_type = str(previous.argval) if previous and previous.opname in {'LOAD_GLOBAL','LOAD_NAME','LOAD_FAST','LOAD_DEREF'} else None
            title = 'except ' + exception_type if exception_type else 'except type check'
            alias = None
            for edge in graph['edges']:
                if edge['source']==block['id'] and edge['kind']=='fallthrough':
                    successor=by_id[edge['target']]
                    first=successor['instructions'][0]
                    if first['opname'] in {'STORE_FAST','STORE_NAME','STORE_DEREF'}:
                        alias=str(raw[first['offset']].argval)
                    if exception_type:
                        successor['label']='except '+exception_type+(' as '+alias if alias else '')+' | Block '+str(successor['id'])
            if alias:
                title += ' as '+alias
        elif 'RERAISE' in names or 'POP_EXCEPT' in names:
            title = 'Exception cleanup' if 'POP_EXCEPT' in names else 'Re-raise exception'
        elif any(i['opname']=='STORE_NAME' and raw[i['offset']].argval=='__qualname__' for i in block['instructions']):
            title = 'Class '+code.co_name+' defaults'
        elif 'PUSH_EXC_INFO' in names:
            title = 'Exception handling'
        elif 'FOR_ITER' in names:
            title = 'For loop'
        elif any('JUMP' in name and 'IF' in name for name in names):
            title = 'If condition'
        elif any(name.startswith('RETURN') for name in names):
            title = 'Return'
        block.setdefault('label',title+' | Block '+str(block['id']))
    for edge in graph['edges']:
        block=by_id[edge['source']]
        names=[i['opname'] for i in block['instructions']]
        last=names[-1]
        kind=edge['kind']
        if kind=='exception':
            meaning='An exception transfers control to this handler, which can implement except, finally or cleanup.'
        elif last=='FOR_ITER':
            meaning='No loop items remain, so execution exits the loop.' if kind=='branch' else 'Another loop item is available, so the loop body runs.'
        elif 'CHECK_EXC_MATCH' in names:
            matches=('FALSE' in last)==(kind=='fallthrough')
            meaning='The exception matches this handler, so its body runs.' if matches else 'The exception does not match, so execution skips this handler.'
        elif kind=='branch':
            condition=next((line for line in reversed(block['explanation']) if line.startswith('If ')),'')
            meaning='The conditional jump is taken. '+condition
        elif kind=='jump':
            meaning='Execution jumps directly to this destination. A backward jump can repeat a loop.'
        elif kind=='resume':
            meaning='Execution resumes here when the generator is continued.'
        else:
            meaning='The conditional jump is not taken, so execution continues here.' if 'JUMP' in last else 'Normal execution continues to the next block.'
        edge['explanation']=f"Block {edge['source']} -> Block {edge['target']}. {meaning}"
