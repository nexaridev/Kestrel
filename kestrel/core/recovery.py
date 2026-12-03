"""Kestrel's bounded, static bytecode-to-AST recovery engine.

Only locally compatible code objects are accepted. Recovered scopes are checked
against their original instructions before being presented as recovered source.
"""
from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field
import dis
import inspect
import types


class Unsupported(ValueError):
    pass


@dataclass
class Function:
    code: types.CodeType
    defaults: list = field(default_factory=list)
    kwdefaults: dict = field(default_factory=dict)
    annotations: dict = field(default_factory=dict)
    decorators: list = field(default_factory=list)


@dataclass
class Imported:
    module: str
    names: object
    level: int
    member: str | None = None
    statement: object = None


@dataclass
class Iterator:
    value: ast.expr


@dataclass
class Inplace:
    left: ast.expr
    op: ast.operator
    right: ast.expr


@dataclass
class Unpack:
    value: object
    count: int
    targets: list = field(default_factory=list)


@dataclass
class Slot:
    group: Unpack
    index: int


BUILD_CLASS = object()
SKIP = {'RESUME', 'CACHE', 'EXTENDED_ARG', 'NOP', 'COPY_FREE_VARS', 'MAKE_CELL', 'PRECALL', 'PUSH_NULL', 'END_FOR'}
LOADS = {'LOAD_FAST', 'LOAD_FAST_CHECK', 'LOAD_NAME', 'LOAD_GLOBAL', 'LOAD_DEREF', 'LOAD_CLASSDEREF', 'LOAD_CLOSURE'}
STORES = {'STORE_FAST', 'STORE_NAME', 'STORE_GLOBAL', 'STORE_DEREF'}
BINOPS = {'+': ast.Add, '-': ast.Sub, '*': ast.Mult, '/': ast.Div, '//': ast.FloorDiv,
          '%': ast.Mod, '**': ast.Pow, '<<': ast.LShift, '>>': ast.RShift, '|': ast.BitOr,
          '&': ast.BitAnd, '^': ast.BitXor, '@': ast.MatMult}
COMPARE = {'<': ast.Lt, '<=': ast.LtE, '==': ast.Eq, '!=': ast.NotEq, '>': ast.Gt, '>=': ast.GtE}


def expr(value):
    if not isinstance(value, ast.expr):
        raise Unsupported('Expected a source expression; stack contains an interpreter-only value.')
    return value


def elements(value):
    if isinstance(value, (ast.Tuple, ast.List)):
        return value.elts
    if isinstance(value, ast.Constant) and isinstance(value.value, tuple):
        return [ast.Constant(item) for item in value.value]
    raise Unsupported('Nonliteral function metadata or unpacking.')


def literal(value):
    if not isinstance(value, ast.Constant):
        raise Unsupported('Expected a constant in compiler metadata.')
    return value.value


def target(value):
    value = copy.deepcopy(expr(value))
    if not isinstance(value, (ast.Name, ast.Attribute, ast.Subscript, ast.Tuple, ast.List, ast.Starred)):
        raise Unsupported('Invalid assignment target.')
    value.ctx = ast.Store()
    if isinstance(value, (ast.Tuple, ast.List)):
        value.elts = [target(item) for item in value.elts]
    return value


def arguments(function):
    code = function.code
    args = [ast.arg(arg=name, annotation=function.annotations.get(name)) for name in code.co_varnames[:code.co_argcount]]
    keyword = [ast.arg(arg=name, annotation=function.annotations.get(name)) for name in code.co_varnames[code.co_argcount:code.co_argcount + code.co_kwonlyargcount]]
    position = code.co_argcount + code.co_kwonlyargcount
    vararg = None
    kwarg = None
    if code.co_flags & inspect.CO_VARARGS:
        name = code.co_varnames[position]
        vararg = ast.arg(arg=name, annotation=function.annotations.get(name))
        position += 1
    if code.co_flags & inspect.CO_VARKEYWORDS:
        name = code.co_varnames[position]
        kwarg = ast.arg(arg=name, annotation=function.annotations.get(name))
    return ast.arguments(posonlyargs=args[:code.co_posonlyargcount], args=args[code.co_posonlyargcount:],
        vararg=vararg, kwonlyargs=keyword, kw_defaults=[function.kwdefaults.get(a.arg) for a in keyword],
        kwarg=kwarg, defaults=function.defaults)


class Engine:
    def __init__(self):
        self.problems = {}
        self.nodes = {}
        self.originals = {}
        self.count = 0

    def function(self, function):
        code = function.code
        body = self.scope(code, 'function')
        node = ast.AsyncFunctionDef if code.co_flags & (inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR) else ast.FunctionDef
        return node(name=code.co_name, args=arguments(function), body=body,
            decorator_list=function.decorators, returns=function.annotations.get('return'), type_comment=None)

    def scope(self, code, kind):
        self.count += 1
        if self.count > 500:
            raise Unsupported('The 500-scope recovery limit was reached.')
        name = getattr(code, 'co_qualname', code.co_name)
        self.originals[name] = code
        try:
            if code.co_flags & (inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR | inspect.CO_GENERATOR):
                raise Unsupported('Generator/async function recovery is not supported yet.')
            body, stack = Scope(self, code, kind).region(0, len(list(dis.get_instructions(code))))
            if stack:
                raise Unsupported('Unresolved values remain at the end of this scope.')
        except Unsupported as exc:
            self.problems[name] = str(exc)
            body = [ast.Raise(exc=ast.Call(func=ast.Name(id='NotImplementedError', ctx=ast.Load()),
                args=[ast.Constant(f'Kestrel could not recover {name}: {exc}')], keywords=[]), cause=None)]
            # Keep nested code discoverable even when the containing instruction
            # sequence is unsupported. These definitions are explicitly partial.
            for child in code.co_consts:
                if isinstance(child, types.CodeType) and child.co_name.isidentifier() and child.co_flags & inspect.CO_NEWLOCALS:
                    try:
                        body.append(self.function(Function(child)))
                    except Unsupported:
                        pass
        if kind == 'function' and code.co_consts and isinstance(code.co_consts[0], str):
            body.insert(0, ast.Expr(value=ast.Constant(code.co_consts[0])))
        body = body or [ast.Pass()]
        self.nodes[name] = body
        return body


class Scope:
    def __init__(self, engine, code, kind):
        self.engine, self.code, self.kind = engine, code, kind
        self.ops = list(dis.get_instructions(code))
        if len(self.ops) > 30000:
            raise Unsupported('The 30,000-instruction scope limit was reached.')
        self.offsets = {item.offset: i for i, item in enumerate(self.ops)}
        self.offsets[len(code.co_code)] = len(self.ops)
        self.exception_entries = list(getattr(dis.Bytecode(code), 'exception_entries', ()))
        self.steps = 0

    def at(self, offset):
        if offset not in self.offsets:
            raise Unsupported(f'Invalid branch target {offset}.')
        index = self.offsets[offset]
        while index < len(self.ops) and self.ops[index].opname == 'EXTENDED_ARG':
            index += 1
        return index

    def store(self, body, destination, value):
        if isinstance(value, Slot):
            group = value.group
            group.targets[value.index] = destination
            if all(t is not None for t in group.targets):
                self.store(body, ast.Tuple(elts=group.targets, ctx=ast.Store()), group.value)
        elif isinstance(value, Function):
            if not isinstance(destination, ast.Name) or destination.id != value.code.co_name:
                raise Unsupported('Function aliases/lambda bindings require further recovery.')
            body.append(self.engine.function(value))
        elif isinstance(value, ast.ClassDef):
            if not isinstance(destination, ast.Name) or destination.id != value.name:
                raise Unsupported('Computed class binding.')
            body.append(value)
        elif isinstance(value, Imported):
            if not isinstance(destination, ast.Name):
                raise Unsupported('Computed import binding.')
            if value.names is not None:
                alias = ast.alias(name=value.member, asname=destination.id if destination.id != value.member else None)
                if value.statement is None:
                    value.statement = ast.ImportFrom(module=value.module or None, names=[], level=value.level)
                    body.append(value.statement)
                value.statement.names.append(alias)
            else:
                root = value.module.split('.')[0]
                body.append(ast.Import(names=[ast.alias(name=value.module, asname=destination.id if destination.id != root else None)]))
        elif isinstance(value, Inplace):
            if ast.dump(value.left) != ast.dump(copy_with_load(destination)):
                raise Unsupported('In-place assignment target does not match its input.')
            body.append(ast.AugAssign(target=destination, op=value.op, value=value.right))
        elif isinstance(destination, ast.Name) and self.kind == 'class' and destination.id in ('__module__', '__qualname__', '__classcell__'):
            pass
        elif isinstance(destination, ast.Name) and destination.id == '__doc__' and isinstance(value, ast.Constant) and isinstance(value.value, str):
            body.append(ast.Expr(value=value))
        else:
            body.append(ast.Assign(targets=[destination], value=expr(value)))

    def loop_target(self, index):
        item = self.ops[index]
        if item.opname in STORES:
            return ast.Name(id=item.argval, ctx=ast.Store()), index + 1
        if item.opname == 'UNPACK_SEQUENCE':
            targets = []
            index += 1
            for _ in range(item.arg):
                child, index = self.loop_target(index)
                targets.append(child)
            return ast.Tuple(elts=targets, ctx=ast.Store()), index
        raise Unsupported('Unsupported loop assignment target.')

    def raising_guard(self, index, condition, stack, end, ignored):
        """Recover a bounded decision tree with one common raise and one join.

        This also handles compiler-duplicated raises and the stack cleanup used
        by chained comparisons. Candidate predicates still require round-trip
        verification along with the containing scope.
        """
        jumps = {'JUMP_FORWARD', 'JUMP_BACKWARD'}
        candidates = sorted({self.at(i.argval) for i in self.ops[index:min(end, index + 180)]
            if i.opname.startswith('POP_JUMP') or i.opname == 'JUMP_FORWARD'})
        def negate(value):
            return value.operand if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not) else ast.UnaryOp(op=ast.Not(), operand=value)
        def conjunction(left, right):
            values = left.values[:] if isinstance(left, ast.BoolOp) and isinstance(left.op, ast.And) else [left]
            values.extend(right.values if isinstance(right, ast.BoolOp) and isinstance(right.op, ast.And) else [right])
            merged = []
            for value in values:
                previous = merged[-1] if merged else None
                if isinstance(previous, ast.Compare) and isinstance(value, ast.Compare) and ast.dump(previous.comparators[-1]) == ast.dump(value.left):
                    merged[-1] = ast.Compare(left=previous.left, ops=previous.ops + value.ops, comparators=previous.comparators + value.comparators)
                else:
                    merged.append(value)
            return merged[0] if len(merged) == 1 else ast.BoolOp(op=ast.And(), values=merged)
        def combine(test, yes, no):
            if yes is True and no is False: return test
            if yes is False and no is True: return negate(test)
            if no is False: return conjunction(test, yes) if yes is not False else False
            if yes is False: return conjunction(negate(test), no)
            if yes is True: return ast.BoolOp(op=ast.Or(), values=[test, no]) if no is not True else True
            if no is True: return ast.BoolOp(op=ast.Or(), values=[negate(test), yes])
            return ast.IfExp(test=test, body=yes, orelse=no)
        for join in candidates[:32]:
            if join <= index or join > end:
                continue
            raised = []
            exits = []
            budget = [60]
            targets = {self.at(i.argval) for i in self.ops[index:join] if i.opname.startswith('POP_JUMP')}
            def branch(at, value, values):
                instruction = self.ops[at]
                taken = self.at(instruction.argval)
                yes, no = (taken, at + 1) if 'TRUE' in instruction.opname else (at + 1, taken)
                if 'NONE' in instruction.opname:
                    value = ast.Compare(left=value, ops=[ast.IsNot() if 'NOT_NONE' in instruction.opname else ast.Is()], comparators=[ast.Constant(None)])
                    yes, no = taken, at + 1
                return combine(value, visit(yes, list(values)), visit(no, list(values)))
            def visit(at, values):
                budget[0] -= 1
                if budget[0] < 0 or at > join:
                    raise Unsupported('Guard decision tree exceeds its boundary.')
                if at == join:
                    exits.append(values)
                    return True
                if at in targets and self.ops[at].opname == 'POP_TOP' and values:
                    values.pop()  # Chained-comparison cleanup, not a call.
                    at += 1
                stop = next((n for n in range(at, join) if self.ops[n].opname.startswith('POP_JUMP') or self.ops[n].opname in jumps or self.ops[n].opname == 'RAISE_VARARGS'), join)
                statements, values = self.region(at, stop, values, ignored_exceptions=ignored)
                if statements:
                    raise Unsupported('Guard path contains non-expression statements.')
                if stop == join:
                    exits.append(values)
                    return True
                instruction = self.ops[stop]
                if instruction.opname == 'RAISE_VARARGS':
                    statements, remaining = self.region(stop, stop + 1, values, ignored_exceptions=ignored)
                    if remaining or len(statements) != 1 or not isinstance(statements[0], ast.Raise):
                        raise Unsupported('Guard raise has an unbalanced stack.')
                    raised.append(statements[0])
                    return False
                if instruction.opname in jumps:
                    destination = self.at(instruction.argval)
                    if destination <= stop:
                        raise Unsupported('Loop in guard decision tree.')
                    return visit(destination, values)
                if not values:
                    raise Unsupported('Missing guard condition.')
                return branch(stop, expr(values.pop()), values)
            try:
                success = branch(index, condition, stack)
                if not isinstance(success, ast.expr) or not raised or not exits:
                    continue
                if any(ast.dump(r) != ast.dump(raised[0]) for r in raised):
                    continue
                def state(values):
                    return [ast.dump(v) if isinstance(v, ast.AST) else repr(v) for v in values]
                if any(state(v) != state(exits[0]) for v in exits):
                    continue
            except Unsupported:
                continue
            return ast.If(test=negate(success), body=[raised[0]], orelse=[]), join, exits[0]
        return None

    def region(self, start, end, initial=(), loop=None, ignored_exceptions=frozenset()):
        stack = list(initial)
        body = []
        keywords = ()
        expression_start = start
        i = start
        def pop():
            if not stack:
                raise Unsupported('Symbolic stack underflow.')
            return stack.pop()
        def take(count):
            if count > len(stack):
                raise Unsupported('Symbolic stack underflow.')
            return [pop() for _ in range(count)][::-1]
        while i < end:
            self.steps += 1
            if self.steps > 100000:
                raise Unsupported('Recovery traversal limit was reached.')
            item = self.ops[i]
            op, arg = item.opname, item.argval
            previous_size = len(body)
            protected = next((e for e in self.exception_entries if e.start == item.offset and e.depth == 0 and e.start not in ignored_exceptions), None)
            if protected:
                statements, i = self.try_except(protected, end, loop, ignored_exceptions)
                if stack:
                    raise Unsupported('Try statement begins with a nonempty expression stack.')
                body.append(statements)
                expression_start = i
                continue
            if op in SKIP:
                pass
            elif op in LOADS:
                stack.append(ast.Name(id=arg, ctx=ast.Load()))
            elif op == 'LOAD_CONST':
                stack.append(arg if isinstance(arg, types.CodeType) else ast.Constant(arg))
            elif op == 'LOAD_BUILD_CLASS':
                stack.append(BUILD_CLASS)
            elif op in STORES:
                self.store(body, ast.Name(id=arg, ctx=ast.Store()), pop())
            elif op == 'STORE_ATTR':
                owner, value = expr(pop()), pop()
                self.store(body, ast.Attribute(value=owner, attr=arg, ctx=ast.Store()), value)
            elif op == 'STORE_SUBSCR':
                key, owner, value = expr(pop()), expr(pop()), pop()
                if isinstance(owner, ast.Name) and owner.id == '__annotations__' and isinstance(key, ast.Constant) and isinstance(key.value, str):
                    name = key.value
                    assigned = None
                    if body and isinstance(body[-1], ast.Assign) and len(body[-1].targets) == 1 and isinstance(body[-1].targets[0], ast.Name) and body[-1].targets[0].id == name:
                        assigned = body.pop().value
                    body.append(ast.AnnAssign(target=ast.Name(id=name, ctx=ast.Store()), annotation=expr(value), value=assigned, simple=1))
                else:
                    self.store(body, ast.Subscript(value=owner, slice=key, ctx=ast.Store()), value)
            elif op == 'SETUP_ANNOTATIONS':
                pass
            elif op in ('DELETE_FAST', 'DELETE_NAME', 'DELETE_GLOBAL', 'DELETE_DEREF'):
                body.append(ast.Delete(targets=[ast.Name(id=arg, ctx=ast.Del())]))
            elif op in ('LOAD_ATTR', 'LOAD_METHOD'):
                stack.append(ast.Attribute(value=expr(pop()), attr=arg, ctx=ast.Load()))
            elif op == 'LOAD_SUPER_ATTR':
                instance, cls, function = expr(pop()), expr(pop()), expr(pop())
                args = [cls, instance] if item.arg & 2 else []
                stack.append(ast.Attribute(value=ast.Call(func=function, args=args, keywords=[]), attr=arg, ctx=ast.Load()))
            elif op == 'BINARY_SUBSCR':
                key, owner = expr(pop()), expr(pop())
                stack.append(ast.Subscript(value=owner, slice=key, ctx=ast.Load()))
            elif op == 'BINARY_SLICE':
                upper, lower, owner = expr(pop()), expr(pop()), expr(pop())
                stack.append(ast.Subscript(value=owner, slice=ast.Slice(lower=lower, upper=upper), ctx=ast.Load()))
            elif op == 'BUILD_SLICE':
                values = [expr(v) for v in take(item.arg)]
                stack.append(ast.Slice(lower=values[0], upper=values[1], step=values[2] if len(values) == 3 else None))
            elif op == 'BINARY_OP' or op.startswith('BINARY_') and op[7:] in {'ADD', 'SUBTRACT', 'MULTIPLY', 'TRUE_DIVIDE', 'FLOOR_DIVIDE', 'MODULO', 'POWER'}:
                symbol = item.argrepr if op == 'BINARY_OP' else {'ADD': '+', 'SUBTRACT': '-', 'MULTIPLY': '*', 'TRUE_DIVIDE': '/', 'FLOOR_DIVIDE': '//', 'MODULO': '%', 'POWER': '**'}[op[7:]]
                inplace = symbol.endswith('=')
                symbol = symbol.rstrip('=')
                if symbol not in BINOPS:
                    raise Unsupported(f'Unsupported arithmetic operator {symbol}.')
                right, left = expr(pop()), expr(pop())
                stack.append(Inplace(left, BINOPS[symbol](), right) if inplace else ast.BinOp(left=left, op=BINOPS[symbol](), right=right))
            elif op in ('UNARY_NEGATIVE', 'UNARY_POSITIVE', 'UNARY_NOT', 'UNARY_INVERT'):
                stack.append(ast.UnaryOp(op={'UNARY_NEGATIVE': ast.USub, 'UNARY_POSITIVE': ast.UAdd, 'UNARY_NOT': ast.Not, 'UNARY_INVERT': ast.Invert}[op](), operand=expr(pop())))
            elif op in ('COMPARE_OP', 'IS_OP', 'CONTAINS_OP'):
                right, left = expr(pop()), expr(pop())
                comparison = COMPARE[item.argrepr]() if op == 'COMPARE_OP' else (ast.IsNot() if arg else ast.Is()) if op == 'IS_OP' else ast.NotIn() if arg else ast.In()
                stack.append(ast.Compare(left=left, ops=[comparison], comparators=[right]))
            elif op in ('BUILD_TUPLE', 'BUILD_LIST', 'BUILD_SET'):
                values = [expr(v) for v in take(item.arg)]
                stack.append(ast.Set(elts=values) if op == 'BUILD_SET' else (ast.Tuple if op == 'BUILD_TUPLE' else ast.List)(elts=values, ctx=ast.Load()))
            elif op in ('BUILD_MAP', 'BUILD_CONST_KEY_MAP'):
                if op == 'BUILD_CONST_KEY_MAP':
                    keys = elements(pop())
                    values = [expr(v) for v in take(item.arg)]
                else:
                    pairs = [expr(v) for v in take(item.arg * 2)]
                    keys, values = pairs[::2], pairs[1::2]
                stack.append(ast.Dict(keys=keys, values=values))
            elif op in ('LIST_EXTEND', 'SET_UPDATE'):
                value = expr(pop())
                collection = stack[-item.arg] if len(stack) >= item.arg else None
                expected = ast.List if op == 'LIST_EXTEND' else ast.Set
                if not isinstance(collection, expected):
                    raise Unsupported('Collection update target is not a literal under construction.')
                if isinstance(value, ast.Constant) and isinstance(value.value, (tuple, frozenset)):
                    collection.elts.extend(ast.Constant(v) for v in value.value)
                elif isinstance(value, (ast.List, ast.Tuple, ast.Set)):
                    collection.elts.extend(value.elts)
                else:
                    collection.elts.append(ast.Starred(value=value, ctx=ast.Load()))
            elif op == 'UNPACK_SEQUENCE':
                group = Unpack(pop(), item.arg, [None] * item.arg)
                stack.extend(Slot(group, n) for n in reversed(range(item.arg)))
            elif op == 'COPY':
                if item.arg > len(stack):
                    raise Unsupported('COPY reaches outside the expression stack.')
                stack.append(stack[-item.arg])
            elif op == 'SWAP':
                if item.arg > len(stack):
                    raise Unsupported('SWAP reaches outside the expression stack.')
                stack[-1], stack[-item.arg] = stack[-item.arg], stack[-1]
            elif op == 'IMPORT_NAME':
                names, level = literal(pop()), literal(pop())
                stack.append(Imported(arg, names, level))
            elif op == 'IMPORT_FROM':
                imported = stack[-1]
                if not isinstance(imported, Imported):
                    raise Unsupported('Import source is unknown.')
                imported.member = arg
                stack.append(imported)
            elif op == 'IMPORT_STAR':
                imported = pop()
                if not isinstance(imported, Imported):
                    raise Unsupported('Import source is unknown.')
                body.append(ast.ImportFrom(module=imported.module or None, names=[ast.alias(name='*')], level=imported.level))
            elif op == 'KW_NAMES':
                keywords = self.code.co_consts[item.arg]
            elif op == 'MAKE_FUNCTION':
                code = pop()
                if not isinstance(code, types.CodeType):
                    raise Unsupported('Missing function code object.')
                if item.arg & 8:
                    pop()  # Closure cells are recreated by the compiler.
                annotations = elements(pop()) if item.arg & 4 else []
                kwdefaults = pop() if item.arg & 2 else ast.Dict(keys=[], values=[])
                defaults = elements(pop()) if item.arg & 1 else []
                function = Function(code, defaults, {literal(k): v for k, v in zip(kwdefaults.keys, kwdefaults.values)},
                    {literal(annotations[n]): expr(annotations[n + 1]) for n in range(0, len(annotations), 2)})
                if code.co_name == '<lambda>':
                    recovered = self.engine.scope(code, 'function')
                    if len(recovered) != 1 or not isinstance(recovered[0], ast.Return):
                        raise Unsupported('Lambda body could not be recovered as one expression.')
                    stack.append(ast.Lambda(args=arguments(function), body=recovered[0].value))
                else:
                    stack.append(function)
            elif op in ('CALL', 'CALL_FUNCTION', 'CALL_METHOD', 'CALL_FUNCTION_KW', 'CALL_FUNCTION_EX'):
                if op == 'CALL_FUNCTION_EX':
                    named = expr(pop()) if item.arg & 1 else None
                    positional, function = expr(pop()), expr(pop())
                    stack.append(ast.Call(func=function, args=[ast.Starred(value=positional, ctx=ast.Load())], keywords=[ast.keyword(arg=None, value=named)] if named else []))
                else:
                    if op == 'CALL_FUNCTION_KW':
                        keywords = literal(pop())
                    values = take(item.arg)
                    function = pop()
                    if isinstance(function, (Function, ast.ClassDef)) and item.arg == 0 and stack:
                        decorator = expr(pop())
                        if isinstance(function, Function):
                            function.decorators.insert(0, decorator)
                        else:
                            function.decorator_list.insert(0, decorator)
                        stack.append(function)
                    elif function is BUILD_CLASS:
                        if len(values) < 2 or not isinstance(values[0], Function):
                            raise Unsupported('Unsupported class construction.')
                        cls, name, *bases = values
                        count = len(keywords)
                        stack.append(ast.ClassDef(name=literal(name), bases=[expr(b) for b in (bases[:-count] if count else bases)],
                            keywords=[ast.keyword(arg=k, value=expr(v)) for k, v in zip(keywords, bases[-count:])] if count else [],
                            body=self.engine.scope(cls.code, 'class'), decorator_list=[]))
                    else:
                        count = len(keywords)
                        positional = values[:-count] if count else values
                        stack.append(ast.Call(func=expr(function), args=[expr(v) for v in positional],
                            keywords=[ast.keyword(arg=k, value=expr(v)) for k, v in zip(keywords, values[-count:])] if count else []))
                    keywords = ()
            elif op == 'POP_TOP':
                value = pop()
                if not isinstance(value, Imported):
                    body.append(ast.Expr(value=expr(value)))
            elif op in ('RETURN_VALUE', 'RETURN_CONST'):
                value = ast.Constant(arg) if op == 'RETURN_CONST' else expr(pop())
                if self.kind == 'function':
                    if not (isinstance(value, ast.Constant) and value.value is None and i == len(self.ops) - 1):
                        body.append(ast.Return(value=value))
                elif self.kind == 'class' and isinstance(value, ast.Name) and value.id == '__class__':
                    pass
                elif not isinstance(value, ast.Constant) or value.value is not None:
                    raise Unsupported('Non-None module/class return.')
                return body, stack
            elif op == 'GET_ITER':
                stack.append(Iterator(expr(pop())))
            elif op == 'BEFORE_WITH':
                context = expr(pop())
                binding = self.ops[i + 1]
                optional = None
                if binding.opname in STORES:
                    optional = ast.Name(id=binding.argval, ctx=ast.Store())
                elif binding.opname != 'POP_TOP':
                    raise Unsupported('Unsupported context-manager binding.')
                protected_with = next((e for e in self.exception_entries if e.start == binding.offset and e.depth == 1), None)
                if protected_with is None:
                    raise Unsupported('Context manager has no supported exception boundary.')
                finish = self.at(protected_with.end)
                handler = self.at(protected_with.target)
                cleanup = self.ops[finish:finish + 5]
                if ([op.opname for op in cleanup] != ['LOAD_CONST', 'LOAD_CONST', 'LOAD_CONST', 'CALL', 'POP_TOP']
                        or any(op.argval is not None for op in cleanup[:3]) or cleanup[3].arg != 2
                        or handler + 1 >= len(self.ops) or self.ops[handler + 1].opname != 'WITH_EXCEPT_START'):
                    raise Unsupported('Unsupported context-manager cleanup shape.')
                statements, outgoing = self.region(i + 2, finish, ignored_exceptions=ignored_exceptions | {protected_with.start})
                if outgoing:
                    raise Unsupported('Context-manager body leaves unresolved values.')
                body.append(ast.With(items=[ast.withitem(context_expr=context, optional_vars=optional)], body=statements or [ast.Pass()]))
                after = finish + 5
                if self.ops[after].opname == 'JUMP_FORWARD':
                    i = self.at(self.ops[after].argval)
                elif self.ops[after].opname in ('RETURN_CONST', 'RETURN_VALUE'):
                    if self.ops[after].opname != 'RETURN_CONST':
                        raise Unsupported('Unsupported return from context manager.')
                    if self.kind == 'function':
                        body.append(ast.Return(value=ast.Constant(self.ops[after].argval)))
                    return body, stack
                else:
                    raise Unsupported('Unsupported continuation after context manager.')
                expression_start = i
                continue
            elif op == 'FOR_ITER':
                iterator = pop()
                if not isinstance(iterator, Iterator):
                    raise Unsupported('Unknown loop iterator.')
                finish = self.at(arg)
                tail = finish - 1
                if self.ops[tail].opname != 'JUMP_BACKWARD' or self.at(self.ops[tail].argval) != i:
                    raise Unsupported('Unsupported for-loop exit shape.')
                destination, body_start = self.loop_target(i + 1)
                statements, outgoing = self.region(body_start, tail, loop=(i, finish), ignored_exceptions=ignored_exceptions)
                if outgoing:
                    raise Unsupported('Unbalanced for-loop body.')
                body.append(ast.For(target=destination, iter=iterator.value, body=statements or [ast.Pass()], orelse=[]))
                i = finish
                expression_start = i
                continue
            elif op in ('JUMP_IF_FALSE_OR_POP', 'JUMP_IF_TRUE_OR_POP'):
                left = expr(pop())
                finish = self.at(arg)
                statements, outgoing = self.region(i + 1, finish, stack, loop, ignored_exceptions)
                if statements or len(outgoing) != len(stack) + 1:
                    raise Unsupported('Unsupported short-circuit expression.')
                stack.append(ast.BoolOp(op=ast.And() if 'FALSE' in op else ast.Or(), values=[left, expr(outgoing[-1])]))
                i = finish
                continue
            elif op.startswith('POP_JUMP'):
                condition = expr(pop())
                finish = self.at(arg)
                if finish <= i:
                    raise Unsupported('Unstructured backward conditional jump.')
                if stack and isinstance(stack[-1], ast.expr) and ast.dump(stack[-1]) == ast.dump(condition) and i > 0 and self.ops[i - 1].opname == 'COPY' and self.ops[i - 1].arg == 1 and i + 1 < finish and self.ops[i + 1].opname == 'POP_TOP' and ('TRUE' in op or 'FALSE' in op):
                    left = expr(pop())
                    statements, outgoing = self.region(i + 2, finish, stack, loop, ignored_exceptions)
                    if statements or len(outgoing) != len(stack) + 1:
                        raise Unsupported('Short-circuit branch does not produce one value.')
                    stack.append(ast.BoolOp(op=ast.Or() if 'TRUE' in op else ast.And(), values=[left, expr(outgoing[-1])]))
                    i = finish
                    continue
                guard = self.raising_guard(i, condition, stack, end, ignored_exceptions)
                if guard:
                    statement, i, stack = guard
                    body.append(statement)
                    expression_start = i
                    continue
                if 'NOT_NONE' in op or 'NONE' in op:
                    condition = ast.Compare(left=condition, ops=[ast.Is() if 'NOT_NONE' in op else ast.IsNot()], comparators=[ast.Constant(None)])
                elif 'TRUE' in op:
                    condition = ast.UnaryOp(op=ast.Not(), operand=condition)
                tail = self.ops[finish - 1]
                repeated_condition = finish - 1
                backward = tail.opname.startswith('POP_JUMP') and self.at(tail.argval) == i + 1
                if tail.opname == 'JUMP_BACKWARD' and self.at(tail.argval) == i + 1 and finish >= 2:
                    check = self.ops[finish - 2]
                    backward = check.opname.startswith('POP_JUMP') and self.at(check.argval) == finish
                    repeated_condition = finish - 2
                if backward:
                    test_ops = [v for v in self.ops[expression_start:i] if v.opname not in SKIP]
                    test_start = repeated_condition - len(test_ops)
                    def signature(ops):
                        return [(v.opname, v.argval) for v in ops if v.opname not in SKIP]
                    if signature(test_ops) != signature(self.ops[test_start:repeated_condition]):
                        raise Unsupported('While-loop tests differ between entry and back edge.')
                    statements, outgoing = self.region(i + 1, test_start, loop=(expression_start, finish), ignored_exceptions=ignored_exceptions)
                    if outgoing or stack:
                        raise Unsupported('Unbalanced while-loop stack.')
                    body.append(ast.While(test=condition, body=statements or [ast.Pass()], orelse=[]))
                    i = finish
                    expression_start = i
                    continue
                otherwise = finish
                body_end = finish
                has_else = tail.opname == 'JUMP_FORWARD' and self.at(tail.argval) > finish
                if has_else:
                    otherwise = self.at(tail.argval)
                    body_end -= 1
                elif tail.opname in ('RETURN_VALUE','RETURN_CONST') and finish < end:
                    # CPython duplicates terminal returns across if/elif/else
                    # arms. There is no JUMP_FORWARD over the false arm when
                    # the true arm already exits. Keep that arm conditional.
                    has_else = True
                    otherwise = end
                first, first_stack = self.region(i + 1, body_end, stack, loop, ignored_exceptions)
                second, second_stack = self.region(finish, otherwise, stack, loop, ignored_exceptions) if has_else else ([], stack)
                if not first and not second and len(first_stack) == len(stack) + 1 and len(second_stack) == len(stack) + 1:
                    stack.append(ast.IfExp(test=condition, body=expr(first_stack[-1]), orelse=expr(second_stack[-1])))
                elif len(first_stack) == len(stack) and len(second_stack) == len(stack):
                    body.append(ast.If(test=condition, body=first or [ast.Pass()], orelse=second))
                else:
                    raise Unsupported('Branch expression stacks cannot be merged.')
                i = otherwise
                expression_start = i
                continue
            elif op in ('JUMP_FORWARD', 'JUMP_BACKWARD', 'JUMP_ABSOLUTE', 'JUMP_BACKWARD_NO_INTERRUPT'):
                jump = self.at(arg)
                if loop and jump == loop[0]:
                    body.append(ast.Continue())
                elif loop and jump == loop[1]:
                    body.append(ast.Break())
                else:
                    raise Unsupported(f'Unstructured jump to offset {arg}.')
            elif op == 'RAISE_VARARGS':
                cause = expr(pop()) if item.arg == 2 else None
                exception = expr(pop()) if item.arg else None
                body.append(ast.Raise(exc=exception, cause=cause))
            elif op == 'FORMAT_VALUE':
                spec = expr(pop()) if item.arg & 4 else None
                if isinstance(spec, ast.Constant) and isinstance(spec.value, str):
                    spec = ast.JoinedStr(values=[spec])
                stack.append(ast.FormattedValue(value=expr(pop()), conversion={0: -1, 1: 115, 2: 114, 3: 97}[item.arg & 3], format_spec=spec))
            elif op == 'BUILD_STRING':
                stack.append(ast.JoinedStr(values=[expr(v) for v in take(item.arg)]))
            else:
                raise Unsupported(f'{op} at offset {item.offset} is not supported yet.')
            if len(body) != previous_size:
                expression_start = i + 1
            i += 1
        return body, stack

    def try_except(self, entry, region_end, loop, ignored):
        start, end, handler = self.at(entry.start), self.at(entry.end), self.at(entry.target)
        ignored = ignored | {entry.start}
        statements, outgoing = self.region(start, end, loop=loop, ignored_exceptions=ignored)
        if outgoing:
            raise Unsupported('Try body leaves an expression on the stack.')
        # A normal-path forward jump establishes the join after all handlers.
        if end >= len(self.ops):
            raise Unsupported('Exception region extends past its scope.')
        join = self.at(self.ops[end].argval) if self.ops[end].opname == 'JUMP_FORWARD' else end
        if join > region_end or self.ops[handler].opname != 'PUSH_EXC_INFO':
            raise Unsupported('Unsupported exception region boundaries.')
        handlers = []
        index = handler + 1
        cleanup_entry = next((e for e in self.exception_entries if e.start == entry.target and e.depth == 1), None)
        if cleanup_entry is None:
            raise Unsupported('Exception cleanup table could not be resolved.')
        handler_limit = self.at(cleanup_entry.target)
        while index < handler_limit:
            check = next((n for n in range(index, handler_limit) if self.ops[n].opname in ('CHECK_EXC_MATCH', 'RERAISE', 'POP_TOP')), None)
            if check is None or self.ops[check].opname == 'RERAISE':
                break
            exception = None
            next_handler = handler_limit
            if self.ops[check].opname == 'CHECK_EXC_MATCH':
                prefix, values = self.region(index, check, ignored_exceptions=ignored)
                if prefix or len(values) != 1 or not self.ops[check + 1].opname.startswith('POP_JUMP'):
                    raise Unsupported('Unsupported except type test.')
                exception = expr(values[0])
                next_handler = self.at(self.ops[check + 1].argval)
                index = check + 2
            else:
                index = check
            name = None
            if self.ops[index].opname in STORES:
                name = self.ops[index].argval
            elif self.ops[index].opname != 'POP_TOP':
                raise Unsupported('Unsupported exception binding.')
            index += 1
            cleanup = next((n for n in range(index, next_handler) if self.ops[n].opname == 'POP_EXCEPT'), None)
            if cleanup is None:
                raise Unsupported('Except handler has no supported cleanup boundary.')
            body_end = cleanup - 1 if self.ops[cleanup - 1].opname == 'SWAP' and self.ops[cleanup - 1].arg == 2 else cleanup
            recovered, values = self.region(index, body_end, loop=loop, ignored_exceptions=ignored)
            after = cleanup + 1
            if name and after + 2 < len(self.ops) and self.ops[after].opname == 'LOAD_CONST' and self.ops[after].argval is None and self.ops[after + 1].opname in STORES and self.ops[after + 1].argval == name and self.ops[after + 2].opname.startswith('DELETE_'):
                after += 3
            if after < len(self.ops) and self.ops[after].opname in ('RETURN_CONST', 'RETURN_VALUE'):
                instruction = self.ops[after]
                value = ast.Constant(instruction.argval) if instruction.opname == 'RETURN_CONST' else expr(values.pop()) if values else ast.Constant(None)
                recovered.append(ast.Return(value=value))
            if values:
                raise Unsupported('Unresolved values in exception handler.')
            handlers.append(ast.ExceptHandler(type=exception, name=name, body=recovered or [ast.Pass()]))
            index = next_handler
        if not handlers:
            raise Unsupported('No recoverable exception handlers.')
        return ast.Try(body=statements or [ast.Pass()], handlers=handlers, orelse=[], finalbody=[]), join


def copy_with_load(value):
    value = copy.deepcopy(value)
    if hasattr(value, 'ctx'):
        value.ctx = ast.Load()
    return value


@dataclass
class Recovery:
    source: str
    verified: tuple[str, ...]
    problems: dict[str, str]

    @property
    def complete(self):
        return not self.problems


def recover(code):
    if not isinstance(code, types.CodeType) or code.co_name != '<module>':
        raise ValueError('Native recovery requires a compatible module code object.')
    engine = Engine()
    tree = ast.fix_missing_locations(ast.Module(body=engine.scope(code, 'module'), type_ignores=[]))
    # These repairs keep a change only when recompilation matches the original
    # scope, including compiler-optimized tuple assignment order.
    from .decompiler import _repair_reversed_tuple_assignments, _repair_verified_scope_shapes
    _repair_reversed_tuple_assignments(tree, code)
    _repair_verified_scope_shapes(tree, code)
    source = ast.unparse(tree)
    # Check the emitted text, not just the intermediate AST. No target code runs.
    from .decompiler import _code_objects, _normalized_instructions, _normalized_exception_entries
    try:
        candidate = compile(source, '<kestrel-recovery-check>', 'exec', dont_inherit=True)
    except (SyntaxError, ValueError, TypeError) as exc:
        return Recovery('# Kestrel recovery incomplete: generated source could not be validated.\n', (), {'<module>': str(exc)})
    expected, actual = _code_objects(code), _code_objects(candidate)
    verified = []
    for name, originals in expected.items():
        if name in engine.problems:
            continue
        candidates = actual.get(name, [])
        def signature(c):
            return (c.co_argcount, c.co_posonlyargcount, c.co_kwonlyargcount, c.co_flags,
                    c.co_varnames, c.co_freevars, c.co_cellvars,
                    _normalized_instructions(c), _normalized_exception_entries(c))
        if len(originals) == len(candidates) and all(signature(a) == signature(b) for a, b in zip(originals, candidates)):
            verified.append(name)
        else:
            engine.problems[name] = 'Recovered source did not match the original bytecode.'
    # Unverified source is useful to inspect, but must never be described as a
    # successful recovery or enabled for direct build/patch operations.
    header = '# Recovered by Kestrel native bytecode-to-code engine.\n'
    header += f'# Verified scopes: {len(verified)}/{len(expected)}. Target code was not executed.\n'
    if engine.problems:
        header += '# INCOMPLETE: inspect the listed scopes before relying on this source.\n'
        for name, reason in engine.problems.items():
            header += f'# {name}: {reason}\n'
    return Recovery(header + '\n' + source + '\n', tuple(verified), engine.problems)
