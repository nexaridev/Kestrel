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
    starred: int | None = None


@dataclass
class SavedLocal:
    name: str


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
    # FORMAT_VALUE can be the entire f-string, without a BUILD_STRING opcode.
    return ast.JoinedStr(values=[value]) if isinstance(value,ast.FormattedValue) else value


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


def annotation(value, code):
    import __future__
    if code.co_flags & __future__.annotations.compiler_flag and isinstance(value, ast.Constant) and isinstance(value.value, str):
        try:
            return ast.parse(value.value, mode='eval').body
        except SyntaxError as exc:
            raise Unsupported('Stringized annotation is not a valid expression.') from exc
    return expr(value)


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
        operations=list(dis.get_instructions(code))
        globals_=list(dict.fromkeys(i.argval for i in operations if i.opname in ('STORE_GLOBAL','DELETE_GLOBAL')))
        nonlocals=list(dict.fromkeys(i.argval for i in operations if i.opname in ('STORE_DEREF','DELETE_DEREF') and i.argval in code.co_freevars))
        declarations=([ast.Global(names=globals_)] if globals_ else [])+([ast.Nonlocal(names=nonlocals)] if nonlocals else [])
        prefix=1 if body and isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and isinstance(body[0].value.value,str) else 0
        body[prefix:prefix]=declarations
        node = ast.AsyncFunctionDef if code.co_flags & (inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR) else ast.FunctionDef
        return node(name=code.co_name, args=arguments(function), body=body,
            decorator_list=function.decorators, returns=function.annotations.get('return'), type_comment=None)

    def scope(self, code, kind):
        self.count += 1
        if self.count > 500:
            raise Unsupported('The 500-scope recovery limit was reached.')
        name = getattr(code, 'co_qualname', code.co_name)
        self.originals[name] = code
        scope = None
        try:
            scope = Scope(self, code, kind)
            if code.co_flags & (inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR):
                scope.current_instruction = next((i for i in scope.ops if i.opname == 'RETURN_GENERATOR'), None)
                raise Unsupported('Async function recovery is not supported yet.')
            start = 0
            ignored = frozenset()
            if code.co_flags & inspect.CO_GENERATOR:
                prologue=next((n for n,v in enumerate(scope.ops) if v.opname=='RETURN_GENERATOR'),None)
                if prologue is None or prologue+1>=len(scope.ops) or scope.ops[prologue+1].opname!='POP_TOP' or any(v.opname not in SKIP for v in scope.ops[:prologue]):
                    raise Unsupported('Unsupported generator prologue.')
                start = prologue+2
                ignored = frozenset(e.start for e in scope.exception_entries
                    if scope.ops[scope.at(e.target)].opname=='CALL_INTRINSIC_1'
                    and scope.ops[scope.at(e.target)].argrepr=='INTRINSIC_STOPITERATION_ERROR')
            body, stack = scope.region(start, len(scope.ops), ignored_exceptions=ignored)
            if stack:
                raise Unsupported('Unresolved values remain at the end of this scope.')
        except Unsupported as exc:
            instruction = scope.current_instruction if scope else None
            location = (f' [{instruction.opname} at offset {instruction.offset}'
                        f'{": " + instruction.argrepr if instruction.argrepr else ""}]') if instruction else ''
            self.problems[name] = str(exc) + location
            body = [ast.Raise(exc=ast.Call(func=ast.Name(id='NotImplementedError', ctx=ast.Load()),
                args=[ast.Constant(f'Kestrel could not recover {name}: {exc}')], keywords=[]), cause=None)]
            if kind == 'function':
                # Keep lexical bindings for recovered child functions. An
                # annotation declares a cell without inventing its value.
                bindings=[ast.AnnAssign(target=ast.Name(id=cell,ctx=ast.Store()),
                    annotation=ast.Name(id='object',ctx=ast.Load()),value=None,simple=1)
                    for cell in code.co_cellvars if cell not in code.co_varnames]
                body[:0]=bindings
            if kind == 'module':
                # A failed module body must not silently change compiler flags
                # for otherwise recoverable child scopes.
                import __future__
                features = [feature for feature in __future__.all_feature_names
                            if code.co_flags & getattr(__future__, feature).compiler_flag]
                if features:
                    body.insert(0, ast.ImportFrom(module='__future__',names=[ast.alias(name=n) for n in features],level=0))
            # Keep nested code discoverable even when the containing instruction
            # sequence is unsupported. These definitions are explicitly partial.
            for child in code.co_consts:
                if isinstance(child, types.CodeType) and child.co_name.isidentifier() and child.co_flags & inspect.CO_NEWLOCALS:
                    try:
                        body.append(self.function(Function(child)))
                    except Unsupported:
                        pass
        if kind in ('module', 'class'):
            # Exception reconstruction uses return nodes to delimit terminal
            # paths. Module/class RETURN_CONST None is an implicit scope exit,
            # not a Python return statement. Never descend into real functions.
            class ImplicitScopeExit(ast.NodeTransformer):
                def visit_FunctionDef(self, node):
                    return node
                visit_AsyncFunctionDef = visit_FunctionDef
                def visit_ClassDef(self, node):
                    return node
                def visit_Return(self, node):
                    if node.value is None or isinstance(node.value, ast.Constant) and node.value.value is None:
                        return ast.copy_location(ast.Pass(), node)
                    return node
            body = ImplicitScopeExit().visit(ast.Module(body=body, type_ignores=[])).body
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
        self.exception_depth = 0
        self.steps = 0
        self.current_instruction = None

    def at(self, offset):
        if offset not in self.offsets:
            raise Unsupported(f'Invalid branch target {offset}.')
        index = self.offsets[offset]
        while index < len(self.ops) and self.ops[index].opname == 'EXTENDED_ARG':
            index += 1
        return index

    def store(self, body, destination, value):
        if isinstance(value, SavedLocal):
            if not isinstance(destination, ast.Name) or destination.id != value.name:
                raise Unsupported('Comprehension restores a different local variable.')
        elif isinstance(value, Slot):
            group = value.group
            group.targets[value.index] = ast.Starred(value=destination, ctx=ast.Store()) if group.starred == value.index else destination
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

    def comprehension_filter(self, start, finish, loop, ignored):
        """Read a bounded filter decision tree with accept/reject exits."""
        def rejects(at):
            return at == loop or (at < finish and self.ops[at].opname == 'JUMP_BACKWARD'
                and self.at(self.ops[at].argval) == loop)
        candidates = []
        for n in range(start, finish):
            op = self.ops[n]
            if op.opname in ('YIELD_VALUE', 'LIST_APPEND', 'SET_ADD', 'MAP_ADD', 'FOR_ITER'):
                break
            if op.opname.startswith('POP_JUMP'):
                jump = self.at(op.argval)
                if rejects(jump):
                    candidates.append(n + 1)
                elif rejects(n + 1):
                    candidates.append(jump)
        if not candidates:
            return None
        accept = max(candidates)
        if not start < accept < finish:
            return None
        branches = [n for n in range(start,accept) if self.ops[n].opname.startswith('POP_JUMP')]
        if len(branches) < 2 or not any(self.at(self.ops[n].argval)==accept and not rejects(n+1) for n in branches):
            return None
        budget = [60]
        def negate(value):
            return value.operand if isinstance(value,ast.UnaryOp) and isinstance(value.op,ast.Not) else ast.UnaryOp(op=ast.Not(),operand=value)
        def combine(test, yes, no):
            if yes is True and no is False: return test
            if yes is False and no is True: return negate(test)
            if no is False and isinstance(yes,ast.expr): return ast.BoolOp(op=ast.And(),values=[test,yes])
            if yes is True and isinstance(no,ast.expr): return ast.BoolOp(op=ast.Or(),values=[test,no])
            if yes is False and isinstance(no,ast.expr): return ast.BoolOp(op=ast.And(),values=[negate(test),no])
            if no is True and isinstance(yes,ast.expr): return ast.BoolOp(op=ast.Or(),values=[negate(test),yes])
            raise Unsupported('Filter has ambiguous boolean exits.')
        def visit(at):
            budget[0] -= 1
            if budget[0] < 0: raise Unsupported('Filter decision tree limit reached.')
            if at == accept: return True
            if rejects(at): return False
            if not start <= at < accept: raise Unsupported('Filter crosses its expression boundary.')
            stop = next((n for n in range(at,accept) if self.ops[n].opname.startswith('POP_JUMP') or self.ops[n].opname.startswith('JUMP_')),accept)
            statements, values = self.region(at,stop,ignored_exceptions=ignored)
            if statements or len(values)!=1 or stop==accept:
                raise Unsupported('Filter path is not one predicate.')
            op = self.ops[stop]
            if not op.opname.startswith('POP_JUMP'): raise Unsupported('Unresolved filter edge.')
            value = expr(values[0])
            yes,no = self.at(op.argval),stop+1
            if 'NONE' in op.opname:
                value=ast.Compare(left=value,ops=[ast.IsNot() if 'NOT_NONE' in op.opname else ast.Is()],comparators=[ast.Constant(None)])
            elif 'FALSE' in op.opname:
                yes,no=no,yes
            return combine(value,visit(yes),visit(no))
        try:
            value=visit(start)
            if not isinstance(value,ast.expr):return None
            value._kestrel_newline_filter = any(rejects(self.at(self.ops[n].argval)) and self.at(self.ops[n].argval)!=loop for n in branches)
            return value,accept
        except Unsupported:
            return None

    def comprehension(self, loop, iterator, terminal, ignored=frozenset()):
        """Recover nested synchronous comprehension loops and backward filters."""
        finish = self.at(self.ops[loop].argval)
        destination, start = self.loop_target(loop + 1)
        filters = []
        def rejects_iteration(instruction):
            destination = self.at(instruction.argval)
            # Multiline comprehensions can jump forward to the loop's shared
            # back edge instead of directly to FOR_ITER.
            return destination == loop or (destination < finish
                and self.ops[destination].opname == 'JUMP_BACKWARD'
                and self.at(self.ops[destination].argval) == loop)
        while True:
            decision = self.comprehension_filter(start, finish, loop, ignored)
            if decision:
                predicate, start = decision
                filters.append(predicate)
                continue
            event = next((n for n in range(start, finish) if self.ops[n].opname in (terminal, 'FOR_ITER')
                          or self.ops[n].opname.startswith('POP_JUMP') and
                          (rejects_iteration(self.ops[n]) or
                           n + 1 < finish and self.ops[n+1].opname == 'JUMP_BACKWARD' and self.at(self.ops[n+1].argval) == loop)), None)
            if event is None:
                raise Unsupported('Comprehension has no supported append/yield operation.')
            statements, values = self.region(start, event, ignored_exceptions=ignored)
            if statements:
                raise Unsupported('Comprehension expression contains statements.')
            instruction = self.ops[event]
            if instruction.opname.startswith('POP_JUMP'):
                if len(values) != 1:
                    raise Unsupported('Comprehension filter is not one expression.')
                jump = self.at(instruction.argval)
                direct = rejects_iteration(instruction)
                positive = ('FALSE' in instruction.opname) if direct else ('TRUE' in instruction.opname)
                value = expr(values[0])
                if 'NONE' in instruction.opname:
                    taken = ast.Compare(left=value,ops=[ast.IsNot() if 'NOT_NONE' in instruction.opname else ast.Is()],comparators=[ast.Constant(None)])
                    value = ast.UnaryOp(op=ast.Not(),operand=taken) if direct else taken
                elif not positive:
                    value = ast.UnaryOp(op=ast.Not(),operand=value)
                value._kestrel_newline_filter = direct and jump != loop
                filters.append(value)
                start = event + 1 if direct else jump
                continue
            generator = ast.comprehension(target=destination,iter=iterator.value,ifs=filters,is_async=0)
            if instruction.opname == 'FOR_ITER':
                if len(values) != 1 or not isinstance(values[0], Iterator):
                    raise Unsupported('Nested comprehension iterator is unknown.')
                element, nested, after = self.comprehension(event, values[0], terminal, ignored)
                continuation = after + 1 if self.ops[after].opname == 'END_FOR' else after
                if continuation >= len(self.ops) or self.ops[continuation].opname != 'JUMP_BACKWARD' or self.at(self.ops[continuation].argval) != loop:
                    raise Unsupported('Nested comprehension has an unsupported continuation.')
                return element, [generator, *nested], finish
            count = 2 if terminal == 'MAP_ADD' else 1
            if len(values) != count:
                raise Unsupported('Comprehension element has an unbalanced expression stack.')
            return [expr(v) for v in values], [generator], finish

    def generator_expression(self, code, iterator):
        nested = Scope(self.engine, code, 'function')
        loop = next((n for n, op in enumerate(nested.ops) if op.opname == 'FOR_ITER'), None)
        if loop is None:
            raise Unsupported('Generator expression has no iterator.')
        ignored = frozenset(e.start for e in nested.exception_entries)
        try:
            element, generators, _ = nested.comprehension(loop, iterator, 'YIELD_VALUE', ignored)
        except Unsupported as exc:
            instruction = nested.current_instruction
            location = f' [{instruction.opname} at offset {instruction.offset} in generator]' if instruction else ''
            raise Unsupported(str(exc) + location) from exc
        return ast.GeneratorExp(elt=element[0], generators=generators)

    def chained_value(self, index, condition, stack, end, ignored):
        """Recover a chained comparison whose short-circuit result is retained."""
        if (len(stack)<2 or not isinstance(condition,ast.Compare)
                or not isinstance(stack[-1],ast.expr) or ast.dump(stack[-1])!=ast.dump(condition)
                or not isinstance(stack[-2],ast.expr) or ast.dump(stack[-2])!=ast.dump(condition.comparators[-1])):
            return None
        cleanup=self.at(self.ops[index].argval)
        if (cleanup<=index+1 or cleanup+1>=end
                or self.ops[cleanup].opname!='SWAP' or self.ops[cleanup].arg!=2
                or self.ops[cleanup+1].opname!='POP_TOP'
                or self.ops[index+1].opname!='POP_TOP'):
            return None
        join=cleanup+2
        if self.ops[cleanup-1].opname=='JUMP_FORWARD':
            if self.at(self.ops[cleanup-1].argval)!=join:return None
            expression_end=cleanup-1
        else:
            common=0
            for count in range(1,min(12,cleanup-index-2,end-join)+1):
                first,last=self.ops[cleanup-count:cleanup],self.ops[join:join+count]
                if any('JUMP' in op.opname for op in first):break
                if [(op.opname,op.argval) for op in first]==[(op.opname,op.argval) for op in last]:common=count
            if not common:return None
            expression_end=cleanup-common
        if join>end:return None
        try:
            statements,values=self.region(index+2,expression_end,stack[:-1],ignored_exceptions=ignored)
            if statements or len(values)!=len(stack)-1 or not isinstance(values[-1],ast.Compare):return None
            right=values[-1]
            if ast.dump(right.left)!=ast.dump(stack[-2]):return None
            merged=ast.Compare(left=condition.left,ops=condition.ops+right.ops,comparators=condition.comparators+right.comparators)
            return [*stack[:-2],merged],join
        except Unsupported:
            return None

    def chained_return_guard(self, index, condition, stack, end, ignored):
        """Two comparison failures can share a duplicated terminal return."""
        if (not stack or not isinstance(condition, ast.Compare)
                or not isinstance(stack[-1], ast.expr)
                or ast.dump(stack[-1]) != ast.dump(condition.comparators[-1])):
            return None
        cleanup = self.at(self.ops[index].argval)
        if cleanup + 2 >= end or self.ops[cleanup].opname != 'POP_TOP':
            return None
        second = next((n for n in range(index + 1, cleanup)
            if self.ops[n].opname.startswith('POP_JUMP')), None)
        if (second is None or self.ops[second].opname != 'POP_JUMP_IF_TRUE'
                or self.at(self.ops[second].argval) != cleanup + 2
                or second + 2 != cleanup
                or self.ops[second + 1].opname != 'RETURN_CONST'
                or self.ops[cleanup + 1].opname != 'RETURN_CONST'
                or self.ops[second + 1].argval != self.ops[cleanup + 1].argval):
            return None
        try:
            statements, values = self.region(index + 1, second, stack, ignored_exceptions=ignored)
            if statements or len(values) != len(stack) or not isinstance(values[-1], ast.Compare):
                return None
            right = values[-1]
            if ast.dump(right.left) != ast.dump(stack[-1]):
                return None
            test = ast.Compare(left=condition.left, ops=condition.ops + right.ops,
                               comparators=condition.comparators + right.comparators)
            statement = ast.If(test=ast.UnaryOp(op=ast.Not(), operand=test),
                body=[ast.Return(value=ast.Constant(self.ops[cleanup + 1].argval))], orelse=[])
            return statement, cleanup + 2, stack[:-1]
        except Unsupported:
            return None

    def chained_ternary(self, index, condition, stack, end, ignored):
        """Recognize the carried operand and false-path cleanup of a < b < c."""
        if not stack or not isinstance(condition,ast.Compare) or len(condition.ops)!=1 or not isinstance(stack[-1],ast.expr) or ast.dump(stack[-1])!=ast.dump(condition.comparators[-1]):
            return None
        cleanup=self.at(self.ops[index].argval)
        if cleanup+1>=len(self.ops) or self.ops[cleanup].opname!='POP_TOP' or self.ops[cleanup+1].opname!='JUMP_FORWARD':
            return None
        second=next((n for n in range(index+1,cleanup) if self.ops[n].opname.startswith('POP_JUMP')),None)
        if second is None or 'FALSE' not in self.ops[second].opname or second+1>=cleanup or self.ops[second+1].opname!='JUMP_FORWARD':
            return None
        false=self.at(self.ops[second].argval)
        true=self.at(self.ops[second+1].argval)
        if self.at(self.ops[cleanup+1].argval)!=false or not true<false or self.ops[false-1].opname!='JUMP_FORWARD':
            return None
        join=self.at(self.ops[false-1].argval)
        if join>end:
            return None
        try:
            statements,values=self.region(index+1,second,stack,ignored_exceptions=ignored)
            if statements or len(values)!=len(stack) or not isinstance(values[-1],ast.Compare):
                return None
            right=values[-1]
            if ast.dump(right.left)!=ast.dump(stack[-1]):
                return None
            base=stack[:-1]
            first,a=self.region(true,false-1,base,ignored_exceptions=ignored)
            last,b=self.region(false,join,base,ignored_exceptions=ignored)
            if first or last or len(a)!=len(base)+1 or len(b)!=len(base)+1:
                return None
            test=ast.Compare(left=condition.left,ops=condition.ops+right.ops,comparators=condition.comparators+right.comparators)
            return [*base,ast.IfExp(test=test,body=expr(a[-1]),orelse=expr(b[-1]))],join
        except Unsupported:
            return None

    def conditional_chain(self, index, condition, stack, end, ignored, multiline=None):
        """Read a forward, expression-only decision tree with two shared exits."""
        if multiline is None:
            expanded = self.conditional_chain(index, condition, stack, end, ignored, multiline=True)
            return expanded or self.conditional_chain(index, condition, stack, end, ignored, multiline=False)
        positions = getattr(self.ops[index], "positions", None)
        if positions is None:
            return None
        line = positions.lineno
        branches = [index]
        for n in range(index + 1, min(end, index + 160)):
            instruction = self.ops[n]
            if not multiline and getattr(getattr(instruction, "positions", None), "lineno", None) != line:
                break
            # A short-circuit condition can span several physical lines.
            # Bound it by expression/control-flow operations, not source lines;
            # visit() below rejects paths containing statements or stack changes.
            if instruction.opname.startswith('POP_JUMP'):
                branches.append(n)
            elif instruction.opname in STORES or instruction.opname in ('POP_TOP', 'RETURN_VALUE', 'RETURN_CONST', 'JUMP_FORWARD', 'JUMP_BACKWARD', 'FOR_ITER'):
                break
        if len(branches) < 2:
            return None
        first = branches[-1] + 1
        finish = max(self.at(self.ops[n].argval) for n in branches)
        if finish <= first:
            return None
        if multiline:
            # Do not absorb an enclosing if into a nested while merely because
            # both tests have the same false exit. A loop repeats its own entry
            # expression; a one-time guard is absent from its back-edge test.
            back = next((n for n in range(first, min(finish, end))
                if self.ops[n].opname == 'JUMP_BACKWARD' and self.at(self.ops[n].argval) == first), None)
            if back is not None:
                entry_start = index
                while entry_start > 0 and self.ops[entry_start].starts_line is None:
                    entry_start -= 1
                entry_ops = [(v.opname,v.argval) for v in self.ops[entry_start:branches[-1]] if v.opname not in SKIP]
                last = back - 1
                while last > first and self.ops[last].opname in SKIP:
                    last -= 1
                test = [v for v in self.ops[first:last] if v.opname not in SKIP]
                if len(test) < len(entry_ops) or [(v.opname,v.argval) for v in test[-len(entry_ops):]] != entry_ops:
                    return None
        leaves = {first: True, finish: False}
        if finish < len(self.ops) and self.ops[finish].opname == 'RETURN_CONST':
            # A terminal compound while test can have a separate identical
            # return for each short-circuit exit rather than one shared label.
            for n in branches:
                target = self.at(self.ops[n].argval)
                if (target >= first and self.ops[target].opname == 'RETURN_CONST'
                        and self.ops[target].argval == self.ops[finish].argval
                        and all(v.opname == 'RETURN_CONST' and v.argval == self.ops[finish].argval
                                for v in self.ops[target:finish + 1])):
                    leaves[target] = False
        budget = [40]
        def negate(value):
            return value.operand if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not) else ast.UnaryOp(op=ast.Not(), operand=value)
        def combine(test, yes, no):
            if yes is True and no is True: return True
            if yes is False and no is False: return False
            if yes is True and no is False: return test
            if yes is False and no is True: return negate(test)
            if no is False: return ast.BoolOp(op=ast.And(), values=[test, yes])
            if yes is True: return ast.BoolOp(op=ast.Or(), values=[test, no])
            if yes is False: return ast.BoolOp(op=ast.And(), values=[negate(test), no])
            if no is True: return ast.BoolOp(op=ast.Or(), values=[negate(test), yes])
            raise Unsupported('Decision tree has ambiguous exits.')
        def branch(n, value):
            op = self.ops[n]
            taken, other = self.at(op.argval), n + 1
            if 'NONE' in op.opname:
                value = ast.Compare(left=value, ops=[ast.IsNot() if 'NOT_NONE' in op.opname else ast.Is()], comparators=[ast.Constant(None)])
            elif 'FALSE' in op.opname:
                taken, other = other, taken
            return combine(value, visit(taken), visit(other))
        def visit(n):
            budget[0] -= 1
            if budget[0] < 0: raise Unsupported('Decision tree limit reached.')
            if n in leaves: return leaves[n]
            stop = next((b for b in branches if b >= n), None)
            if stop is None or stop < n: raise Unsupported('Unknown decision-tree exit.')
            statements, values = self.region(n, stop, stack, ignored_exceptions=ignored)
            if statements or len(values) != len(stack) + 1:
                raise Unsupported('Decision tree is not expression-only.')
            return branch(stop, expr(values[-1]))
        try:
            result = branch(index, condition)
            return (result, first, finish) if isinstance(result, ast.expr) else None
        except Unsupported:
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
            self.current_instruction = item
            op, arg = item.opname, item.argval
            previous_size = len(body)
            depth = self.exception_depth + sum(isinstance(v,Iterator) for v in stack)
            protected = next((e for e in self.exception_entries if e.start == item.offset and e.depth == depth
                and not e.lasti and self.ops[self.at(e.target)].opname == 'PUSH_EXC_INFO'
                and e.start not in ignored_exceptions), None)
            if protected:
                if any(not isinstance(v,Iterator) for v in stack):
                    raise Unsupported('Try statement begins with a nonempty expression stack.')
                statements, i = self.try_except(protected, end, loop, ignored_exceptions, stack)
                body.append(statements)
                expression_start = i
                continue
            infinite_headers = ({self.at(v.argval) for v in self.ops[i+1:end]
                if v.opname=='JUMP_BACKWARD' and self.at(v.argval) in (i,i+1)}
                if op=='NOP' and loop is None else set())
            if infinite_headers:
                # An unconditional loop has no entry predicate. Only recover
                # a terminal region here; the complete emitted scope must still
                # reproduce all exits and the original instruction layout.
                statements,outgoing=self.region(i+1,end,stack,loop=(min(infinite_headers),end),ignored_exceptions=ignored_exceptions)
                if outgoing != stack:
                    raise Unsupported('Unbalanced unconditional loop stack.')
                if min(infinite_headers)==i+1:
                    def implicit_continue(statements):
                        if statements and isinstance(statements[-1],ast.Continue):
                            statements.pop()
                        elif statements and isinstance(statements[-1],ast.If):
                            branch=statements[-1]
                            implicit_continue(branch.body)
                            implicit_continue(branch.orelse)
                            if not branch.body:branch.body.append(ast.Pass())
                    implicit_continue(statements)
                body.append(ast.While(test=ast.Constant(True),body=statements or [ast.Pass()],orelse=[]))
                return body,stack
            if op in SKIP:
                pass
            elif op == 'LOAD_FAST_AND_CLEAR':
                iterator = pop()
                saved = []
                setup = i
                while setup < end:
                    if self.ops[setup].opname == 'LOAD_FAST_AND_CLEAR':
                        saved.append(SavedLocal(self.ops[setup].argval))
                    elif self.ops[setup].opname != 'MAKE_CELL' or self.ops[setup].argval not in {v.name for v in saved}:
                        break
                    setup += 1
                prefix = self.ops[setup:setup + 4]
                if (not isinstance(iterator, Iterator) or len(prefix) != 4
                        or prefix[0].opname != 'SWAP' or prefix[0].arg != len(saved) + 1
                        or prefix[1].opname not in ('BUILD_LIST','BUILD_SET','BUILD_MAP') or prefix[1].arg != 0
                        or prefix[2].opname != 'SWAP' or prefix[2].arg != 2 or prefix[3].opname != 'FOR_ITER'):
                    raise Unsupported('Unsupported inline comprehension setup.')
                terminal = {'BUILD_LIST':'LIST_APPEND','BUILD_SET':'SET_ADD','BUILD_MAP':'MAP_ADD'}[prefix[1].opname]
                element, generators, finish = self.comprehension(setup + 3, iterator, terminal, ignored_exceptions)
                if terminal == 'MAP_ADD':
                    value = ast.DictComp(key=element[0],value=element[1],generators=generators)
                else:
                    value = (ast.ListComp if terminal == 'LIST_APPEND' else ast.SetComp)(elt=element[0],generators=generators)
                # SWAP(n + 1) moves the final saved binding below the others;
                # it does not reverse all n bindings (these differ for n >= 3).
                stack.extend([saved[-1], *saved[:-1], value])
                i = finish + 1
                if i < end and self.ops[i].opname == 'JUMP_FORWARD':
                    continuation = self.at(self.ops[i].argval)
                    cleanup = self.ops[i+1:continuation]
                    if (cleanup and cleanup[-1].opname == 'RERAISE'
                            and any(e.target == cleanup[0].offset for e in self.exception_entries)
                            and all(op.opname in ('SWAP','POP_TOP','STORE_FAST','STORE_DEREF','RERAISE','EXTENDED_ARG') for op in cleanup)
                            and [op.argval for op in cleanup if op.opname in ('STORE_FAST','STORE_DEREF')] == [v.name for v in reversed(saved)]):
                        i = continuation
                continue
            elif op in LOADS:
                stack.append(ast.Name(id=arg, ctx=ast.Load()))
            elif op == 'LOAD_CONST':
                stack.append(arg if isinstance(arg, types.CodeType) else ast.Constant(arg))
            elif op == 'LOAD_BUILD_CLASS':
                stack.append(BUILD_CLASS)
            elif op in STORES:
                stop=i+1
                while stop<end and self.ops[stop].opname in STORES:
                    stop+=1
                count=stop-i
                values=stack[-count:] if len(stack)>=count else []
                if count>1 and len(values)==count and all(isinstance(v,ast.expr) for v in values) and len({id(v) for v in values})==count:
                    destinations=[ast.Name(id=v.argval,ctx=ast.Store()) for v in reversed(self.ops[i:stop])]
                    self.store(body,ast.Tuple(elts=destinations,ctx=ast.Store()),ast.Tuple(elts=[expr(v) for v in take(count)],ctx=ast.Load()))
                    i=stop-1
                else:
                    self.store(body, ast.Name(id=arg, ctx=ast.Store()), pop())
            elif op == 'STORE_ATTR':
                owner, value = expr(pop()), pop()
                destinations=[ast.Attribute(value=owner,attr=arg,ctx=ast.Store())]
                stop=i+1
                if isinstance(owner,ast.Name):
                    while stop+1<end and self.ops[stop].opname in LOADS and self.ops[stop].argval==owner.id and self.ops[stop+1].opname=='STORE_ATTR':
                        destinations.append(ast.Attribute(value=copy.deepcopy(owner),attr=self.ops[stop+1].argval,ctx=ast.Store()))
                        stop+=2
                count=len(destinations)
                values=stack[-(count-1):]+[value] if count>1 and len(stack)>=count-1 else []
                if count>1 and len(values)==count and all(isinstance(v,ast.expr) for v in values) and len({id(v) for v in values})==count:
                    values=take(count-1)+[value]
                    swapped = i>=2 and self.ops[i-2].opname=='SWAP' and self.ops[i-2].arg==count and count in (2,3)
                    if swapped:
                        values=list(reversed(values))
                    targets=destinations if swapped else list(reversed(destinations))
                    self.store(body,ast.Tuple(elts=targets,ctx=ast.Store()),ast.Tuple(elts=[expr(v) for v in values],ctx=ast.Load()))
                    i=stop-1
                else:
                    self.store(body, ast.Attribute(value=owner, attr=arg, ctx=ast.Store()), value)
            elif op == 'STORE_SUBSCR':
                key, owner, value = expr(pop()), expr(pop()), pop()
                if isinstance(owner, ast.Name) and owner.id == '__annotations__' and isinstance(key, ast.Constant) and isinstance(key.value, str):
                    name = key.value
                    assigned = None
                    if body and isinstance(body[-1], ast.Assign) and len(body[-1].targets) == 1 and isinstance(body[-1].targets[0], ast.Name) and body[-1].targets[0].id == name:
                        assigned = body.pop().value
                    body.append(ast.AnnAssign(target=ast.Name(id=name, ctx=ast.Store()), annotation=annotation(value,self.code), value=assigned, simple=1))
                else:
                    self.store(body, ast.Subscript(value=owner, slice=key, ctx=ast.Store()), value)
            elif op == 'STORE_SLICE':
                upper, lower, owner, value = expr(pop()), expr(pop()), expr(pop()), expr(pop())
                self.store(body, ast.Subscript(value=owner, slice=ast.Slice(lower=lower,upper=upper),ctx=ast.Store()), value)
            elif op == 'SETUP_ANNOTATIONS':
                pass
            elif op in ('DELETE_FAST', 'DELETE_NAME', 'DELETE_GLOBAL', 'DELETE_DEREF'):
                body.append(ast.Delete(targets=[ast.Name(id=arg, ctx=ast.Del())]))
            elif op == 'DELETE_ATTR':
                body.append(ast.Delete(targets=[ast.Attribute(value=expr(pop()),attr=arg,ctx=ast.Del())]))
            elif op == 'DELETE_SUBSCR':
                key, owner = expr(pop()), expr(pop())
                body.append(ast.Delete(targets=[ast.Subscript(value=owner,slice=key,ctx=ast.Del())]))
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
                if op == 'CONTAINS_OP' and isinstance(right,ast.Constant) and isinstance(right.value,frozenset):
                    right = ast.Set(elts=[ast.Constant(value) for value in sorted(right.value,key=repr)])
                comparison = COMPARE[item.argrepr]() if op == 'COMPARE_OP' else (ast.IsNot() if arg else ast.Is()) if op == 'IS_OP' else ast.NotIn() if arg else ast.In()
                stack.append(ast.Compare(left=left, ops=[comparison], comparators=[right]))
            elif op in ('BUILD_TUPLE', 'BUILD_LIST', 'BUILD_SET'):
                values = [expr(v) for v in take(item.arg)]
                stack.append(ast.Set(elts=values) if op == 'BUILD_SET' else (ast.Tuple if op == 'BUILD_TUPLE' else ast.List)(elts=values, ctx=ast.Load()))
            elif op == 'CALL_INTRINSIC_1':
                if item.argrepr != 'INTRINSIC_LIST_TO_TUPLE':
                    raise Unsupported(f'Intrinsic {item.argrepr} is not supported yet.')
                value = pop()
                if not isinstance(value, ast.List):
                    raise Unsupported('LIST_TO_TUPLE requires a list under construction.')
                stack.append(ast.Tuple(elts=value.elts, ctx=ast.Load()))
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
            elif op in ('LIST_APPEND', 'SET_ADD'):
                value=expr(pop())
                collection=stack[-item.arg] if len(stack)>=item.arg else None
                if not isinstance(collection,ast.List if op=='LIST_APPEND' else ast.Set):
                    raise Unsupported('Collection append target is not a literal under construction.')
                collection.elts.append(value)
            elif op in ('DICT_UPDATE', 'DICT_MERGE', 'MAP_ADD'):
                value = expr(pop())
                key = expr(pop()) if op == 'MAP_ADD' else None
                collection = stack[-item.arg] if len(stack) >= item.arg else None
                if not isinstance(collection, ast.Dict):
                    raise Unsupported('Dictionary update target is not a literal under construction.')
                collection.keys.append(key)
                collection.values.append(value)
            elif op == 'UNPACK_SEQUENCE':
                group = Unpack(pop(), item.arg, [None] * item.arg)
                stack.extend(Slot(group, n) for n in reversed(range(item.arg)))
            elif op == 'UNPACK_EX':
                before, after = item.arg & 255, item.arg >> 8
                group = Unpack(pop(), before + after + 1, [None] * (before + after + 1), before)
                stack.extend(Slot(group, n) for n in reversed(range(group.count)))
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
                    {literal(annotations[n]): annotation(annotations[n + 1],code) for n in range(0, len(annotations), 2)})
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
                    args = positional.elts if isinstance(positional,ast.Tuple) else [ast.Starred(value=positional, ctx=ast.Load())]
                    stack.append(ast.Call(func=function, args=args, keywords=[ast.keyword(arg=None, value=named)] if named else []))
                else:
                    if op == 'CALL_FUNCTION_KW':
                        keywords = literal(pop())
                    values = take(item.arg)
                    function = pop()
                    if isinstance(function, Iterator) and item.arg == 0 and stack and isinstance(stack[-1], Function) and stack[-1].code.co_name == '<genexpr>':
                        stack.append(self.generator_expression(pop().code, function))
                    elif isinstance(function, (Function, ast.ClassDef)) and item.arg == 0 and stack:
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
                if not isinstance(value, (Imported, Iterator)):
                    body.append(ast.Expr(value=expr(value)))
            elif op in ('RETURN_VALUE', 'RETURN_CONST'):
                value = ast.Constant(arg) if op == 'RETURN_CONST' else expr(pop())
                if self.kind == 'function':
                    body.append(ast.Return(value=value))
                elif self.kind == 'class' and isinstance(value, ast.Name) and value.id == '__class__':
                    pass
                elif not isinstance(value, ast.Constant) or value.value is not None:
                    raise Unsupported('Non-None module/class return.')
                return body, stack
            elif op == 'GET_ITER':
                stack.append(Iterator(expr(pop())))
            elif op == 'YIELD_VALUE':
                stack.append(ast.Yield(value=expr(pop())))
            elif op == 'GET_YIELD_FROM_ITER':
                sequence=self.ops[i+1:i+6]
                if (len(sequence)!=5 or [v.opname for v in sequence] != ['LOAD_CONST','SEND','YIELD_VALUE','RESUME','JUMP_BACKWARD_NO_INTERRUPT']
                        or sequence[0].argval is not None or self.at(sequence[-1].argval)!=i+2):
                    raise Unsupported('Unsupported yield-from send/cleanup shape.')
                finish=self.at(sequence[1].argval)
                if self.ops[finish].opname!='END_SEND':
                    raise Unsupported('Yield-from has no supported completion boundary.')
                stack.append(ast.YieldFrom(value=expr(pop())))
                i=finish+1
                continue
            elif op == 'BEFORE_WITH':
                context = expr(pop())
                binding = self.ops[i + 1]
                optional = None
                if binding.opname in STORES:
                    optional = ast.Name(id=binding.argval, ctx=ast.Store())
                elif binding.opname != 'POP_TOP':
                    raise Unsupported('Unsupported context-manager binding.')
                protected_with = next((e for e in self.exception_entries if e.start == binding.offset and e.depth == depth + 1), None)
                if protected_with is None:
                    raise Unsupported('Context manager has no supported exception boundary.')
                handler = self.at(protected_with.target)
                if handler + 1 >= len(self.ops) or self.ops[handler + 1].opname != 'WITH_EXCEPT_START':
                    raise Unsupported('Unsupported context-manager exception handler.')
                protected_ranges = [e for e in self.exception_entries if e.target == protected_with.target and e.depth == protected_with.depth]
                cleanup_start = None
                for candidate in range(i + 2, handler - 4):
                    cleanup = self.ops[candidate:candidate + 5]
                    if ([v.opname for v in cleanup] == ['LOAD_CONST','LOAD_CONST','LOAD_CONST','CALL','POP_TOP']
                            and all(v.argval is None for v in cleanup[:3]) and cleanup[3].arg == 2
                            and not any(e.start <= cleanup[0].offset < e.end for e in protected_ranges)):
                        cleanup_start = candidate
                        break
                if cleanup_start is None:
                    raise Unsupported('Unsupported context-manager cleanup shape.')
                returning = self.ops[cleanup_start - 1].opname == 'SWAP' and self.ops[cleanup_start - 1].arg == 2
                finish = cleanup_start - 1 if returning else cleanup_start
                previous_depth = self.exception_depth
                self.exception_depth += 1
                try:
                    statements, outgoing = self.region(i + 2, finish, ignored_exceptions=ignored_exceptions | {protected_with.start})
                finally:
                    self.exception_depth = previous_depth
                after = cleanup_start + 5
                if returning:
                    if len(outgoing) != 1 or self.ops[after].opname != 'RETURN_VALUE':
                        raise Unsupported('Unsupported return through context-manager cleanup.')
                    statements.append(ast.Return(value=expr(outgoing.pop())))
                if outgoing:
                    raise Unsupported('Context-manager body leaves unresolved values.')
                body.append(ast.With(items=[ast.withitem(context_expr=context, optional_vars=optional)], body=statements or [ast.Pass()]))
                if returning:
                    return body, stack
                if self.ops[after].opname == 'JUMP_FORWARD':
                    i = self.at(self.ops[after].argval)
                elif self.ops[after].opname == 'RETURN_CONST':
                    if self.kind == 'function':
                        body.append(ast.Return(value=ast.Constant(self.ops[after].argval)))
                    return body, stack
                elif after < handler:
                    # CPython can put a normal continuation before the handlers
                    # and duplicate it after a suppressed with-body exception.
                    i = after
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
                has_tail = self.ops[tail].opname == 'JUMP_BACKWARD' and self.at(self.ops[tail].argval) == i
                destination, body_start = self.loop_target(i + 1)
                # The iterator remains on CPython's value stack throughout the
                # body. Return/break cleanup can SWAP/POP it below an expression.
                after = finish + 1
                while after < len(self.ops) and self.ops[after].opname == 'EXTENDED_ARG':
                    after += 1
                exits = (i, after)
                if loop and after < len(self.ops) and self.ops[after].opname == 'JUMP_BACKWARD' and self.at(self.ops[after].argval) == loop[0]:
                    exits += (loop[0],)
                statements, outgoing = self.region(body_start, tail if has_tail else finish,
                    [*stack, iterator], loop=exits, ignored_exceptions=ignored_exceptions)
                terminal = bool(statements and isinstance(statements[-1],(ast.Return,ast.Raise)) and not outgoing)
                if not terminal and outgoing != [*stack, iterator] and outgoing != stack:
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
                comparison=self.chained_value(i,condition,stack,end,ignored_exceptions) if 'FALSE' in op else None
                if comparison:
                    stack,i=comparison
                    continue
                terminal_guard = self.chained_return_guard(i,condition,stack,end,ignored_exceptions) if 'FALSE' in op and self.kind=='function' else None
                if terminal_guard:
                    statement,i,stack=terminal_guard
                    body.append(statement)
                    expression_start=i
                    continue
                chained=self.chained_ternary(i,condition,stack,end,ignored_exceptions) if 'FALSE' in op else None
                if chained:
                    stack,i=chained
                    continue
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
                chain = self.conditional_chain(i, condition, stack, end, ignored_exceptions)
                if chain:
                    condition, first, finish = chain
                    # Reuse normal if/else recovery with a predicate whose true
                    # edge reaches the shared body, irrespective of jump polarity.
                    i = first - 1
                    op = 'POP_JUMP_IF_FALSE'
                guard = self.raising_guard(i, condition, stack, end, ignored_exceptions) if not chain else None
                if guard:
                    statement, i, stack = guard
                    body.append(statement)
                    expression_start = i
                    continue
                if 'NOT_NONE' in op or 'NONE' in op:
                    condition = ast.Compare(left=condition, ops=[ast.Is() if 'NOT_NONE' in op else ast.IsNot()], comparators=[ast.Constant(None)])
                elif 'TRUE' in op:
                    condition = ast.UnaryOp(op=ast.Not(), operand=condition)
                if finish > end and self.ops[end - 1].opname in ('RETURN_VALUE', 'RETURN_CONST'):
                    # CPython may duplicate a terminal continuation in the true
                    # arm while false edges still point to its shared copy.
                    for shared in range(i + 1, end - 1):
                        suffix = self.ops[shared:end]
                        other = self.ops[finish:finish + len(suffix)]
                        if any('JUMP' in v.opname for v in suffix):
                            continue
                        if len(other) == len(suffix) and [(v.opname,v.argval) for v in suffix] == [(v.opname,v.argval) for v in other]:
                            finish = shared
                            break
                finish = min(finish, end)
                tail_index = finish - 1
                while tail_index >= 0 and self.ops[tail_index].opname == 'EXTENDED_ARG':
                    tail_index -= 1
                tail = self.ops[tail_index]
                def before(index):
                    index -= 1
                    while index >= 0 and self.ops[index].opname == 'EXTENDED_ARG':
                        index -= 1
                    return index
                repeated_condition = tail_index
                implicit_loop_return = False
                backward = tail.opname.startswith('POP_JUMP') and self.at(tail.argval) == i + 1
                if tail.opname == 'JUMP_BACKWARD' and self.at(tail.argval) == i + 1 and finish >= 2:
                    check_index = before(tail_index)
                    check = self.ops[check_index]
                    backward = check.opname.startswith('POP_JUMP') and self.at(check.argval) == finish
                    repeated_condition = check_index
                if not backward:
                    # A terminal loop can have two copies of its return: one
                    # after the repeated test and one at the entry's false edge.
                    for back in range(i + 2, finish):
                        if self.ops[back].opname != 'JUMP_BACKWARD' or self.at(self.ops[back].argval) != i + 1:
                            continue
                        check_index = before(back)
                        check = self.ops[check_index]
                        suffix = self.ops[back + 1:finish]
                        if (check.opname.startswith('POP_JUMP') and self.at(check.argval) == back + 1
                                and suffix and all(v.opname == 'RETURN_CONST' and v.argval == suffix[0].argval for v in suffix)
                                and finish < len(self.ops) and self.ops[finish].opname == 'RETURN_CONST'
                                and suffix[0].argval == self.ops[finish].argval):
                            backward = True
                            implicit_loop_return = (suffix[0].argval is None
                                and suffix[0].positions.lineno == self.ops[i].positions.lineno)
                            repeated_condition = check_index
                            finish = back + 1
                            break
                if backward:
                    test_ops = [v for v in self.ops[expression_start:i] if v.opname not in SKIP]
                    test_start = repeated_condition
                    for _ in test_ops:
                        test_start -= 1
                        while test_start > 0 and self.ops[test_start].opname in SKIP:
                            test_start -= 1
                    def signature(ops):
                        def operand(v):
                            if implicit_loop_return and v.opname.startswith('POP_JUMP'):
                                target = self.ops[self.at(v.argval)]
                                if target.opname == 'RETURN_CONST' and target.argval is None:
                                    return ('terminal-return', None)
                            return v.argval
                        return [(v.opname, operand(v)) for v in ops if v.opname not in SKIP]
                    if signature(test_ops) != signature(self.ops[test_start:repeated_condition]):
                        raise Unsupported('While-loop tests differ between entry and back edge.')
                    header = next((n for n in range(expression_start, i) if self.ops[n].opname not in SKIP), expression_start)
                    statements, outgoing = self.region(i + 1, test_start, loop=(header, finish), ignored_exceptions=ignored_exceptions)
                    if outgoing or stack:
                        raise Unsupported('Unbalanced while-loop stack.')
                    body.append(ast.While(test=condition, body=statements or [ast.Pass()], orelse=[]))
                    if implicit_loop_return:
                        return body, stack
                    i = finish
                    expression_start = i
                    continue
                otherwise = finish
                body_end = finish
                has_else = (tail.opname == 'JUMP_FORWARD' and self.at(tail.argval) > finish
                    and not (loop and self.at(tail.argval) in loop[1:]))
                if has_else:
                    otherwise = self.at(tail.argval)
                    if (otherwise > end and end < len(self.ops)
                            and self.ops[end].opname == 'JUMP_FORWARD'
                            and self.ops[end].argval == tail.argval):
                        # Sibling arms share their containing if's join. The
                        # caller excluded the last jump; do not cross it while
                        # reconstructing a nested else arm with the same exit.
                        otherwise = end
                    body_end = tail_index
                elif tail.opname in ('RETURN_VALUE','RETURN_CONST') and finish < end:
                    # CPython duplicates terminal returns across if/elif/else
                    # arms. There is no JUMP_FORWARD over the false arm when
                    # the true arm already exits. Keep that arm conditional.
                    has_else = True
                    otherwise = end
                first, first_stack = self.region(i + 1, body_end, stack, loop, ignored_exceptions)
                second, second_stack = self.region(finish, otherwise, stack, loop, ignored_exceptions) if has_else else ([], stack)
                second_returns_value = has_else and self.current_instruction.opname=='RETURN_VALUE'
                if not first and not second and len(first_stack) == len(stack) + 1 and len(second_stack) == len(stack) + 1:
                    stack.append(ast.IfExp(test=condition, body=expr(first_stack[-1]), orelse=expr(second_stack[-1])))
                elif tail.opname == 'RETURN_VALUE' and second_returns_value and not first_stack and not second_stack and len(first) == len(second) == 1 and isinstance(first[0], ast.Return) and isinstance(second[0], ast.Return):
                    body.append(ast.Return(value=ast.IfExp(test=condition, body=first[0].value, orelse=second[0].value)))
                elif stack and not first_stack and not second_stack and len(first) == len(second) == 2 and isinstance(first[0], ast.Expr) and isinstance(second[0], ast.Expr) and isinstance(first[1], ast.Return) and isinstance(second[1], ast.Return):
                    left, right = first[0].value, second[0].value
                    if not (isinstance(left, ast.Call) and isinstance(right, ast.Call) and ast.dump(left.func) == ast.dump(right.func) and len(left.args) == len(right.args) and not left.keywords and not right.keywords):
                        raise Unsupported('Terminal expression branches have different call shapes.')
                    args = [a if ast.dump(a) == ast.dump(b) else ast.IfExp(test=condition, body=a, orelse=b) for a,b in zip(left.args,right.args)]
                    if sum(ast.dump(a) != ast.dump(b) for a,b in zip(left.args,right.args)) != 1:
                        raise Unsupported('Terminal call branches must differ in one argument.')
                    body.extend([ast.Expr(value=ast.Call(func=left.func,args=args,keywords=[])), first[1]])
                    stack = []
                elif len(first_stack) == len(stack) and len(second_stack) == len(stack):
                    body.append(ast.If(test=condition, body=first or [ast.Pass()], orelse=second))
                elif (first and isinstance(first[-1],(ast.Return,ast.Raise,ast.Break,ast.Continue))) or (second and isinstance(second[-1],(ast.Return,ast.Raise,ast.Break,ast.Continue))):
                    # Exiting branches need not retain values (for example an
                    # iterator) that only the continuing branch carries.
                    first_exits=bool(first and isinstance(first[-1],(ast.Return,ast.Raise,ast.Break,ast.Continue)))
                    second_exits=bool(second and isinstance(second[-1],(ast.Return,ast.Raise,ast.Break,ast.Continue)))
                    body.append(ast.If(test=condition,body=first or [ast.Pass()],orelse=second))
                    stack = stack if first_exits and second_exits else second_stack if first_exits else first_stack
                else:
                    raise Unsupported('Branch expression stacks cannot be merged.')
                i = otherwise
                expression_start = i
                continue
            elif op in ('JUMP_FORWARD', 'JUMP_BACKWARD', 'JUMP_ABSOLUTE', 'JUMP_BACKWARD_NO_INTERRUPT'):
                jump = self.at(arg)
                if loop and jump == loop[0]:
                    body.append(ast.Continue())
                    return body, stack
                elif loop and jump in loop[1:]:
                    body.append(ast.Break())
                    return body, stack
                else:
                    raise Unsupported(f'Unstructured jump to offset {arg}.')
            elif op == 'RAISE_VARARGS':
                cause = expr(pop()) if item.arg == 2 else None
                exception = expr(pop()) if item.arg else None
                body.append(ast.Raise(exc=exception, cause=cause))
                return body, stack
            elif op == 'FORMAT_VALUE':
                spec = expr(pop()) if item.arg & 4 else None
                if isinstance(spec, ast.Constant) and isinstance(spec.value, str):
                    spec = ast.JoinedStr(values=[spec])
                stack.append(ast.FormattedValue(value=expr(pop()), conversion={0: -1, 1: 115, 2: 114, 3: 97}[item.arg & 3], format_spec=spec))
            elif op == 'BUILD_STRING':
                stack.append(ast.JoinedStr(values=[v if isinstance(v,ast.FormattedValue) else expr(v) for v in take(item.arg)]))
            else:
                raise Unsupported(f'{op} at offset {item.offset} is not supported yet.')
            if len(body) != previous_size:
                expression_start = i + 1
            i += 1
        return body, stack

    def try_except(self, entry, region_end, loop, ignored, initial=()):
        start, end, handler = self.at(entry.start), self.at(entry.end), self.at(entry.target)
        cleanup_entry = next((e for e in self.exception_entries
            if e.start == entry.target and e.depth == entry.depth + 1 and e.lasti), None)
        if cleanup_entry and self.ops[handler + 1].opname != 'POP_TOP':
            cleanup_limit = self.at(cleanup_entry.end)
            reraised = cleanup_limit - 1
            exceptional = self.ops[handler + 1:reraised]
            normal = self.ops[end:end + len(exceptional)]
            if (reraised > handler and self.ops[reraised].opname == 'RERAISE'
                    and exceptional and not any('JUMP' in op.opname or op.opname in ('CHECK_EXC_MATCH','RAISE_VARARGS') for op in exceptional)
                    and [(op.opname,op.argval) for op in exceptional] == [(op.opname,op.argval) for op in normal]):
                statements, outgoing = self.region(start,end,initial,loop=loop,ignored_exceptions=ignored | {entry.start})
                finalbody, finalstack = self.region(end,end + len(exceptional),initial,loop=loop,ignored_exceptions=ignored)
                if outgoing != list(initial) or finalstack != list(initial):
                    raise Unsupported('Finally cleanup carries unresolved expression values.')
                return ast.Try(body=statements or [ast.Pass()], handlers=[], orelse=[],
                    finalbody=finalbody or [ast.Pass()]), end + len(exceptional)
        fragments = {e.start for e in self.exception_entries if e.target==entry.target and e.depth==entry.depth}
        expanded = end > start and self.ops[end - 1].opname == 'BEFORE_WITH' and len(fragments)>1
        ranges = [e for e in self.exception_entries if e.start in fragments and e.target == entry.target and e.depth == entry.depth]
        # PEP 709 splits an enclosing try around the comprehension's own
        # protected iteration. Join only adjacent fragments whose entire gap
        # is protected at a deeper stack depth, not arbitrary later handlers.
        for following in sorted(ranges, key=lambda e: e.start):
            if following.start < self.ops[end].offset:
                continue
            gap = self.ops[end:self.at(following.start)]
            terminal_gap = gap and all(op.opname in ('RETURN_VALUE', 'RETURN_CONST', 'EXTENDED_ARG')
                or (op.opname == 'JUMP_BACKWARD' and loop and self.at(op.argval) == loop[0]) for op in gap)
            if terminal_gap:
                end = self.at(following.end)
            elif gap and all(any(nested.depth > entry.depth
                    and nested.start <= op.offset < nested.end
                    for nested in self.exception_entries) for op in gap):
                end = self.at(following.end)
            elif gap:
                break
        # A conditional return splits protection around RETURN_VALUE, which
        # cannot itself raise. Parse both expression arms as one source region.
        gaps = [op for op in self.ops[start:handler]
                if not any(e.start <= op.offset < e.end for e in ranges)]
        split_return = (len(ranges) > 1 and gaps
            and all(op.opname in ('RETURN_VALUE', 'EXTENDED_ARG') for op in gaps)
            and self.ops[handler - 1].opname == 'RETURN_VALUE')
        expanded = expanded or split_return
        if expanded:
            # The outer try table is split around each nested with body. Its
            # first fragment is not the end of the source-level try statement.
            end = handler
        ignored = ignored | fragments
        statements, outgoing = self.region(start, end, initial, loop=loop, ignored_exceptions=ignored)
        terminal_return = (end < len(self.ops) and self.ops[end].opname=='RETURN_VALUE' and len(outgoing)==len(initial)+1)
        if terminal_return:
            statements.append(ast.Return(value=expr(outgoing.pop())))
        if outgoing != list(initial):
            raise Unsupported('Try body leaves an expression on the stack.')
        # A normal-path forward jump establishes the join after all handlers.
        if end >= len(self.ops):
            raise Unsupported('Exception region extends past its scope.')
        join = self.at(self.ops[end].argval) if self.ops[end].opname == 'JUMP_FORWARD' else end + 1 if terminal_return else end
        if join > region_end or self.ops[handler].opname != 'PUSH_EXC_INFO':
            raise Unsupported('Unsupported exception region boundaries.')
        handlers = []
        index = handler + 1
        cleanup_entry = next((e for e in self.exception_entries if e.start == entry.target and e.depth == entry.depth + 1), None)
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
                branch = check + 1
                while branch < handler_limit and self.ops[branch].opname == 'EXTENDED_ARG':
                    branch += 1
                if prefix or len(values) != 1 or branch >= handler_limit or not self.ops[branch].opname.startswith('POP_JUMP'):
                    raise Unsupported('Unsupported except type test.')
                exception = expr(values[0])
                next_handler = self.at(self.ops[branch].argval)
                index = branch + 1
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
                raised = next((n for n in range(index,next_handler) if self.ops[n].opname=='RAISE_VARARGS'),None)
                if raised is None:
                    raise Unsupported('Except handler has no supported cleanup boundary.')
                recovered, values = self.region(index,raised+1,initial,loop=loop,ignored_exceptions=ignored)
                if values != list(initial) or not recovered or not isinstance(recovered[-1],ast.Raise):
                    raise Unsupported('Raising exception handler has an unbalanced stack.')
                handlers.append(ast.ExceptHandler(type=exception,name=name,body=recovered))
                index=next_handler
                continue
            body_end = cleanup - 1 if self.ops[cleanup - 1].opname == 'SWAP' and self.ops[cleanup - 1].arg == 2 else cleanup
            recovered, values = self.region(index, body_end, initial, loop=loop, ignored_exceptions=ignored)
            after = cleanup + 1
            if name and after + 2 < len(self.ops) and self.ops[after].opname == 'LOAD_CONST' and self.ops[after].argval is None and self.ops[after + 1].opname in STORES and self.ops[after + 1].argval == name and self.ops[after + 2].opname.startswith('DELETE_'):
                after += 3
            if (loop and initial and isinstance(initial[-1], Iterator)
                    and after + 1 < len(self.ops) and self.ops[after].opname == 'POP_TOP'
                    and self.ops[after + 1].opname in ('JUMP_FORWARD', 'JUMP_BACKWARD')
                    and self.at(self.ops[after + 1].argval) in loop[1:]):
                # An except-body break first unwinds the exception state, then
                # removes the for iterator before jumping to its exit.
                recovered.append(ast.Break())
            elif (loop and initial and isinstance(initial[-1], Iterator)
                    and after < len(self.ops) and self.ops[after].opname == 'POP_TOP'):
                # CPython can inline a terminal continuation instead of
                # emitting a jump. Require the full straight-line tail to
                # match the normal for-exit, including its return.
                exit_start = loop[1]
                tail_end = next((n for n in range(after + 1, next_handler)
                    if self.ops[n].opname in ('RETURN_CONST', 'RETURN_VALUE')
                    or 'JUMP' in self.ops[n].opname), None)
                if tail_end is not None and self.ops[tail_end].opname in ('RETURN_CONST', 'RETURN_VALUE'):
                    tail = self.ops[after + 1:tail_end + 1]
                    normal = self.ops[exit_start:exit_start + len(tail)]
                    if [(v.opname, v.argval) for v in tail] == [(v.opname, v.argval) for v in normal]:
                        recovered.append(ast.Break())
            if after < len(self.ops) and self.ops[after].opname in ('RETURN_CONST', 'RETURN_VALUE'):
                instruction = self.ops[after]
                value = ast.Constant(instruction.argval) if instruction.opname == 'RETURN_CONST' else expr(values.pop()) if values else ast.Constant(None)
                recovered.append(ast.Return(value=value))
            if values != list(initial):
                raise Unsupported('Unresolved values in exception handler.')
            handlers.append(ast.ExceptHandler(type=exception, name=name, body=recovered or [ast.Pass()]))
            index = next_handler
        if not handlers:
            raise Unsupported('No recoverable exception handlers.')
        if expanded:
            if not statements or not isinstance(statements[-1],(ast.Return,ast.Raise)) or any(not h.body or not isinstance(h.body[-1],(ast.Return,ast.Raise)) for h in handlers):
                raise Unsupported('Split try/context-manager region has no bounded terminal continuation.')
            join = region_end
        elif terminal_return:
            if all(h.body and isinstance(h.body[-1],(ast.Return,ast.Raise)) for h in handlers):
                # Inline-comprehension restoration handlers may sit between a
                # terminal try return and PUSH_EXC_INFO. They are exception-only
                # code, not the normal continuation of this returning statement.
                join=region_end
            elif join==handler:
                raise Unsupported('Returning try body has an unresolved handler continuation.')
        return ast.Try(body=statements or [ast.Pass()], handlers=handlers, orelse=[], finalbody=[]), join


def copy_with_load(value):
    value = copy.deepcopy(value)
    if hasattr(value, 'ctx'):
        value.ctx = ast.Load()
    return value


class _SourceUnparser(ast._Unparser):
    """Retain filter line breaks that affect CPython 3.12 jump threading."""

    def visit_comprehension(self, node):
        header = copy.copy(node)
        header.ifs = []
        super().visit_comprehension(header)
        self.set_precedence(ast._Precedence.TEST.next(), *node.ifs)
        for condition in node.ifs:
            self.write('\n' if getattr(condition, '_kestrel_newline_filter', False) else ' ')
            self.write('if ')
            self.traverse(condition)


@dataclass
class Recovery:
    source: str
    verified: tuple[str, ...]
    problems: dict[str, str]
    analysis: dict = field(default_factory=dict)

    @property
    def complete(self):
        return not self.problems


def analyze_scope_dependencies(code, verified, problems):
    """Explain lexical dependencies without guessing values or importing targets.

    Parent links come from co_consts, not dotted-name heuristics. Missing child
    code may be a consequence of an unresolved ancestor; this is a diagnostic
    hint, never permission to verify the child or suppress its own error.
    """
    parents, children, imports = {}, {}, {}
    pending = [(code, None)]
    while pending:
        current, parent = pending.pop()
        name = current.co_qualname
        parents.setdefault(name, set())
        children.setdefault(name, set())
        if parent is not None:
            parents[name].add(parent)
            children[parent].add(name)
        for instruction in dis.get_instructions(current):
            if instruction.opname == 'IMPORT_NAME':
                imports.setdefault(instruction.argval, set()).add(name)
        pending.extend((child, name) for child in current.co_consts if isinstance(child, types.CodeType))
    verified = set(verified)
    scopes = {}
    for name in sorted(parents):
        missing = 'recovered 0' in problems.get(name, '')
        unresolved_parents = sorted(p for p in parents[name] if p not in verified)
        scopes[name] = {'status': 'verified' if name in verified else 'unresolved',
            'parents': sorted(parents[name]), 'children': sorted(children[name]),
            'reason': problems.get(name),
            'possible_cascade_from': unresolved_parents if missing else [],
            'independently_verified': name in verified}
    return {'scopes': scopes,
        'imports': [{'module': name, 'referenced_by': sorted(users), 'resolution': 'not loaded'}
                    for name, users in sorted(imports.items())],
        'external_files_read': False}


class _SharedContinuation(ast.NodeTransformer):
    """Factor compiler-duplicated terminal statement tails before validation."""
    def visit_If(self, node):
        self.generic_visit(node)
        common = []
        while len(node.body) > 1 and len(node.orelse) > 1 and ast.dump(node.body[-1]) == ast.dump(node.orelse[-1]):
            common.insert(0, node.body.pop())
            node.orelse.pop()
        return [node, *common] if common else node

    def visit_For(self, node):
        self.generic_visit(node)
        def negate(test):
            if isinstance(test,ast.UnaryOp) and isinstance(test.op,ast.Not):
                return test.operand
            if isinstance(test,ast.Compare) and len(test.ops)==1 and isinstance(test.ops[0],(ast.In,ast.NotIn)):
                return ast.Compare(left=test.left,ops=[ast.NotIn() if isinstance(test.ops[0],ast.In) else ast.In()],comparators=test.comparators)
            return ast.UnaryOp(op=ast.Not(),operand=test)
        def fold(body):
            for index,statement in enumerate(body):
                if isinstance(statement,ast.If) and not statement.orelse and len(statement.body)==1 and isinstance(statement.body[0],ast.Continue) and index+1<len(body):
                    rest=fold(body[index+1:])
                    test=negate(statement.test)
                    if len(rest)==1 and isinstance(rest[0],ast.If) and not rest[0].orelse:
                        test=ast.BoolOp(op=ast.And(),values=[test,rest[0].test])
                        rest=rest[0].body
                    return body[:index]+[ast.If(test=test,body=rest,orelse=[])]
            return body
        node.body=fold(node.body)
        return node


def verification_problem(originals, candidates):
    """Describe the first concrete difference; do not call it an unsupported opcode."""
    from .decompiler import _normalized_instructions, _normalized_exception_entries
    if len(originals) != len(candidates):
        return f'Verification failed: expected {len(originals)} code object(s), recovered {len(candidates)}; no instruction comparison is available.'
    for original, candidate in zip(originals, candidates):
        expected, actual = _normalized_instructions(original), _normalized_instructions(candidate)
        instructions = list(dis.get_instructions(original))
        for index in range(max(len(expected), len(actual))):
            left = expected[index] if index < len(expected) else None
            right = actual[index] if index < len(actual) else None
            if left != right:
                instruction = instructions[index] if index < len(instructions) else None
                where = f'{instruction.opname} at offset {instruction.offset}' if instruction else 'end of original bytecode'
                expected_text, actual_text = repr(left), repr(right)
                expected_text = expected_text[:157] + '...' if len(expected_text) > 160 else expected_text
                actual_text = actual_text[:157] + '...' if len(actual_text) > 160 else actual_text
                return f'Verification mismatch at {where}: expected {expected_text}; recovered {actual_text}. This is the first difference, not necessarily its cause.'
        for field in ('co_argcount','co_posonlyargcount','co_kwonlyargcount','co_flags','co_varnames','co_freevars','co_cellvars'):
            if getattr(original,field) != getattr(candidate,field):
                return f'Verification metadata mismatch in {field}; instructions may match, but the scope is not verified.'
        if _normalized_exception_entries(original) != _normalized_exception_entries(candidate):
            return 'Verification mismatch in the exception table; no single failing opcode can be identified.'
    return 'Verification failed; no single failing opcode could be identified.'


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
    # Tail factoring is a candidate repair, never an unconditional rewrite:
    # retaining or moving a return can change CPython's branch layout.
    from .decompiler import _ast_scopes, _bytecode_mismatches, _code_objects
    originals = _code_objects(code)
    for scope_name, node in _ast_scopes(tree).items():
        if not isinstance(node, ast.FunctionDef):
            continue
        original_name = next((name for name in originals if name.replace('.<locals>.', '.') == scope_name), None)
        if original_name is None:
            continue
        before = copy.deepcopy(node.body)
        transformed = _SharedContinuation().visit(ast.Module(body=copy.deepcopy(node.body),type_ignores=[]))
        if ast.dump(ast.Module(body=before,type_ignores=[])) == ast.dump(transformed):
            continue
        node.body = transformed.body
        try:
            candidate = compile(ast.fix_missing_locations(tree), '<tail-check>', 'exec', dont_inherit=True)
            group = _code_objects(candidate).get(original_name, [])
            valid = len(group) == len(originals[original_name]) and all(not _bytecode_mismatches(a,b) for a,b in zip(originals[original_name],group))
        except (SyntaxError, ValueError, TypeError):
            valid = False
        if not valid:
            node.body = before
    source = (_SourceUnparser().visit(tree) if any(getattr(n, '_kestrel_newline_filter', False)
        for n in ast.walk(tree)) else ast.unparse(tree))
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
            engine.problems[name] = verification_problem(originals, candidates)
    # Unverified source is useful to inspect, but must never be described as a
    # successful recovery or enabled for direct build/patch operations.
    header = '# Recovered by Kestrel native bytecode-to-code engine.\n'
    header += f'# Verified scopes: {len(verified)}/{len(expected)}. Target code was not executed.\n'
    if engine.problems:
        header += '# INCOMPLETE: inspect the listed scopes before relying on this source.\n'
        for name, reason in engine.problems.items():
            header += f'# {name}: {reason}\n'
    return Recovery(header + '\n' + source + '\n', tuple(verified), engine.problems,
                    analyze_scope_dependencies(code, verified, engine.problems))
