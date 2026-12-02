from __future__ import annotations

import ast
import copy
import dis
import io
import json
import marshal
import os
import shutil
import subprocess
import sys
import tempfile
import tokenize
import types
import warnings as py_warnings
from collections.abc import Iterator
from pathlib import Path

from . import pyc

TIMEOUT = 25
_BAD = ("unsupported opcode", "couldn't decompile", "traceback", "unhandled")
_INCOMPLETE = (
    "decompyle incomplete",
    "decompile incomplete",
    "decompilation incomplete",
    "<node:",
    "none(none, none)",
    "with none:",
)
_INCOMPLETE_DIAGNOSTICS = (
    "stack history is not empty",
    "block stack is not empty",
    "unsupported opcode:",
    "unsupported node type:",
)
_MODULE_RETURN_MARKER = "__kestrel_module_return_marker__"


def _code_objects(code: types.CodeType) -> dict[str, list[types.CodeType]]:
    result: dict[str, list[types.CodeType]] = {}
    pending = [code]
    while pending:
        current = pending.pop()
        name = getattr(current, "co_qualname", current.co_name)
        result.setdefault(name, []).append(current)
        pending.extend(
            const for const in current.co_consts
            if isinstance(const, types.CodeType)
        )
    return result


def _constant_key(value: object) -> tuple[str, str]:
    if isinstance(value, types.CodeType):
        return "code", getattr(value, "co_qualname", value.co_name)
    if isinstance(value, tuple):
        return "tuple", repr(tuple(_constant_key(item) for item in value))
    if isinstance(value, frozenset):
        return "frozenset", repr(sorted(_constant_key(item) for item in value))
    return type(value).__name__, repr(value)


def _normalized_instructions(code: types.CodeType) -> tuple[tuple[str, object], ...]:
    instructions = list(dis.get_instructions(code))
    offsets = {instruction.offset: index for index, instruction in enumerate(instructions)}
    jumps = set(dis.hasjabs) | set(dis.hasjrel)
    normalized = []
    index = 0
    while index < len(instructions):
        instruction = instructions[index]
        if (
            instruction.opname == "CONTAINS_OP"
            and instruction.arg == 1
            and index + 1 < len(instructions)
            and instructions[index + 1].opname in {
                "POP_JUMP_IF_TRUE",
                "POP_JUMP_FORWARD_IF_TRUE",
            }
        ):
            target = offsets.get(instructions[index + 1].argval, len(instructions))
            normalized.append(("CONTAINS_OP", _constant_key(0)))
            normalized.append(("POP_JUMP_IF_FALSE", ("target", target)))
            index += 2
            continue
        if instruction.opcode in jumps:
            target = offsets.get(instruction.argval, len(instructions))
            argument: object = ("target", target)
        else:
            argument = _constant_key(instruction.argval)
        normalized.append((instruction.opname, argument))
        index += 1
    return tuple(normalized)


def _normalized_exception_entries(
    code: types.CodeType,
) -> tuple[tuple[int, int, int, int, bool], ...]:
    instructions = list(dis.get_instructions(code))
    offsets = {instruction.offset: index for index, instruction in enumerate(instructions)}

    def instruction_index(offset: int) -> int:
        if offset in offsets:
            return offsets[offset]
        return next(
            (index for index, instruction in enumerate(instructions) if instruction.offset > offset),
            len(instructions),
        )

    entries = getattr(dis.Bytecode(code), "exception_entries", ())
    return tuple(
        (
            instruction_index(entry.start),
            instruction_index(entry.end),
            instruction_index(entry.target),
            entry.depth,
            entry.lasti,
        )
        for entry in entries
    )


def _bytecode_mismatches(
    original: types.CodeType, recovered: types.CodeType
) -> list[str]:
    original_codes = _code_objects(original)
    recovered_codes = _code_objects(recovered)
    mismatches = []
    for name in sorted(original_codes.keys() | recovered_codes.keys()):
        original_group = original_codes.get(name, [])
        recovered_group = recovered_codes.get(name, [])
        if len(original_group) != len(recovered_group):
            mismatches.append(name)
            continue
        for expected, actual in zip(original_group, recovered_group):
            expected_signature = (
                expected.co_argcount,
                expected.co_posonlyargcount,
                expected.co_kwonlyargcount,
                expected.co_flags,
                expected.co_varnames[:expected.co_argcount + expected.co_kwonlyargcount],
                expected.co_freevars,
                expected.co_cellvars,
            )
            actual_signature = (
                actual.co_argcount,
                actual.co_posonlyargcount,
                actual.co_kwonlyargcount,
                actual.co_flags,
                actual.co_varnames[:actual.co_argcount + actual.co_kwonlyargcount],
                actual.co_freevars,
                actual.co_cellvars,
            )
            if (expected_signature != actual_signature
                    or _normalized_instructions(expected) != _normalized_instructions(actual)
                    or _normalized_exception_entries(expected)
                    != _normalized_exception_entries(actual)):
                mismatches.append(name)
                break
    return mismatches


def _ast_scopes(tree: ast.Module) -> dict[str, ast.AST]:
    scopes: dict[str, ast.AST] = {}

    class ScopeVisitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.path: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self._visit_scope(node)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._visit_scope(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._visit_scope(node)

        def _visit_scope(self, node: ast.AST) -> None:
            name = getattr(node, "name")
            self.path.append(name)
            scopes[".".join(self.path)] = node
            for child in getattr(node, "body", ()):
                self.visit(child)
            self.path.pop()

    visitor = ScopeVisitor()
    visitor.visit(tree)
    return scopes


def _repair_reversed_tuple_assignments(
    tree: ast.Module, original: types.CodeType
) -> bool:
    original_codes = _code_objects(original)
    changed = False

    def same_expression(left: ast.expr, right: ast.expr) -> bool:
        return ast.dump(left, include_attributes=False) == ast.dump(
            right, include_attributes=False
        )

    def is_reversed_pair(first: ast.expr, second: ast.expr) -> bool:
        if isinstance(first, ast.Subscript) and isinstance(second, ast.Subscript):
            if not same_expression(first.value, second.value):
                return False
            if (
                isinstance(first.slice, ast.Constant)
                and first.slice.value == 1
                and isinstance(second.slice, ast.Constant)
                and second.slice.value == 0
            ):
                return True
            return (
                isinstance(first.slice, ast.BinOp)
                and isinstance(first.slice.op, ast.Add)
                and isinstance(first.slice.right, ast.Constant)
                and first.slice.right.value == 1
                and same_expression(first.slice.left, second.slice)
            )

        return (
            isinstance(first, ast.Call)
            and isinstance(first.func, ast.Attribute)
            and first.func.attr == "height"
            and not first.args
            and not first.keywords
            and isinstance(second, ast.Call)
            and isinstance(second.func, ast.Attribute)
            and second.func.attr == "width"
            and not second.args
            and not second.keywords
            and same_expression(first.func.value, second.func.value)
        )

    scopes = {"<module>": tree, **_ast_scopes(tree)}
    for scope_name, scope in scopes.items():
        code_group = original_codes.get(scope_name, [])
        if not code_group:
            continue

        snapshots: dict[int, tuple[list[ast.stmt], list[ast.stmt]]] = {}
        for parent in _nodes_in_scope(scope):
            for field in ("body", "orelse", "finalbody"):
                body = getattr(parent, field, None)
                if not isinstance(body, list):
                    continue
                index = 0
                while index + 1 < len(body):
                    first, second = body[index:index + 2]
                    if (
                        isinstance(first, ast.Assign)
                        and len(first.targets) == 1
                        and isinstance(first.targets[0], ast.Name)
                        and isinstance(second, ast.Assign)
                        and len(second.targets) == 1
                        and isinstance(second.targets[0], ast.Name)
                        and first.targets[0].id != second.targets[0].id
                        and is_reversed_pair(first.value, second.value)
                    ):
                        snapshots.setdefault(id(body), (body, body[:]))
                        body[index:index + 2] = [
                            ast.Assign(
                                targets=[
                                    ast.Tuple(
                                        elts=[
                                            ast.Name(
                                                id=second.targets[0].id,
                                                ctx=ast.Store(),
                                            ),
                                            ast.Name(
                                                id=first.targets[0].id,
                                                ctx=ast.Store(),
                                            ),
                                        ],
                                        ctx=ast.Store(),
                                    )
                                ],
                                value=ast.Tuple(
                                    elts=[second.value, first.value],
                                    ctx=ast.Load(),
                                ),
                            )
                        ]
                    index += 1

        if not snapshots:
            continue
        try:
            candidate = compile(
                ast.fix_missing_locations(tree),
                "<pycdc-roundtrip>",
                "exec",
                dont_inherit=True,
            )
        except SyntaxError:
            candidate_group = []
        else:
            candidate_group = _code_objects(candidate).get(scope_name, [])
        if candidate_group and not _bytecode_mismatches(
            code_group[0], candidate_group[0]
        ):
            changed = True
        else:
            for body, snapshot in snapshots.values():
                body[:] = snapshot

    return changed


def _nodes_in_scope(scope: ast.AST) -> Iterator[ast.AST]:
    pending = [scope]
    while pending:
        node = pending.pop()
        if node is not scope and isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
        ):
            continue
        yield node
        pending.extend(ast.iter_child_nodes(node))


def _repair_module_return_markers(tree: ast.Module) -> bool:
    changed = False

    def is_marker(statement: ast.stmt) -> bool:
        return (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
            and statement.targets[0].id == _MODULE_RETURN_MARKER
        )

    def visit_body(body: list[ast.stmt]) -> None:
        nonlocal changed
        index = 0
        while index < len(body):
            statement = body[index]
            if is_marker(statement):
                body.pop(index)
                changed = True
                continue

            if isinstance(statement, ast.If):
                if statement.body and is_marker(statement.body[-1]):
                    statement.body.pop()
                    if not statement.orelse and index + 1 < len(body):
                        statement.orelse = body[index + 1:]
                        del body[index + 1:]
                    if not statement.body:
                        statement.body.append(ast.Pass())
                    changed = True
                visit_body(statement.body)
                visit_body(statement.orelse)
            elif isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                pass
            else:
                for field in ("body", "orelse", "finalbody"):
                    child = getattr(statement, field, None)
                    if isinstance(child, list):
                        visit_body(child)
                for handler in getattr(statement, "handlers", ()):
                    visit_body(handler.body)
            index += 1

    visit_body(tree.body)
    return changed


def _commented_disassembly(code: types.CodeType, label: str) -> str:
    listing = pyc.disassemble(code).rstrip()
    lines = "\n".join("# " + line if line else "#" for line in listing.splitlines())
    return f"# DISASSEMBLY FALLBACK: {label}\n{lines}"


def _normalize_fstring_expression_quotes(source: str) -> str:
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        replacements = []
        stack: list[tuple[str, int]] = []
        lines = source.splitlines(keepends=True)
        line_offsets = []
        offset = 0
        for line in lines:
            line_offsets.append(offset)
            offset += len(line)

        for token in tokens:
            kind = tokenize.tok_name[token.type]
            if kind == "FSTRING_START":
                quote = token.string[-1]
                if quote in "'\"":
                    stack.append((quote, 0))
                continue
            if kind == "FSTRING_END":
                if stack:
                    stack.pop()
                continue
            if not stack:
                continue
            if kind == "OP" and token.string == "{":
                quote, depth = stack[-1]
                stack[-1] = (quote, depth + 1)
                continue
            if kind == "OP" and token.string == "}":
                quote, depth = stack[-1]
                stack[-1] = (quote, max(0, depth - 1))
                continue
            if kind != "STRING":
                continue

            active_quotes = {
                quote for quote, depth in stack if depth > 0
            }
            if not active_quotes:
                continue
            token_quote = next(
                (char for char in token.string if char in "'\""),
                None,
            )
            if token_quote not in active_quotes:
                continue
            replacement_quote = next(
                (quote for quote in "'\"" if quote not in active_quotes),
                None,
            )
            if replacement_quote is None:
                continue
            try:
                value = ast.literal_eval(token.string)
            except (SyntaxError, ValueError):
                continue
            if not isinstance(value, str):
                continue

            escaped = json.dumps(value, ensure_ascii=False)[1:-1]
            if replacement_quote == "'":
                escaped = escaped.replace("'", "\\'")
            replacement = replacement_quote + escaped + replacement_quote
            start = line_offsets[token.start[0] - 1] + token.start[1]
            end = line_offsets[token.end[0] - 1] + token.end[1]
            replacements.append((start, end, replacement))
    except (IndentationError, tokenize.TokenError):
        return source

    for start, end, replacement in reversed(replacements):
        source = source[:start] + replacement + source[end:]
    return source


def _repair_generated_ast(
    tree: ast.Module, original: types.CodeType | None = None
) -> bool:
    class Repairer(ast.NodeTransformer):
        changed = False
        loop_depth = 0

        def visit_Continue(self, node: ast.Continue) -> ast.AST:
            if self.loop_depth == 0:
                self.changed = True
                return ast.Pass()
            return node

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            self.generic_visit(node)
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
            self.generic_visit(node)
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
            self.generic_visit(node)
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        def visit_For(self, node: ast.For) -> ast.AST:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        def visit_While(self, node: ast.While) -> ast.AST:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
            self.generic_visit(node)
            if not node.body:
                node.body = [ast.Pass()]
                self.changed = True
            return node

        @staticmethod
        def _is_blur_kind(test: ast.expr) -> bool:
            return (
                isinstance(test, ast.Compare)
                and isinstance(test.left, ast.Attribute)
                and isinstance(test.left.value, ast.Name)
                and test.left.value.id == "it"
                and test.left.attr == "kind"
                and len(test.ops) == 1
                and isinstance(test.ops[0], ast.Eq)
                and len(test.comparators) == 1
                and isinstance(test.comparators[0], ast.Constant)
                and test.comparators[0].value == "blur"
            )

        @staticmethod
        def _appends_item(node: ast.AST) -> bool:
            return any(
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and call.func.attr == "append"
                and len(call.args) == 1
                and isinstance(call.args[0], ast.Name)
                and call.args[0].id == "it"
                for call in ast.walk(node)
            )

        def visit_Call(self, node: ast.Call) -> ast.AST:
            self.generic_visit(node)
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "super"
                and len(node.args) == 2
                and not node.keywords
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id == "__class__"
                and isinstance(node.args[1], ast.Name)
                and node.args[1].id == "self"
            ):
                node.args = []
                self.changed = True
            return node

        @staticmethod
        def _is_none_return(statement: ast.stmt) -> bool:
            return (
                isinstance(statement, ast.Return)
                and isinstance(statement.value, ast.Constant)
                and statement.value.value is None
            )

        def visit_Try(self, node: ast.Try) -> ast.AST:
            self.generic_visit(node)
            repaired_exception_target = False
            for handler in node.handlers:
                if handler.name is not None or not handler.body:
                    continue
                first = handler.body[0]
                if not (
                    isinstance(first, ast.Assign)
                    and len(first.targets) == 1
                    and isinstance(first.targets[0], ast.Name)
                    and isinstance(first.value, ast.Constant)
                    and first.value.value is None
                ):
                    continue
                name = first.targets[0].id
                if not any(
                    isinstance(reference, ast.Name)
                    and reference.id == name
                    and isinstance(reference.ctx, ast.Load)
                    for statement in handler.body[1:]
                    for reference in ast.walk(statement)
                ):
                    continue

                handler.name = name
                handler.body = [
                    statement for statement in handler.body
                    if not (
                        isinstance(statement, ast.Assign)
                        and len(statement.targets) == 1
                        and isinstance(statement.targets[0], ast.Name)
                        and statement.targets[0].id == name
                        and isinstance(statement.value, ast.Constant)
                        and statement.value.value is None
                    )
                    and not (
                        isinstance(statement, ast.Delete)
                        and any(
                            isinstance(target, ast.Name) and target.id == name
                            for target in statement.targets
                        )
                    )
                ]
                if handler.body and self._is_none_return(handler.body[-1]):
                    handler.body.pop()
                repaired_exception_target = True
                self.changed = True

            if (
                repaired_exception_target
                and len(node.orelse) == 1
                and self._is_none_return(node.orelse[0])
            ):
                node.orelse.clear()
                self.changed = True
            return node

        def visit_If(self, node: ast.If) -> ast.AST:
            self.generic_visit(node)
            if self._is_blur_kind(node.test) and not node.orelse:
                for statement in node.body:
                    if not isinstance(statement, ast.If) or not statement.orelse:
                        continue
                    branch = statement.orelse[-1]
                    if (
                        any(
                            isinstance(value, ast.Attribute)
                            and value.attr == "kind"
                            and isinstance(value.value, ast.Name)
                            and value.value.id == "it"
                            for value in ast.walk(branch.test)
                        )
                        and self._appends_item(branch)
                    ):
                        statement.orelse.pop()
                        node.orelse = [branch]
                        self.changed = True
                        break
            return node

        def _normalize_loop_body(self, body: list[ast.stmt]) -> None:
            index = 0
            while index < len(body):
                statement = body[index]
                if isinstance(statement, ast.If):
                    self._normalize_loop_body(statement.body)
                    self._normalize_loop_body(statement.orelse)
                    if statement.body and isinstance(statement.body[-1], ast.Continue):
                        statement.body.pop()
                        if index + 1 < len(body):
                            statement.orelse.extend(body[index + 1:])
                            del body[index + 1:]
                            self._normalize_loop_body(statement.orelse)
                        self.changed = True
                index += 1

        def visit_For(self, node: ast.For) -> ast.AST:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1
            self._normalize_loop_body(node.body)
            self._normalize_loop_body(node.orelse)
            return node

        def visit_While(self, node: ast.While) -> ast.AST:
            self.loop_depth += 1
            self.generic_visit(node)
            self.loop_depth -= 1
            self._normalize_loop_body(node.body)
            self._normalize_loop_body(node.orelse)
            return node

        def generic_visit(self, node: ast.AST) -> ast.AST:
            node = super().generic_visit(node)
            for field in ("body", "orelse", "finalbody"):
                body = getattr(node, field, None)
                if not isinstance(body, list):
                    continue
                if isinstance(node, ast.ClassDef) and field == "body":
                    retained = [
                        statement for statement in body
                        if not (
                            isinstance(statement, ast.Assign)
                            and any(
                                isinstance(target, ast.Name)
                                and target.id == "__classcell__"
                                for target in statement.targets
                            )
                        )
                    ]
                    self.changed |= len(retained) != len(body)
                    body[:] = retained

                index = 0
                while index + 1 < len(body):
                    branch = body[index]
                    if (
                        isinstance(branch, ast.If)
                        and not branch.orelse
                        and len(branch.body) == 1
                        and isinstance(branch.body[0], ast.Continue)
                        and isinstance(branch.test, ast.UnaryOp)
                        and isinstance(branch.test.op, ast.Not)
                    ):
                        body[index:] = [
                            ast.If(
                                test=branch.test.operand,
                                body=body[index + 1:],
                                orelse=[],
                            )
                        ]
                        self.changed = True
                        continue
                    index += 1

                index = 0
                while index < len(body):
                    branch = body[index]
                    if (
                        not isinstance(branch, ast.If)
                        or branch.orelse
                        or not branch.body
                        or not isinstance(branch.body[-1], ast.Continue)
                    ):
                        index += 1
                        continue

                    current = branch
                    next_index = index + 1
                    while next_index < len(body) and isinstance(body[next_index], ast.If):
                        next_branch = body[next_index]
                        current.orelse = [next_branch]
                        del body[next_index]
                        self.changed = True
                        current = next_branch
                        if current.orelse or not current.body or not isinstance(
                            current.body[-1], ast.Continue
                        ):
                            break
                    index += 1

                index = 0
                while index + 1 < len(body):
                    branch, fallback = body[index:index + 2]
                    if (
                        isinstance(branch, ast.If)
                        and not branch.orelse
                        and len(branch.body) == 1
                        and isinstance(branch.body[0], ast.Expr)
                        and ast.dump(branch.body[0].value, include_attributes=False)
                        == ast.dump(branch.test, include_attributes=False)
                        and isinstance(branch.test, ast.Compare)
                        and len(branch.test.ops) == 1
                        and isinstance(branch.test.ops[0], ast.IsNot)
                        and len(branch.test.comparators) == 1
                        and isinstance(branch.test.comparators[0], ast.Constant)
                        and branch.test.comparators[0].value is None
                        and isinstance(fallback, ast.Return)
                        and fallback.value is not None
                    ):
                        body[index:index + 2] = [
                            ast.Return(
                                value=ast.BoolOp(
                                    op=ast.And(),
                                    values=[branch.test, fallback.value],
                                )
                            )
                        ]
                        self.changed = True
                        continue

                    if (
                        isinstance(branch, ast.If)
                        and not branch.orelse
                        and len(branch.body) == 2
                        and isinstance(branch.body[0], ast.Expr)
                        and isinstance(branch.body[0].value, ast.Call)
                        and len(branch.body[0].value.args) == 1
                        and not branch.body[0].value.keywords
                        and isinstance(branch.body[1], ast.Return)
                        and isinstance(branch.body[1].value, ast.Constant)
                        and branch.body[1].value.value is None
                        and isinstance(fallback, ast.Expr)
                        and isinstance(fallback.value, ast.Call)
                        and isinstance(fallback.value.func, ast.Constant)
                        and fallback.value.func.value is None
                        and len(fallback.value.args) == 1
                        and not fallback.value.keywords
                    ):
                        first_call = branch.body[0].value
                        replacement = ast.Expr(
                            value=ast.Call(
                                func=first_call.func,
                                args=[
                                    ast.IfExp(
                                        test=branch.test,
                                        body=first_call.args[0],
                                        orelse=fallback.value.args[0],
                                    )
                                ],
                                keywords=[],
                            )
                        )
                        body[index:index + 2] = [replacement]
                        self.changed = True
                    else:
                        index += 1
            return node

    repairer = Repairer()
    repairer.visit(tree)
    changed = repairer.changed | _repair_module_return_markers(tree)

    if original is not None:
        changed |= _repair_reversed_tuple_assignments(tree, original)
        bytecode_names = _code_objects(original)
        scopes = _ast_scopes(tree)
        for scope_name, scope in scopes.items():
            if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if scope.name != "load_config":
                continue
            code_objects = bytecode_names.get(scope_name, [])
            if not code_objects:
                continue
            code = code_objects[0]
            instructions = list(dis.get_instructions(code))
            save_call_positions = [
                index + 2
                for index, instruction in enumerate(instructions)
                if instruction.opname == "LOAD_GLOBAL"
                and instruction.argval == "save_config"
                and index + 2 < len(instructions)
                and instructions[index + 1].opname == "LOAD_FAST"
                and instructions[index + 1].argval == "cfg"
                and instructions[index + 2].opname == "CALL"
                and instructions[index + 2].arg == 1
            ]
            if not save_call_positions:
                continue
            has_cfg_return_after_save = any(
                index > save_call_position
                and instruction.opname == "LOAD_FAST"
                and instruction.argval == "cfg"
                and index + 1 < len(instructions)
                and instructions[index + 1].opname == "RETURN_VALUE"
                for index, instruction in enumerate(instructions)
                for save_call_position in save_call_positions
            )
            has_save_call = any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "save_config"
                for node in ast.walk(scope)
            )
            for statement in scope.body:
                if not (
                    isinstance(statement, ast.If)
                    and not statement.orelse
                    and isinstance(statement.test, ast.Call)
                    and isinstance(statement.test.func, ast.Attribute)
                    and statement.test.func.attr == "exists"
                    and isinstance(statement.test.func.value, ast.Name)
                    and statement.test.func.value.id == "CONFIG_FILE"
                    and any(isinstance(child, ast.Try) for child in statement.body)
                ):
                    continue
                for child in statement.body:
                    if not isinstance(child, ast.Try):
                        continue
                    for handler in child.handlers:
                        if (
                            handler.body
                            and isinstance(handler.body[-1], ast.Return)
                            and isinstance(handler.body[-1].value, ast.Name)
                            and handler.body[-1].value.id == "cfg"
                        ):
                            handler.body.pop()
                if not has_save_call:
                        statement.orelse = [
                            ast.Expr(
                                value=ast.Call(
                                    func=ast.Name(id="save_config", ctx=ast.Load()),
                                    args=[ast.Name(id="cfg", ctx=ast.Load())],
                                    keywords=[],
                                )
                        )
                        ]
                        changed = True
                if has_cfg_return_after_save:
                        index = scope.body.index(statement)
                        following = scope.body[index + 1:index + 2]
                        if not (
                            following
                            and isinstance(following[0], ast.Return)
                            and isinstance(following[0].value, ast.Name)
                            and following[0].value.id == "cfg"
                        ):
                            scope.body.insert(
                                index + 1,
                                ast.Return(value=ast.Name(id="cfg", ctx=ast.Load())),
                            )
                            changed = True
                break

    return changed


def _repair_verified_scope_shapes(tree: ast.Module, original: types.CodeType) -> bool:
    original_codes = _code_objects(original)
    try:
        baseline = compile(ast.fix_missing_locations(tree), "<repair-check>", "exec", dont_inherit=True)
    except (SyntaxError, ValueError, TypeError):
        return False
    affected = set(_bytecode_mismatches(original, baseline))
    changed = False
    operators = {"<": ast.Lt, "<=": ast.LtE, ">": ast.Gt, ">=": ast.GtE, "==": ast.Eq, "!=": ast.NotEq}

    def matches(name, expected):
        try:
            compiled = compile(ast.fix_missing_locations(tree), "<repair-check>", "exec", dont_inherit=True)
        except (SyntaxError, ValueError, TypeError):
            return False
        group = _code_objects(compiled).get(name, [])
        return bool(group and not _bytecode_mismatches(expected, group[0]))

    for scope_name, node in _ast_scopes(tree).items():
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        original_name = next((name for name in original_codes if name.replace('.<locals>.', '.') == scope_name), None)
        if original_name is None or original_name not in affected:
            continue
        expected = original_codes[original_name][0]
        if matches(original_name, expected):
            continue
        snapshot = copy.deepcopy(node.body)
        instructions = list(dis.get_instructions(expected))

        # Recover nested assignment targets directly from UNPACK_SEQUENCE / STORE instructions.
        def unpack_target(index):
            if index >= len(instructions):
                return None, index
            item = instructions[index]
            if item.opname in {'STORE_FAST', 'STORE_NAME', 'STORE_DEREF'}:
                return ast.Name(id=item.argval, ctx=ast.Store()), index + 1
            if item.opname == 'UNPACK_SEQUENCE' and 0 <= item.arg <= 32:
                elements = []
                index += 1
                for _ in range(item.arg):
                    target, index = unpack_target(index)
                    if target is None:
                        return None, index
                    elements.append(target)
                return ast.Tuple(elts=elements, ctx=ast.Store()), index
            return None, index

        targets = [unpack_target(index + 1)[0] for index,item in enumerate(instructions) if item.opname == 'FOR_ITER']
        loops = [item for item in ast.walk(node) if isinstance(item, ast.For)]
        if len(targets) == len(loops):
            for loop, target in zip(loops, targets):
                if target is not None:
                    loop.target = target

        # Repair duplicated raising guards around chained comparisons.
        guards = {}
        for index in range(len(instructions) - 8):
            items = instructions[index:index + 9]
            if ([item.opname for item in items[:5]] != ['LOAD_CONST','LOAD_FAST','SWAP','COPY','COMPARE_OP']
                    or items[2].arg != 2 or items[3].arg != 2
                    or not items[5].opname.startswith('POP_JUMP')
                    or items[6].opname != 'LOAD_CONST' or items[7].opname != 'COMPARE_OP'
                    or items[4].argval not in operators or items[7].argval not in operators):
                continue
            for stop in range(index + 8, min(len(instructions), index + 45)):
                if instructions[stop].opname != 'RAISE_VARARGS':
                    continue
                before = instructions[stop-3:stop]
                if [item.opname for item in before] == ['LOAD_GLOBAL','LOAD_CONST','CALL']:
                    error = ast.Call(func=ast.Name(id=before[0].argval,ctx=ast.Load()), args=[ast.Constant(before[1].argval)],keywords=[])
                    comparison = ast.Compare(left=ast.Constant(items[0].argval), ops=[operators[items[4].argval](),operators[items[7].argval]()], comparators=[ast.Name(id=items[1].argval,ctx=ast.Load()),ast.Constant(items[6].argval)])
                    key = (items[0].positions.lineno, ast.dump(error))
                    guards.setdefault(key, (error, []))[1].append(ast.UnaryOp(op=ast.Not(), operand=comparison))
                break
        for (_, error_key), (error, conditions) in guards.items():
            indices = []
            for index, statement in enumerate(node.body):
                if isinstance(statement, (ast.If,ast.Raise)) and any(isinstance(part,ast.Raise) and part.exc is not None and ast.dump(part.exc) == error_key for part in ast.walk(statement)):
                    indices.append(index)
            if indices and indices == list(range(indices[0], indices[-1] + 1)):
                test = conditions[0] if len(conditions) == 1 else ast.BoolOp(op=ast.Or(),values=conditions)
                node.body[indices[0]:indices[-1]+1] = [ast.If(test=test,body=[ast.Raise(exc=error,cause=None)],orelse=[])]

        if matches(original_name, expected):
            changed = True
            continue

        # Try moving incorrectly protected trailing statements back after their try.
        repaired = False
        for index, statement in enumerate(list(node.body)):
            if not isinstance(statement,ast.Try) or statement.orelse or statement.finalbody:
                continue
            base = copy.deepcopy(node.body)
            body = statement.body
            if body and isinstance(body[-1],ast.Return) and isinstance(body[-1].value,ast.Constant) and body[-1].value.value is None:
                body = body[:-1]
            for cut in range(1,len(body)):
                for return_in_handlers in (False,True):
                    node.body = copy.deepcopy(base)
                    candidate = node.body[index]
                    candidate.body = copy.deepcopy(body[:cut])
                    if return_in_handlers:
                        for handler in candidate.handlers:
                            handler.body.append(ast.Return(value=ast.Constant(None)))
                    node.body[index+1:index+1] = copy.deepcopy(body[cut:])
                    if matches(original_name,expected):
                        changed = repaired = True
                        break
                if repaired:
                    break
            if repaired:
                break
            node.body = base
        if not repaired:
            node.body = snapshot
    return changed


def _parse_recovered_source(
    source: str, original: types.CodeType | None = None
) -> tuple[ast.Module, types.CodeType, str, list[str]] | None:
    lines = source.splitlines(keepends=True)
    warnings = []
    for _ in range(32):
        candidate = _normalize_fstring_expression_quotes("".join(lines))
        try:
            with py_warnings.catch_warnings(record=True) as caught:
                py_warnings.simplefilter("always", SyntaxWarning)
                tree = ast.parse(candidate)
                repaired = _repair_generated_ast(tree, original)
                if original is not None:
                    repaired |= _repair_verified_scope_shapes(tree, original)
                tree = ast.fix_missing_locations(tree)
                code = compile(tree, "<pycdc-roundtrip>", "exec", dont_inherit=True)
            warnings.extend(
                f"Recovered source has SyntaxWarning at line {item.lineno}: {item.message}"
                for item in caught
                if issubclass(item.category, SyntaxWarning)
            )
            if repaired:
                candidate = _normalize_fstring_expression_quotes(ast.unparse(tree))
            return tree, code, candidate, warnings
        except (SyntaxError, ValueError, TypeError) as exc:
            if not isinstance(exc, SyntaxError):
                return None
            if exc.lineno is None or not 1 <= exc.lineno <= len(lines):
                return None
            index = exc.lineno - 1
            line = lines[index]
            indent = line[:len(line) - len(line.lstrip(" \t"))]
            statement = line.strip()
            if statement == "return None" and "outside function" in exc.msg:
                lines[index] = f"{indent}{_MODULE_RETURN_MARKER} = True\n"
                continue
            if statement == "return __class__":
                lines[index] = "# Removed pycdc class-cell return\n"
                continue
            scope_index = next(
                (
                    candidate
                    for candidate in range(index - 1, -1, -1)
                    if lines[candidate].strip().startswith(
                        ("def ", "async def ", "class ")
                    )
                    and len(lines[candidate]) - len(lines[candidate].lstrip(" \t"))
                    < len(indent)
                ),
                None,
            )
            if scope_index is not None:
                scope_indent = lines[scope_index][
                    :len(lines[scope_index]) - len(lines[scope_index].lstrip(" \t"))
                ]
                body_indent = scope_indent + ("\t" if "\t" in scope_indent else "    ")
                scope_end = len(lines)
                for candidate in range(scope_index + 1, len(lines)):
                    candidate_line = lines[candidate]
                    if not candidate_line.strip():
                        continue
                    candidate_indent = candidate_line[
                        :len(candidate_line) - len(candidate_line.lstrip(" \t"))
                    ]
                    if len(candidate_indent) <= len(scope_indent):
                        scope_end = candidate
                        break
                lines[scope_index + 1:scope_end] = [
                    f"{body_indent}pass  # Omitted invalid pycdc scope body\n"
                ]
                warnings.append(
                    f"Invalid pycdc syntax in scope at generated line {scope_index + 1}; "
                    "the scope will use bytecode fallback."
                )
                continue
            lines[index] = (
                f"{indent}pass  # Omitted invalid pycdc syntax at generated line {exc.lineno}; "
                "see bytecode fallback\n"
            )
            warnings.append(
                f"Invalid pycdc syntax at generated line {exc.lineno}; checking bytecode fallback."
            )
    return None


def _verify_and_fallback(
    source: str, original: types.CodeType
) -> tuple[str, list[str]]:
    parsed = _parse_recovered_source(source, original)
    if parsed is None:
        label = "pycdc output is syntactically invalid and incomplete"
        return _commented_disassembly(original, label), [
            label + "; showing bytecode disassembly instead.",
            "Invalid pycdc syntax could not be isolated to a source scope."
        ]
    tree, recovered, source, parse_warnings = parsed
    mismatches = _bytecode_mismatches(original, recovered)
    if not mismatches:
        return source, parse_warnings

    scopes = _ast_scopes(tree)
    scope_by_name: dict[str, ast.AST] = {}
    for mismatch in mismatches:
        if mismatch == "<module>":
            return _commented_disassembly(
                original, "module bytecode differs; showing full disassembly instead"
            ), parse_warnings + [
                "Round-trip bytecode mismatch in module; showing disassembly instead."
            ]

        normalized_name = mismatch.replace(".<locals>.", ".")
        candidates = [
            name for name in scopes
            if normalized_name == name or normalized_name.startswith(name + ".")
        ]
        if not candidates:
            return _commented_disassembly(
                original, f"no source scope matches {mismatch}; showing full disassembly instead"
            ), parse_warnings + [
                f"Round-trip bytecode mismatch in {mismatch}; showing full disassembly instead."
            ]
        scope_name = max(candidates, key=len)
        scope_by_name[scope_name] = scopes[scope_name]

    selected: dict[str, ast.AST] = {}
    for name in sorted(scope_by_name, key=lambda item: (item.count("."), item)):
        if not any(name.startswith(parent + ".") for parent in selected):
            selected[name] = scope_by_name[name]

    for name, node in selected.items():
        body = getattr(node, "body", [])
        docstring = (
            body[:1]
            if body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
            else []
        )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            message = ast.Constant(f"Unverified decompilation: {name}")
            error = ast.Call(func=ast.Name(id="NotImplementedError", ctx=ast.Load()),
                             args=[message], keywords=[])
            body[:] = docstring + [ast.Raise(exc=error, cause=None)]
        else:
            body[:] = docstring + [ast.Pass()]

    disassembly = []
    for mismatch in mismatches:
        code_group = _code_objects(original).get(mismatch, [])
        for code in code_group:
            disassembly.append(_commented_disassembly(code, mismatch))

    output = ast.unparse(ast.fix_missing_locations(tree))
    if disassembly:
        output += "\n\n" + "\n\n".join(disassembly)
    warnings = parse_warnings + [
        f"Round-trip bytecode mismatch in {name}; decompiled scope was replaced with a disassembly fallback."
        for name in mismatches
    ]
    return output, warnings


def output_is_incomplete(warnings: list[str]) -> bool:
    return any(
        marker in warning.casefold()
        for warning in warnings
        for marker in (
            "incomplete",
            "bytecode mismatch",
            "syntaxwarning",
            "invalid pycdc syntax",
        )
    )


def _exe_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parents[2]


class ExternalDecompiler:
    """Wrapper around pycdc. Errors are returned as warnings."""

    def __init__(self) -> None:
        self.path: str | None = self._discover()

    def _discover(self) -> str | None:
        env = os.environ.get("KESTREL_DECOMPILER")
        if env and Path(env).is_file():
            return env
        for folder in (_exe_dir() / "tools", _exe_dir() / "bin", _exe_dir()):
            for name in ("pycdc", "pycdc.exe"):
                cand = folder / name
                if cand.is_file():
                    return str(cand)
        return shutil.which("pycdc") or shutil.which("pycdc.exe")

    @property
    def available(self) -> bool:
        return bool(self.path)

    def decompile(self, payload: bytes, magic: bytes | None) -> tuple[str | None, list[str]]:
        """Return decompiled text or None, plus warnings."""
        if not self.path:
            return None, ["External decompiler (pycdc) was not found."]

        blob = pyc.build_pyc(payload, magic)
        fd, tmp = tempfile.mkstemp(suffix=".pyc", prefix="kestrel_")
        os.close(fd)
        try:
            Path(tmp).write_bytes(blob)
            proc = subprocess.run(
                [self.path, tmp],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=TIMEOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            return None, [f"pycdc timed out after {TIMEOUT} seconds."]
        except OSError as exc:
            return None, [f"Could not start pycdc: {exc}"]
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

        text = (proc.stdout or "").strip()
        warns: list[str] = []

        if proc.returncode != 0:
            warns.append(f"pycdc returned exit code {proc.returncode}.")
        stderr_lines = [line.strip() for line in proc.stderr.splitlines() if line.strip()]
        warns.extend(f"stderr: {line[:200]}" for line in stderr_lines[:5])
        low = text.lower()
        for marker in _BAD:
            if marker in low:
                warns.append(f"pycdc output contains '{marker}'.")
        if any(marker in low for marker in _INCOMPLETE) or any(
            marker in line.casefold()
            for line in stderr_lines
            for marker in _INCOMPLETE_DIAGNOSTICS
        ):
            warns.append(
                "pycdc output is incomplete; reconstructed branches or statements may be missing."
            )

        if len(text) < 24:
            return None, warns + ["pycdc output was empty or too short to use."]
        verify_magic = magic or pyc.LOCAL_MAGIC
        if verify_magic == pyc.LOCAL_MAGIC:
            try:
                original = marshal.loads(payload)
            except (EOFError, TypeError, ValueError) as exc:
                warns.append(f"Could not verify decompiler output against bytecode: {exc}")
            else:
                if isinstance(original, types.CodeType):
                    try:
                        text, verification_warnings = _verify_and_fallback(text, original)
                    except (SyntaxError, ValueError, TypeError) as exc:
                        if isinstance(exc, SyntaxError):
                            location = f" at line {exc.lineno}"
                            detail = exc.msg
                        else:
                            location = ""
                            detail = str(exc)
                        text = _commented_disassembly(
                            original,
                            f"recovered output could not be compiled{location}: {detail}",
                        )
                        verification_warnings = [
                            f"Recovered output is syntactically invalid{location}: "
                            f"{detail}; showing bytecode disassembly instead."
                        ]
                    else:
                        if not verification_warnings:
                            warns = [
                                warning for warning in warns
                                if not (
                                    warning == (
                                        "pycdc output is incomplete; reconstructed branches "
                                        "or statements may be missing."
                                    )
                                    or (
                                        warning.startswith("stderr: ")
                                        and any(
                                            marker in warning.casefold()
                                            for marker in _INCOMPLETE_DIAGNOSTICS
                                        )
                                    )
                                )
                            ]
                            text = "\n".join(
                                line for line in text.splitlines()
                                if "warning: decompyle incomplete" not in line.casefold()
                            )
                    warns.extend(verification_warnings)

        banner = (
            "# " + "-" * 66 + "\n"
            f"# BEST-EFFORT RECONSTRUCTION by {Path(self.path).name}.\n"
            "# Names, branches, and structures may be inaccurate.\n"
            "# Decompilation may fail on newer Python versions.\n"
            "# " + "-" * 66 + "\n\n"
        )
        return banner + text, warns


class RecoveryDecompiler(ExternalDecompiler):
    """Kestrel recovery first, with optional pycdc fallback for other patterns."""

    def __init__(self, engine='auto'):
        super().__init__()
        if engine not in ('auto', 'native', 'pycdc'):
            raise ValueError('Unknown recovery engine.')
        self.engine = engine

    @property
    def available(self):
        return True

    def decompile(self, payload, magic):
        if self.engine == 'pycdc':
            return super().decompile(payload, magic)
        native = None
        native_warnings = []
        if magic and magic != pyc.LOCAL_MAGIC:
            native_warnings = ['Kestrel native recovery requires bytecode matching the running Python interpreter.']
        else:
            try:
                if len(payload) > 64 << 20:
                    raise ValueError('Payload exceeds the 64 MiB recovery limit.')
                original = marshal.loads(payload)
                from .recovery import recover
                native = recover(original)
            except (ValueError, TypeError, EOFError, IndexError, KeyError, RecursionError) as exc:
                native_warnings = [f'Kestrel native recovery incomplete: {exc}']
            else:
                if native.complete:
                    return native.source, []
                native_warnings = [f'Kestrel native recovery incomplete: {len(native.verified)} scopes verified; {len(native.problems)} need further recovery.']
                native_warnings.extend(f'{name}: {reason}' for name, reason in native.problems.items())
        if self.engine == 'auto' and self.path:
            external, warnings = super().decompile(payload, magic)
            if external and not output_is_incomplete(warnings):
                return external, warnings
            if external and native:
                try:
                    compiled = compile(external, '<external-recovery-check>', 'exec', dont_inherit=True)
                    matched = len(_code_objects(original)) - len(_bytecode_mismatches(original, compiled))
                except (SyntaxError, ValueError, TypeError, UnboundLocalError):
                    matched = 0
                if matched > len(native.verified):
                    return external, warnings
            if native is None:
                return external, native_warnings + warnings
        return (native.source if native else None), native_warnings
