"""Literal-value edits that preserve surrounding source and never evaluate calls."""
import ast
from dataclasses import dataclass


@dataclass(frozen=True)
class Value:
    name: str
    scope: str
    text: str
    start: int
    end: int


def editable_values(source):
    lines = source.splitlines(keepends=True)
    positions = [0]
    for line in lines:
        positions.append(positions[-1] + len(line))
    def offset(line, column):
        return positions[line - 1] + len(lines[line - 1].encode('utf-8')[:column].decode('utf-8'))
    values = []
    class Visitor(ast.NodeVisitor):
        scope = ['module']
        def visit_FunctionDef(self, node):
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()
        visit_AsyncFunctionDef = visit_FunctionDef
        visit_ClassDef = visit_FunctionDef
        def assignment(self, node, destinations):
            value = node.value
            if value is None:
                return
            text = ast.get_source_segment(source, value)
            if text is None or len(text) > 2000 or len(values) >= 300:
                return
            try:
                ast.literal_eval(text)
            except (ValueError, SyntaxError):
                return
            values.append(Value(', '.join(ast.unparse(d) for d in destinations), '.'.join(self.scope), text,
                offset(value.lineno, value.col_offset), offset(value.end_lineno, value.end_col_offset)))
        def visit_Assign(self, node):
            self.assignment(node, node.targets)
        def visit_AnnAssign(self, node):
            self.assignment(node, [node.target])
    Visitor().visit(ast.parse(source))
    return values


def change_values(source, changes):
    replacements = []
    allowed = {(v.start, v.end): v for v in editable_values(source)}
    for key, text in changes.items():
        if key not in allowed:
            raise ValueError('The source changed. Reopen the values editor.')
        if len(text) > 2000:
            raise ValueError('A value is too long for quick editing.')
        try:
            ast.literal_eval(text)
        except (SyntaxError, ValueError) as exc:
            raise ValueError('Enter a Python literal: "text", 10, 1.5, True, None, a list or a dictionary.') from exc
        replacements.append((*key, text))
    for start, end, text in sorted(replacements, reverse=True):
        source = source[:start] + text + source[end:]
    compile(source, '<edited-source-check>', 'exec', dont_inherit=True)
    return source
