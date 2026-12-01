from __future__ import annotations

import importlib.util
import marshal
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from kestrel.core.decompiler import ExternalDecompiler, output_is_incomplete


def compile_module(source: str, filename: str):
    return compile(source, filename, "exec", dont_inherit=True)


class ExternalDecompilerTests(unittest.TestCase):
    def test_continue_outside_loop_is_not_emitted_as_invalid_python(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = "def callback():\n    return 1\n"
        recovered = "def callback():\n    continue\n"
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "continue.py")),
                importlib.util.MAGIC_NUMBER,
            )

        compile_module(text, "recovered.py")
        self.assertNotIn("continue", text)
        self.assertTrue(output_is_incomplete(warnings))

    def test_empty_except_handler_is_repaired_before_compile(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "def load():\n"
            "    try:\n"
            "        return 1\n"
            "    except Exception:\n"
            "        return 0\n"
        )
        recovered = (
            "def load():\n"
            "    try:\n"
            "        return 1\n"
            "    except Exception:\n"
            "        e = None\n"
            "        del e\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "except_handler.py")),
                importlib.util.MAGIC_NUMBER,
            )

        compile_module(text, "recovered.py")
        self.assertIn("DISASSEMBLY FALLBACK", text)
        self.assertTrue(output_is_incomplete(warnings))

    def test_incomplete_pycdc_output_is_reported_as_partial(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout="# WARNING: Decompyle incomplete\npartial source",
            stderr="Warning: Stack history is not empty!\n",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(b"marshal payload", None)

        self.assertIn("WARNING: Decompyle incomplete", text)
        self.assertTrue(output_is_incomplete(warnings))
        self.assertTrue(any("stack history" in warning.casefold() for warning in warnings))

    def test_verified_output_drops_pycdc_stack_warnings(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        source = "def value(x):\n    return x + 1\n"
        result = SimpleNamespace(
            returncode=0,
            stdout=source,
            stderr="Warning: Stack history is not empty!\n",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(source, "sample.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertNotIn("WARNING: Decompyle incomplete", text)

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 f-strings")
    def test_same_quote_fstring_expressions_are_normalized(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = """\
def show(self, error):
    return f"Failed at {self.cfg['hotkey']}: {error}"
"""
        recovered = """\
def show(self, error):
    return f'Failed at {self.cfg['hotkey']}: {error}'
"""
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "fstring_quotes.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertIn('self.cfg["hotkey"]', text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(
            namespace["show"](SimpleNamespace(cfg={"hotkey": "alt+s"}), "boom"),
            "Failed at alt+s: boom",
        )

    def test_unsupported_opcode_diagnostic_marks_output_partial(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout="def f():\n    pass",
            stderr="Unsupported opcode: POP_JUMP_IF_NONE (239)\n",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            _text, warnings = decompiler.decompile(b"marshal payload", None)

        self.assertTrue(output_is_incomplete(warnings))

    def test_syntax_error_in_pycdc_output_marks_it_partial(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout="_mod = lambda key: if key:\n    key\n",
            stderr="",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module("def f(): return 1", "sample.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertTrue(output_is_incomplete(warnings))
        self.assertTrue(any("invalid pycdc syntax" in warning.casefold() for warning in warnings))
        self.assertIn("DISASSEMBLY FALLBACK", text)
        self.assertNotIn("_mod = lambda", text)

    def test_round_trip_mismatch_stubs_only_untrusted_function(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout=(
                "def safe(value):\n"
                "    return value * 2\n\n"
                "def changed(value):\n"
                "    return value - 1\n"
            ),
            stderr="",
        )
        payload = marshal.dumps(compile_module(
            "def safe(value):\n"
            "    return value * 2\n\n"
            "def changed(value):\n"
            "    return value + 1\n",
            "sample.py",
        ))

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertTrue(any("bytecode mismatch in changed" in warning for warning in warnings))
        self.assertTrue(output_is_incomplete(warnings))
        self.assertIn("def safe(value):\n    return value * 2", text)
        self.assertIn("raise NotImplementedError('Unverified decompilation: changed')", text)
        self.assertIn("DISASSEMBLY FALLBACK: changed", text)

    def test_matching_round_trip_does_not_add_a_warning(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        source = "def value(x):\n    return x + 1\n"
        result = SimpleNamespace(returncode=0, stdout=source, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            _text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(source, "sample.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])

    def test_syntax_warnings_from_recovered_source_are_reported(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout="def value():\n    return None()\n",
            stderr="",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            _text, warnings = decompiler.decompile(
                marshal.dumps(compile_module("def value(): return 1\n", "sample.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertTrue(any("syntaxwarning" in warning.casefold() for warning in warnings))
        self.assertTrue(output_is_incomplete(warnings))

    def test_split_conditional_method_call_is_repaired(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "class Cursor:\n"
            "    def set_cursor(self, value):\n"
            "        self.value = value\n"
            "    def set_tool(self, key):\n"
            "        self.set_cursor('hand' if key == 'picker' else 'cross')\n"
        )
        recovered = (
            "class Cursor:\n"
            "    def set_cursor(self, value):\n"
            "        self.value = value\n"
            "    def set_tool(self, key):\n"
            "        if key == 'picker':\n"
            "            self.set_cursor('hand')\n"
            "            return None\n"
            "        None('cross')\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "cursor.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertNotIn("None(", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        cursor = namespace["Cursor"]()
        cursor.set_tool("picker")
        self.assertEqual(cursor.value, "hand")
        cursor.set_tool("pen")
        self.assertEqual(cursor.value, "cross")

    def test_blur_release_else_is_rejoined_with_outer_branch(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "class Overlay:\n"
            "    def release(self, it, rect):\n"
            "        if it.kind == 'blur':\n"
            "            if rect.width() >= 2 and rect.height() >= 2:\n"
            "                self.items.append(it)\n"
            "        elif not (it.kind in ('rect', 'arrow') and it.points[0] == it.points[1]):\n"
            "            self.items.append(it)\n"
        )
        recovered = (
            "class Overlay:\n"
            "    def release(self, it, rect):\n"
            "        if it.kind == 'blur':\n"
            "            if rect.width() >= 2 and rect.height() >= 2:\n"
            "                self.items.append(it)\n"
            "            elif not (it.kind in ('rect', 'arrow') and it.points[0] == it.points[1]):\n"
            "                self.items.append(it)\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "release.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        overlay = namespace["Overlay"]()
        overlay.items = []

        def rect(width: int, height: int) -> SimpleNamespace:
            return SimpleNamespace(width=lambda: width, height=lambda: height)

        pen = SimpleNamespace(kind="pen", points=[1, 2])
        overlay.release(pen, rect(1, 1))
        self.assertEqual(overlay.items, [pen])
        overlay.items.clear()
        blur = SimpleNamespace(kind="blur", points=[1, 2])
        overlay.release(blur, rect(1, 1))
        self.assertEqual(overlay.items, [])
        overlay.release(blur, rect(2, 2))
        self.assertEqual(overlay.items, [blur])
        overlay.items.clear()
        tiny_rect = SimpleNamespace(kind="rect", points=[1, 1])
        overlay.release(tiny_rect, rect(3, 3))
        self.assertEqual(overlay.items, [])

    def test_tail_continue_chain_is_reconstructed_as_elif(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "def collect(items):\n"
            "    result = []\n"
            "    for item in items:\n"
            "        if item.kind == 'pen':\n"
            "            result.append('pen')\n"
            "        elif item.kind == 'marker':\n"
            "            result.append('marker')\n"
            "        elif item.kind == 'num':\n"
            "            result.append('num')\n"
            "    return result\n"
        )
        recovered = (
            "def collect(items):\n"
            "    result = []\n"
            "    for item in items:\n"
            "        if item.kind == 'pen':\n"
            "            result.append('pen')\n"
            "            continue\n"
            "        if item.kind == 'marker':\n"
            "            result.append('marker')\n"
            "            continue\n"
            "        if not item.kind == 'num':\n"
            "            continue\n"
            "        result.append('num')\n"
            "    return result\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "tail_continue.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertIn("elif item.kind == 'marker':", text)
        self.assertIn("elif item.kind == 'num':", text)
        self.assertNotIn("continue", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        values = [SimpleNamespace(kind=kind) for kind in ("pen", "marker", "num", "other")]
        self.assertEqual(namespace["collect"](values), ["pen", "marker", "num"])

    def test_is_not_none_guard_and_return_are_rejoined(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "class Listener:\n"
            "    def is_target(self, key):\n"
            "        ch = getattr(key, 'char', None)\n"
            "        return ch is not None and ch.lower() == self.key\n"
        )
        recovered = (
            "class Listener:\n"
            "    def is_target(self, key):\n"
            "        ch = getattr(key, 'char', None)\n"
            "        if ch is not None:\n"
            "            ch is not None\n"
            "        return ch.lower() == self.key\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "is_target.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        listener = namespace["Listener"]()
        listener.key = "x"
        self.assertFalse(listener.is_target(SimpleNamespace(char=None)))
        self.assertTrue(listener.is_target(SimpleNamespace(char="X")))

    def test_none_classcell_artifact_is_removed(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "class Parent:\n"
            "    def value(self):\n"
            "        return 42\n"
            "class Child(Parent):\n"
            "    def value(self):\n"
            "        return super().value()\n"
        )
        recovered = (
            "class Parent:\n"
            "    def value(self):\n"
            "        return 42\n"
            "class Child(Parent):\n"
            "    def value(self):\n"
            "        return super(__class__, self).value()\n"
            "    __classcell__ = __class__\n"
            "    return __class__\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "classcell.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertNotIn("__classcell__", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["Child"]().value(), 42)

    def test_module_level_return_none_is_removed(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(
            returncode=0,
            stdout=(
                "if __name__ == '__main__':\n"
                "    print('ready')\n"
                "    return None\n"
            ),
            stderr="",
        )

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(
                    "if __name__ == '__main__':\n    print('ready')\n",
                    "sample.py",
                )),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertNotIn("return None", text)
        self.assertIn("print('ready')", text)
        self.assertEqual(warnings, [])

    def test_module_level_return_reconstructs_the_else_branch(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "password = '1234'\n"
            "entered = input('>>> ')\n"
            "if entered == password:\n"
            "    print('correct')\n"
            "else:\n"
            "    print('incorrect')\n"
            "    exit\n"
        )
        recovered = (
            "password = '1234'\n"
            "entered = input('>>> ')\n"
            "if entered == password:\n"
            "    print('correct')\n"
            "    return None\n"
            "print('incorrect')\n"
            "exit\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "password.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertIn("else:", text)
        self.assertIn("    exit", text)
        self.assertNotIn("return None", text)

    def test_invalid_syntax_falls_back_only_for_the_containing_function(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "def safe():\n"
            "    return 42\n\n"
            "def bootstrap():\n"
            "    try:\n"
            "        import encodings\n"
            "    except ImportError:\n"
            "        encodings = None\n"
            "    if encodings:\n"
            "        return True\n"
            "    return False\n"
        )
        recovered = (
            "def safe():\n"
            "    return 42\n\n"
            "def bootstrap():\n"
            "    try:\n"
            "        import encodings\n"
            "    elif encodings:\n"
            "        return True\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "bootstrap.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertTrue(any("bytecode mismatch in bootstrap" in warning for warning in warnings))
        self.assertIn("def safe():\n    return 42", text)
        self.assertIn("raise NotImplementedError('Unverified decompilation: bootstrap')", text)
        self.assertNotIn("DISASSEMBLY FALLBACK: module bytecode", text)

    def test_return_none_inside_function_is_preserved(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        source = "def value():\n    return None\n"
        result = SimpleNamespace(returncode=0, stdout=source, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(source, "sample.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertIn("return None", text)
        self.assertEqual(warnings, [])

    def test_short_output_falls_back_without_marking_partial(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        result = SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(b"marshal payload", None)

        self.assertIsNone(text)
        self.assertFalse(output_is_incomplete(warnings))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_none_jumps_decorators_and_with_blocks(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
import wave
from dataclasses import dataclass

CONFIG = {"hotkey": "<alt>+s", "default_color": "#ff3b30"}

def write_sample(path):
    with wave.open(path, "wb") as output:
        output.writeframes(b"x")

@dataclass
class Settings:
    enabled: bool = True

class Listener:
    def press(self, key):
        if key is None:
            return
        if self.target(key):
            if not self.down:
                if self.mods <= self.held:
                    self.down = True
                    self.hit()
            return None
        return None

get_name = lambda key: (
    getattr(key, "name", None).split("_")[0]
    if getattr(key, "name", None)
    else None
)

def condition_and(a, b):
    if a and b:
        return True
    return False

def condition_or(a, b):
    if a or b:
        return True
    return False

def condition_not_a_and_c(a, c):
    if not a and c:
        return True
    return False

def condition_a_or_not_c(a, c):
    if a or not c:
        return True
    return False

def condition_not_a_or_c(a, c):
    if not a or c:
        return True
    return False

def condition_a_and_not_b(a, b):
    if a and not b:
        return True
    return False

def choose_value(flag):
    if flag:
        value = 10
    else:
        value = 20
    return value

def sum_values(values):
    return sum(values)

class Parent:
    def __init__(self):
        self.parent_ready = True

class Child(Parent):
    def __init__(self, value):
        super().__init__()
        if value is None:
            self.value = 0
        else:
            self.value = value
        self.ready = True
"""
        payload = marshal.dumps(compile_module(source, "sample.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("with wave.open(path, 'wb') as output:", text)
        self.assertIn("@dataclass", text)
        self.assertIn("if key is None:", text)
        self.assertIn("if not self.down and self.mods <= self.held:", text)
        self.assertIn("lambda key:", text)
        self.assertIn("else None", text)
        self.assertIn("CONFIG = {'hotkey': '<alt>+s', 'default_color': '#ff3b30'}", text)
        self.assertNotIn("DISASSEMBLY FALLBACK: Child", text)
        self.assertNotIn("<NODE:", text)

        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(
            namespace["CONFIG"],
            {"hotkey": "<alt>+s", "default_color": "#ff3b30"},
        )
        listener = namespace["Listener"]()
        listener.down = False
        listener.mods = {"ctrl"}
        listener.held = set()
        listener.target = lambda _key: True
        hits: list[str] = []
        listener.hit = lambda: hits.append("hit")
        listener.press("key")
        self.assertEqual(hits, [])
        listener.held.add("ctrl")
        listener.press("key")
        self.assertEqual(hits, ["hit"])
        get_name = namespace["get_name"]
        self.assertEqual(get_name(SimpleNamespace(name="alpha_beta")), "alpha")
        self.assertIsNone(get_name(SimpleNamespace(name=None)))
        for a in (False, True):
            for b in (False, True):
                self.assertEqual(namespace["condition_and"](a, b), a and b)
                self.assertEqual(namespace["condition_or"](a, b), a or b)
                self.assertEqual(namespace["condition_a_and_not_b"](a, b), a and not b)
            for c in (False, True):
                self.assertEqual(namespace["condition_not_a_and_c"](a, c), not a and c)
                self.assertEqual(namespace["condition_a_or_not_c"](a, c), a or not c)
                self.assertEqual(namespace["condition_not_a_or_c"](a, c), not a or c)
        self.assertEqual(namespace["choose_value"](True), 10)
        self.assertEqual(namespace["choose_value"](False), 20)
        self.assertEqual(namespace["sum_values"]([1, 2, 3]), 6)
        child_with_none = namespace["Child"](None)
        self.assertEqual((child_with_none.value, child_with_none.ready), (0, True))
        child_with_value = namespace["Child"](8)
        self.assertEqual((child_with_value.value, child_with_value.ready), (8, True))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_generator_and_inline_list_comprehensions(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def count_kind(items):
    return sum(1 for item in items if item.kind == "num") + 1

def keep_truthy(items):
    item = "outer"
    return [item for item in items if item], item

def flatten(groups):
    return [value for row in groups for value in row if value]

def append_if_truthy(items, current):
    return items + ([current] if current else [])

def count_nested(groups):
    return sum(1 for row in groups for value in row if value)
"""
        payload = marshal.dumps(compile_module(source, "comprehensions.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("for item in items if item.kind == 'num'", text)
        self.assertIn("[ item for item in items if item ]", text)
        self.assertIn("for row in groups for value in row if value", text)
        self.assertIn("items + (", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        items = [
            SimpleNamespace(kind="num"),
            SimpleNamespace(kind="other"),
            SimpleNamespace(kind="num"),
        ]
        self.assertEqual(namespace["count_kind"](items), 3)
        truthy = [items[0], None, items[1]]
        self.assertEqual(namespace["keep_truthy"](truthy), ([items[0], items[1]], "outer"))
        groups = [[1, 2], [], [3]]
        self.assertEqual(namespace["flatten"](groups), [1, 2, 3])
        self.assertEqual(namespace["append_if_truthy"]([1], 2), [1, 2])
        self.assertEqual(namespace["append_if_truthy"]([1], None), [1])
        self.assertEqual(namespace["count_nested"](groups), 3)

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_closure_lambda_preserves_call_stack(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
class Demo:
    def invoke(self, callback):
        return callback()

    def run(self, value):
        return self.invoke(lambda: value)
"""
        payload = marshal.dumps(compile_module(source, "closure_call.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("lambda : value", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["Demo"]().run(42), 42)

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_lambda_varargs_are_preserved(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def connect(slot):
    return lambda *_: slot()
"""
        payload = marshal.dumps(compile_module(source, "lambda_varargs.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("lambda *_:", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        calls: list[str] = []
        callback = namespace["connect"](lambda: calls.append("called"))
        callback(True)
        callback(True, False)
        self.assertEqual(calls, ["called", "called"])

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_nested_class_closure_keeps_class_structure(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def create_class():
    value = 42
    class Nested:
        answer = value
    return Nested
"""
        payload = marshal.dumps(compile_module(source, "nested_class.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("class Nested:", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["create_class"]().answer, 42)

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_staticmethod_decorator_remains_a_function(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
class Listener:
    @staticmethod
    def mod(key):
        name = getattr(key, "name", None)
        return name.split("_")[0] if name else None
"""
        payload = marshal.dumps(compile_module(source, "staticmethod.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("@staticmethod", text)
        self.assertIn("def mod(key):", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["Listener"].mod(SimpleNamespace(name="ctrl_l")), "ctrl")
        self.assertIsNone(namespace["Listener"].mod(SimpleNamespace(name=None)))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_import_from_inside_function(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def root(value):
    from math import sqrt
    return sqrt(value)
"""
        payload = marshal.dumps(compile_module(source, "import_from.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("from math import sqrt", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["root"](81), 9)

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_integral_float_literals_keep_float_type(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = "def values():\n    return (0.0, 1.0, -1.0)\n"
        payload = marshal.dumps(compile_module(source, "float_literals.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        values = namespace["values"]()
        self.assertEqual(values, (0.0, 1.0, -1.0))
        self.assertTrue(all(isinstance(value, float) for value in values))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_class_annotations_do_not_consume_qualname(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
from dataclasses import dataclass

@dataclass
class Item:
    kind: str
    color: int
    width: int
    value: int = 3
"""
        payload = marshal.dumps(compile_module(source, "dataclass_annotations.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertNotIn("width: int = 'Item'", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        item = namespace["Item"]("pen", 0xFF, 5)
        self.assertEqual((item.kind, item.color, item.width, item.value), ("pen", 0xFF, 5, 3))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_function_defaults_keep_their_parameters(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def options(size=("#e8e8e8", 18), then=None, primary=("", False, False),
            *, enabled=True, required, label=None):
    return size, then, primary, enabled, required, label
"""
        payload = marshal.dumps(compile_module(source, "defaults.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("size = ('#e8e8e8', 18)", text)
        self.assertIn("primary = ('', False, False)", text)
        self.assertIn("enabled = True, required, label = None", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(
            namespace["options"](required="provided"),
            (("#e8e8e8", 18), None, ("", False, False), True, "provided", None),
        )

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_try_else_stays_outside_the_try_body(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def load_config(value):
    try:
        cfg = parse(value)
    except ValueError:
        return "invalid"
    else:
        save(cfg)
        return cfg
"""
        payload = marshal.dumps(compile_module(source, "try_else.py"))

        text, warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertEqual(warnings, [])
        self.assertIn("else:", text)

        def parse(value: str) -> str:
            if value == "bad":
                raise ValueError
            return value

        saved: list[str] = []
        namespace: dict[str, object] = {
            "parse": parse,
            "save": saved.append,
        }
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["load_config"]("valid"), "valid")
        self.assertEqual(saved, ["valid"])
        self.assertEqual(namespace["load_config"]("bad"), "invalid")
        self.assertEqual(saved, ["valid"])

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_exception_target_cleanup_is_reconstructed(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = """\
def start(run):
    try:
        run()
    except Exception as error:
        print("failed:", error)
"""
        recovered = """\
def start(run):
    try:
        run()
    except Exception:
        error = None
        print("failed:", error)
        error = None
        del error
        return None
        error = None
        del error
    else:
        return None
"""
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "except_target.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        messages: list[str] = []
        with patch("builtins.print", side_effect=lambda *args: messages.append(" ".join(map(str, args)))):
            namespace["start"](lambda: (_ for _ in ()).throw(ValueError("boom")))
        self.assertEqual(messages, ["failed: boom"])

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_config_missing_file_branch_is_restored(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = """\
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except Exception as error:
            print("config error:", error)
    else:
        save_config(cfg)
    return cfg
"""
        recovered = """\
def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
        except Exception:
            error = None
            print("config error:", error)
            error = None
            del error
            return cfg
            error = None
            del error
        else:
            return cfg
"""
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "config.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        namespace: dict[str, object] = {
            "DEFAULT_CONFIG": {"color": "red"},
            "CONFIG_FILE": SimpleNamespace(
                exists=lambda: False,
                read_text=lambda **_kwargs: "{}",
            ),
            "json": SimpleNamespace(loads=lambda _text: {"color": "blue"}),
        }
        saved: list[dict[str, str]] = []
        namespace["save_config"] = saved.append
        exec(compile_module(text, "recovered.py"), namespace)
        self.assertEqual(namespace["load_config"](), {"color": "red"})
        self.assertEqual(saved, [{"color": "red"}])

        namespace["CONFIG_FILE"] = SimpleNamespace(
            exists=lambda: True,
            read_text=lambda **_kwargs: '{"color": "blue"}',
        )
        self.assertEqual(namespace["load_config"](), {"color": "blue"})
        self.assertEqual(saved, [{"color": "red"}])

    def test_reversed_tuple_assignment_is_restored_from_bytecode(self) -> None:
        decompiler = ExternalDecompiler()
        decompiler.path = "pycdc.exe"
        original = (
            "def combine_points(points):\n"
            "    a, b = points[0], points[1]\n"
            "    return a, b\n\n"
            "def combine_dimensions(widget):\n"
            "    width, height = widget.width(), widget.height()\n"
            "    return width, height\n"
        )
        recovered = (
            "def combine_points(points):\n"
            "    b = points[1]\n"
            "    a = points[0]\n"
            "    return a, b\n\n"
            "def combine_dimensions(widget):\n"
            "    height = widget.height()\n"
            "    width = widget.width()\n"
            "    return width, height\n"
        )
        result = SimpleNamespace(returncode=0, stdout=recovered, stderr="")

        with patch("kestrel.core.decompiler.subprocess.run", return_value=result):
            text, warnings = decompiler.decompile(
                marshal.dumps(compile_module(original, "tuple_assignment.py")),
                importlib.util.MAGIC_NUMBER,
            )

        self.assertEqual(warnings, [])
        self.assertIn("a, b =", text)
        self.assertIn("width, height =", text)
        namespace: dict[str, object] = {}
        exec(compile_module(text, "recovered.py"), namespace)
        widget = SimpleNamespace(width=lambda: 800, height=lambda: 600)
        self.assertEqual(
            namespace["combine_points"](["first", "second"]),
            ("first", "second"),
        )
        self.assertEqual(namespace["combine_dimensions"](widget), (800, 600))

    @unittest.skipUnless(sys.version_info >= (3, 12), "requires Python 3.12 bytecode")
    def test_python312_finally_handler_is_not_mistaken_for_try_else(self) -> None:
        decompiler = ExternalDecompiler()
        if not decompiler.available:
            self.skipTest("pycdc is not installed")
        source = """\
def finish(value):
    try:
        return value
    finally:
        cleanup(value)
"""
        payload = marshal.dumps(compile_module(source, "try_finally.py"))

        text, _warnings = decompiler.decompile(payload, importlib.util.MAGIC_NUMBER)

        self.assertNotIn("\n    else:\n", text)


    def test_nested_enumerate_target_is_restored_and_verified(self):
        from kestrel.core.decompiler import _verify_and_fallback
        original = "def build(fields):\n    for index, (label, value) in enumerate(fields):\n        display(index, label, value)\n"
        damaged = "def build(fields):\n    for label, value in enumerate(fields):\n        display(index, label, value)\n"
        text,warnings = _verify_and_fallback(damaged,compile_module(original,"sample.py"))
        self.assertFalse(warnings)
        self.assertIn("index, (label, value)",text)

    def test_statement_moved_into_try_is_restored_with_handler_return(self):
        from kestrel.core.decompiler import _verify_and_fallback
        original = "def update():\n    try:\n        value = compute()\n    except ValueError as error:\n        report(error)\n        return\n    display(value)\n"
        damaged = "def update():\n    try:\n        value = compute()\n        display(value)\n        return None\n    except ValueError as error:\n        report(error)\n"
        text,warnings = _verify_and_fallback(damaged,compile_module(original,"sample.py"))
        self.assertFalse(warnings)
        self.assertNotIn("DISASSEMBLY FALLBACK",text)

    def test_duplicate_chained_guard_is_restored(self):
        from kestrel.core.decompiler import _verify_and_fallback
        original = "def check(value):\n    if not 1 <= value <= 100:\n        raise ValueError('outside bounds')\n    return value\n"
        damaged = "def check(value):\n    if not 1 <= value or not value <= 100:\n        raise ValueError('outside bounds')\n    raise ValueError('outside bounds')\n    return value\n"
        text,warnings = _verify_and_fallback(damaged,compile_module(original,"sample.py"))
        self.assertFalse(warnings)
        self.assertIn("1 <= value <= 100",text)

    def test_unverified_nested_target_stays_partial(self):
        from kestrel.core.decompiler import _verify_and_fallback
        original = "def build(fields):\n    for index, (label, value) in enumerate(fields):\n        display(index, label, value)\n"
        damaged = "def build(fields):\n    for label, value in enumerate(fields):\n        wrong(index, label, value)\n"
        text,warnings = _verify_and_fallback(damaged,compile_module(original,"sample.py"))
        self.assertTrue(warnings)
        self.assertIn("DISASSEMBLY FALLBACK",text)

if __name__ == "__main__":
    unittest.main()
