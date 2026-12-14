import dis
import unittest
from kestrel.core.explain import explain_block
from kestrel.core.flow import control_flow


class ExplanationTests(unittest.TestCase):
    def test_constant_maps_lists_and_named_functions_are_explained(self):
        lines=self.explain("settings={'a':1,'b':2}\ntools=['pen','text','line']\ndef capture():\n pass\n")
        self.assertFalse(any('Performs BUILD_CONST_KEY_MAP' in s or 'Performs LIST_EXTEND' in s for s in lines))
        self.assertTrue(any("Creates function 'capture'" in s for s in lines))
        self.assertTrue(any("Sets variable 'tools' to list containing" in s for s in lines))

    def explain(self, source):
        return explain_block(list(dis.get_instructions(compile(source, "sample", "exec", dont_inherit=True))))

    def test_constant_assignment_has_type_and_value(self):
        self.assertIn("Sets variable 'x' to integer 10.", self.explain("x = 10"))
        self.assertIn("Sets variable 'enabled' to boolean True.", self.explain("enabled = True"))

    def test_arithmetic_and_import(self):
        lines = self.explain("import math\nx = a + b")
        self.assertIn("Imports module 'math'.", lines)
        self.assertFalse(any("Sets variable 'math'" in line for line in lines))
        self.assertTrue(any("variable 'a' + variable 'b'" in line for line in lines))

    def test_imports_and_aliases_are_single_actions(self):
        cases = {
            "import math as maths": ["Imports module 'math' as 'maths'."],
            "from pathlib import Path, PurePath as Pure": [
                "Imports 'Path' from module 'pathlib'.",
                "Imports 'PurePath' from module 'pathlib' as 'Pure'."],
            "from .helpers import work": ["Imports 'work' from module '.helpers'."],
            "import os.path": ["Imports module 'os.path'."],
            "import os.path as path": ["Imports 'path' from module 'os'."],
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                lines = self.explain(source)
                self.assertEqual([line for line in lines if not line.startswith('Returns ')], expected)

    def test_import_from_preserves_module_and_unknown_source(self):
        from types import SimpleNamespace as I
        instruction = I(opname='IMPORT_FROM', argval='Path', arg=0)
        lines, stack = explain_block([instruction], ["imported module 'pathlib'"], True)
        self.assertIn("Imports 'Path' from module 'pathlib'.", lines)
        self.assertEqual(stack[0], "imported module 'pathlib'")
        self.assertEqual(len(stack), 2)
        self.assertIn('module carried into this block', explain_block([instruction])[0])

    def test_every_graph_block_has_an_explanation(self):
        code = compile("if flag:\n    x = 10\nelse:\n    x = 20", "sample", "exec")
        graph = control_flow(code)
        self.assertTrue(all(block["explanation"] for block in graph["blocks"]))
        self.assertTrue(any("jumps to offset" in line for block in graph["blocks"] for line in block["explanation"]))

    def test_unknown_stack_is_not_invented(self):
        code = compile("x = value", "sample", "exec")
        store = next(i for i in dis.get_instructions(code) if i.opname == "STORE_NAME")
        self.assertIn("carried into this block", explain_block([store])[0])

    def test_call_result_does_not_claim_to_know_callable(self):
        lines = self.explain("x = function(10)")
        self.assertIn("Calls function with integer 10.",lines)
        self.assertIn("Sets variable 'x' to the result of calling function.", lines)

    def test_closure_storage_preserves_existing_stack(self):
        from types import SimpleNamespace as I
        lines, stack = explain_block([I(opname='MAKE_CELL', argval='self', arg=0)], ['integer 10'], True)
        self.assertIn("Prepares shared storage for variable 'self', so nested functions can access it.", lines)
        self.assertEqual(stack, ['integer 10'])

    def test_super_and_chained_widget_methods_are_named(self):
        code = compile('class A(B):\n def __init__(self):\n  super().__init__()\n  ttk.Label(self).pack(fill="x")\n', 'sample', 'exec')
        cls = next(c for c in code.co_consts if hasattr(c, 'co_code'))
        method = next(c for c in cls.co_consts if hasattr(c, 'co_code'))
        text = '\n'.join(line for b in control_flow(method)['blocks'] for line in b['explanation'])
        self.assertIn('Calls super().__init__() with no arguments.', text)
        self.assertIn("Calls method 'pack' on the result of calling ttk.Label with fill=text 'x'.", text)
        self.assertNotIn('exact effect is not inferred', text)
        self.assertNotIn('runtime target is unknown', text)

    def test_explicit_super_arguments_and_nested_attributes(self):
        code = compile('class A(B):\n def run(self):\n  super(A, self).run(10)\n  self.widget.button.configure(text="Hi")\n', 'sample', 'exec')
        cls = next(c for c in code.co_consts if hasattr(c, 'co_code'))
        method = next(c for c in cls.co_consts if hasattr(c, 'co_code'))
        text = '\n'.join(line for b in control_flow(method)['blocks'] for line in b['explanation'])
        self.assertIn('Calls super(A, self).run with integer 10.', text)
        self.assertIn('Calls self.widget.button.configure', text)

    def test_exception_handler_and_cleanup_are_explained(self):
        code=compile("try:\n    work()\nexcept ValueError as error:\n    result = error\n", "sample", "exec")
        graph=control_flow(code)
        self.assertTrue(any('except ValueError as error' in block['label'] for block in graph['blocks']))
        text='\n'.join(line for block in graph['blocks'] for line in block['explanation'])
        self.assertIn('Checks whether the raised exception matches',text)
        self.assertIn('restores the previous exception state',text)
        self.assertIn('Re-raises the active exception',text)
        self.assertFalse(any('Performs '+name in text for name in ('PUSH_EXC_INFO','CHECK_EXC_MATCH','COPY','POP_EXCEPT')))
        self.assertTrue(all(edge.get('explanation') for edge in graph['edges']))

    def test_no_operation_is_plain(self):
        from types import SimpleNamespace
        lines=explain_block([SimpleNamespace(opname='NOP',argval=None,arg=None)])
        self.assertIn('Does nothing here',lines[0])

    def test_swap_and_unpack_preserve_known_values(self):
        from types import SimpleNamespace as I
        lines=explain_block([I(opname='SWAP',argval=2,arg=2), I(opname='STORE_FAST',argval='p',arg=0), I(opname='STORE_FAST',argval='n',arg=1)], ['integer 10','integer 20'])
        self.assertIn("Sets variable 'p' to integer 10.",lines)
        self.assertIn("Sets variable 'n' to integer 20.",lines)
        lines=explain_block([I(opname='UNPACK_SEQUENCE',argval=2,arg=2), I(opname='STORE_FAST',argval='n',arg=0), I(opname='STORE_FAST',argval='p',arg=1)], ['tuple (10, 20)'])
        self.assertIn("Sets variable 'n' to constant 10.",lines)
        self.assertIn("Sets variable 'p' to constant 20.",lines)

    def test_loop_arrows_explain_body_and_exit(self):
        code=compile("for item in values:\n    result = item", "sample", "exec")
        graph=control_flow(code)
        loop=next(b for b in graph['blocks'] if any(i['opname']=='FOR_ITER' for i in b['instructions']))
        edges=[e for e in graph['edges'] if e['source']==loop['id']]
        self.assertTrue(any('no loop items' in e['explanation'].lower() for e in edges))
        self.assertTrue(any('loop body runs' in e['explanation'] for e in edges))

    def test_main_call_is_short_and_readable(self):
        lines=self.explain('main()')
        self.assertIn('Calls main() with no arguments.',lines)
        self.assertIn('Ignores the returned value.',lines)

    def test_cleanup_pattern_is_summarized(self):
        code=compile('try:\n    work()\nexcept ValueError:\n    recover()','sample','exec')
        graph=control_flow(code)
        cleanup=next(b for b in graph['blocks'] if [i['opname'] for i in b['instructions']]==['COPY','POP_EXCEPT','RERAISE'])
        self.assertIn('Restores the previous exception state, then re-raises the active exception.',cleanup['explanation'])

    def test_class_defaults_annotations_keyword_calls_and_subscription(self):
        code=compile("class Config:\n    threads: int = 20\n    proxies: dict = field(default_factory=dict)\n    ua: str = UA_POOL[0]\n",'sample','exec',dont_inherit=True)
        class_code=next(c for c in code.co_consts if hasattr(c,'co_code'))
        graph=control_flow(class_code)
        text='\n'.join(line for b in graph['blocks'] for line in b['explanation'])
        self.assertIn("Annotates 'threads' with type 'int'.",text)
        self.assertIn('default_factory=',text)
        self.assertIn("item at integer 0 in variable 'UA_POOL'",text)
        self.assertFalse(any('Performs '+name in text for name in ['SETUP_ANNOTATIONS','STORE_SUBSCR','BINARY_SUBSCR','KW_NAMES']))


class UnpackedCallTests(__import__('unittest').TestCase):
    def test_star_args_and_keywords(self):
        import dis
        from kestrel.core.explain import explain_block
        for source, keywords in [('fn(*args)',False),('fn(*args, **kwargs)',True)]:
            text='\n'.join(explain_block(dis.get_instructions(compile(source,'fixture','exec'))))
            self.assertIn('Calls fn with positional arguments unpacked from',text)
            self.assertEqual('keyword arguments unpacked from' in text,keywords)
            self.assertNotIn('inspect bytecode for the exact callable',text)

    def test_pyarmor_marker_is_opaque_not_unknown_function(self):
        from types import SimpleNamespace
        from kestrel.core.explain import explain_block
        instructions=[SimpleNamespace(opname='CALL_FUNCTION_EX',arg=0,argval=0)]
        text='\n'.join(explain_block(instructions,["text '__pyarmor_enter_123__'","tuple containing protection metadata"]))
        self.assertIn('opaque PyArmor protection hook',text)
        self.assertIn('enters the protected function',text)
