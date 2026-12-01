import dis
import unittest
from kestrel.core.explain import explain_block
from kestrel.core.flow import control_flow


class ExplanationTests(unittest.TestCase):
    def explain(self, source):
        return explain_block(list(dis.get_instructions(compile(source, "sample", "exec", dont_inherit=True))))

    def test_constant_assignment_has_type_and_value(self):
        self.assertIn("Sets variable 'x' to integer 10.", self.explain("x = 10"))
        self.assertIn("Sets variable 'enabled' to boolean True.", self.explain("enabled = True"))

    def test_arithmetic_and_import(self):
        lines = self.explain("import math\nx = a + b")
        self.assertIn("Imports module 'math'.", lines)
        self.assertTrue(any("variable 'a' + variable 'b'" in line for line in lines))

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
        self.assertTrue(any("function referenced by variable 'function'" in line for line in lines))
        self.assertIn("Sets variable 'x' to the call result.", lines)
