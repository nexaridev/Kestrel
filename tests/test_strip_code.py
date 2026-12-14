import unittest
from kestrel.core.strip_code import strip_unused


class StripCodeTests(unittest.TestCase):
    def test_explicit_exports_are_preserved(self):
        result=strip_unused('__all__=["_exported"]\ndef _exported():\n pass\n',closed_world=True)
        self.assertFalse(result['removed'])

    def test_unreachable_private_cycle_is_removed_but_live_calls_remain(self):
        source='def _a():\n return _b()\ndef _b():\n return _a()\ndef _live():\n return 1\ndef main():\n return _live()\nmain()\n'
        result=strip_unused(source)
        self.assertEqual({x['name'] for x in result['removed']},{'_a','_b'})
        self.assertIn('def _live',result['source'])
        self.assertFalse(result['executed'])

    def test_public_functions_preserved_unless_closed_world(self):
        source='def api():\n return 1\n'
        self.assertFalse(strip_unused(source)['removed'])
        self.assertEqual(strip_unused(source,closed_world=True)['removed'][0]['name'],'api')

    def test_callbacks_decorators_and_definition_side_effects_preserved(self):
        source='def _callback():\n pass\ncallbacks=[_callback]\n@register\ndef _plugin():\n pass\ndef _default(value=prepare()):\n pass\nclass C:\n def method(self):\n  return _callback()\n'
        result=strip_unused(source)
        self.assertFalse(result['removed'])
        self.assertIn('def method',result['source'])

    def test_dynamic_lookup_blocks_removal(self):
        result=strip_unused('def _hidden():\n pass\nglobals()[name]()\n',closed_world=True)
        self.assertFalse(result['removed'])
        self.assertTrue(result['warnings'])

    def test_strip_is_syntax_checked_and_never_executes(self):
        result=strip_unused('def _unused():\n pass\nraise RuntimeError("do not run")\n')
        self.assertTrue(result['removed'])
        self.assertIn('raise RuntimeError',result['source'])
