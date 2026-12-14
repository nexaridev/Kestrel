import unittest
from types import SimpleNamespace
from kestrel.core.refinements import rename_source
from kestrel.core.analysis_index import search_entry,call_graph
from kestrel.core.models import ModuleEntry,Kind

class RefinementIndexTests(unittest.TestCase):
    def test_rename_preserves_text_and_rejects_collisions(self):
        source='value = 10\nprint(value, "value") # value stays\n'
        result=rename_source(source,'value','count')
        self.assertEqual(result['replacements'],2)
        self.assertEqual(result['source'],'count = 10\nprint(count, "value") # value stays\n')
        with self.assertRaises(ValueError):rename_source(source,'value','print')
        with self.assertRaises(ValueError):rename_source(source,'value','if')

    def test_search_opcodes_constants_definitions_and_refs(self):
        e=ModuleEntry('sample',Kind.ENTRYPOINT,'archive',code=compile('import json\nvalue=10\ndef main():\n return value\nmain()\n','fixture','exec'))
        self.assertTrue(list(search_entry(e,'LOAD_GLOBAL')))
        refs=list(search_entry(e,'value',True))
        self.assertTrue(any(r['role']=='write / definition' for r in refs))
        self.assertTrue(any(r['role']=='read / reference' for r in refs))
        self.assertTrue(all('offset' in r and 'scope_name' in r for r in refs))
        graph=call_graph(SimpleNamespace(entries=[e]))
        self.assertTrue(any(r['kind']=='import' for r in graph['edges']))
        self.assertTrue(any(r['kind']=='call' for r in graph['edges']))
        self.assertIn('candidates',graph['confidence'])


class AnalysisGraphCLITests(unittest.TestCase):
    def test_reads_code_from_file_not_only_prepopulated_entry(self):
        import tempfile,marshal,importlib.util,io,json
        from contextlib import redirect_stdout
        from pathlib import Path
        from kestrel.cli import main
        with tempfile.TemporaryDirectory() as folder:
            target=Path(folder)/'sample.pyc'
            target.write_bytes(importlib.util.MAGIC_NUMBER+bytes(12)+marshal.dumps(compile('def main():\n return 1\nmain()\n','fixture','exec')))
            output=io.StringIO()
            with redirect_stdout(output):main(['analysis-graph',str(target)])
            report=json.loads(output.getvalue())
            self.assertTrue(any(e['kind']=='call' for e in report['edges']))
            self.assertEqual(report['skipped_modules'],[])
