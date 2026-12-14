import base64
import json
from pathlib import Path
import struct
import tempfile
import unittest

from kestrel.core.analysis import analyze, RenderTask
from kestrel.core.javascript import inspect_javascript
from kestrel.core.project import save, load


class JavaScriptTests(unittest.TestCase):
    def test_large_asar_and_text_pages(self):
        from kestrel.cli_workbench import text_page
        from kestrel.core.project_export import export_project
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'resources').mkdir()
            size = (64 << 20) + 4
            members = {str(i): {'offset': '0', 'size': 0} for i in range(2001)}
            members['story file.ks'] = {'size': size, 'offset': '0'}
            members['index.js'] = {'size': 3, 'offset': str(size)}
            header = json.dumps({'files': members}).encode()
            header += b' ' * (-len(header) % 4)
            with (root / 'resources/app.asar').open('wb') as f:
                f.write(struct.pack('<4I', 4, 8 + len(header), 4 + len(header), len(header)))
                f.write(header)
                f.seek(size - 4, 1)
                f.write(b'LASTx=1')
            result = analyze(str(root))
            self.assertFalse(result.error)
            self.assertEqual(result.entries[0].name, 'index.js')
            self.assertEqual(len(result.entries), 2003)
            self.assertEqual(text_page(result.entries[-1].payload, 256)['text'], 'LAST')
            result.entries = [result.entries[0], result.entries[-1]]
            export_project(result, root / 'out')
            self.assertEqual((root/'out/app/story file.ks').stat().st_size, size)
            self.assertEqual((root/'out/app/index.js').read_bytes(), b'x=1')

    def test_text_pages_keep_utf8_characters(self):
        from kestrel.cli_workbench import text_page
        raw = b'a' * (262144 - 1) + '猫é'.encode()
        self.assertEqual(text_page(raw, 0)['text'] + text_page(raw, 1)['text'], raw.decode())
        with self.assertRaises(ValueError):
            text_page(raw, -1)

    def test_node_next_project_sources_maps_and_hash_bound_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'package.json').write_text(json.dumps({'name': 'fixture', 'dependencies': {'next': '16'},
                'scripts': {'postinstall': 'NEVER EXECUTE THIS'}}))
            (root / '.next/server').mkdir(parents=True)
            source = root / '.next/server/page.js'
            source.write_text('export function estimate(q){return q*10;}')
            (root / '.next/server/page.js.map').write_text(json.dumps({'version': 3, 'sources': ['../../app/page.tsx'],
                'sourcesContent': ['export default function Page() { return <p>Привіт</p>; }'], 'mappings': ''}), encoding='utf-8')
            (root / 'node_modules').mkdir(); (root / 'node_modules/skip.js').write_text('not part of scan')
            result = analyze(str(root))
            self.assertIsNone(result.error)
            self.assertIn('Next.js', result.format)
            self.assertTrue(any('Привіт' in (e.source or '') for e in result.entries))
            self.assertFalse(any('skip.js' in e.name for e in result.entries))
            project = root / 'state.kestrel.json'
            save(project, root, {})
            # Project documents must not be part of their own input hash.
            self.assertEqual(load(project)['state'], {})
            source.write_text('export const changed = true;')
            with self.assertRaises(ValueError):
                load(project)

    def test_inline_map_preserves_unicode_and_never_fetches_urls(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); source = root / 'bundle.js'
            data = {'version': 3, 'sources': ['https://example.invalid/original.ts'],
                    'sourcesContent': ['const привіт = 10;'], 'mappings': ''}
            source.write_text('console.log(10);\n//# sourceMappingURL=data:application/json;base64,' + base64.b64encode(json.dumps(data).encode()).decode())
            result = inspect_javascript(source)
            self.assertEqual(result[1][1].source, 'const привіт = 10;')
            source.write_text('console.log(10);\n//# sourceMappingURL=https://example.invalid/missing.map')
            self.assertEqual(len(inspect_javascript(source)[1]), 1)

    def test_formatted_view_is_applicable_and_preserves_original(self):
        from kestrel.ui.main_window import available_modes
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'fixture.mjs'
            original = b'export function add(a,b){return a+b;}'
            path.write_bytes(original)
            entry = analyze(str(path)).entries[0]
            self.assertIn('JavaScript / TS', available_modes(entry))
            text, _ = RenderTask(entry, 'javascript', None)._render()
            self.assertIn('\n', text)
            self.assertEqual(path.read_bytes(), original)
            self.assertNotIn('Approx. Python', available_modes(entry))

    def test_asar_resources_offsets_and_bounds(self):
        payload = b'const message = "hello";'
        header = json.dumps({'files': {'main.js': {'offset': '0', 'size': len(payload)},
                                      'external.js': {'unpacked': True}}}).encode()
        padding = (-len(header)) % 4
        header_size = 8 + len(header) + padding
        data = struct.pack('<4I', 4, header_size, header_size - 4, len(header)) + header + b'\0' * padding + payload
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'app.asar'; path.write_bytes(data)
            result = inspect_javascript(path)
            self.assertEqual(result[0], 'Electron ASAR')
            self.assertEqual(result[1][0].payload, payload)
            self.assertEqual(result[1][0].provenance['file_offset'], 8 + header_size)
            self.assertTrue(result[2])
            path.write_bytes(data[:-10])
            with self.assertRaises(ValueError):
                inspect_javascript(path)
