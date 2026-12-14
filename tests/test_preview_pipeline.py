import dis
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PIL import Image
from kestrel.core.images import inspect_image, preview_image
from kestrel.core.explain import explain_block
from kestrel.core.obfuscation import inspect_obfuscation

class PreviewPipelineTests(unittest.TestCase):
    def test_large_dimensions_downscaled_original_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'large.png'
            Image.new('RGB',(4200,4100),'red').save(path)
            original=path.read_bytes()
            data, details=preview_image(path)
            self.assertEqual((details['width'],details['height']),(4200,4100))
            self.assertLessEqual(max(details['preview_width'],details['preview_height']),2048)
            self.assertTrue(details['downscaled'])
            self.assertEqual(path.read_bytes(),original)
            cropped, details=preview_image(path,(10,20,110,120))
            self.assertEqual(details['preview_width'],100)
            with patch('kestrel.core.images.MAX_FILE',1):
                result=inspect_image(path)
            self.assertEqual(result[3]['SHA-256'],hashlib.sha256(original).hexdigest())
            self.assertTrue(result[2])
            self.assertEqual(result[1][0].payload,b'')
            self.assertEqual(result[1][0].size,len(original))

    def test_class_builder(self):
        lines=explain_block(dis.get_instructions(compile('class Inplace(object): pass','sample','exec')))
        self.assertTrue(any("Creates class 'Inplace'" in line for line in lines))
        self.assertFalse(any('Performs LOAD_BUILD_CLASS' in line for line in lines))

    def test_static_plugins_never_execute(self):
        result=inspect_obfuscation(b"__pyarmor__ = None\nx=base64.b64decode('aGVsbG8=')\nraise RuntimeError('never execute')")
        self.assertEqual(result['plugins'][0]['plugin'],'pyarmor')
        self.assertEqual(result['decoded_literals'][0]['text_preview'],'hello')
        self.assertFalse(result['input_executed'])
        self.assertEqual(inspect_obfuscation(b"eval(input())")['decoded_literals'],[])
