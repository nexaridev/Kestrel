import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from kestrel.core.analysis import analyze


class AndroidTests(unittest.TestCase):
    def test_permissions_and_explicit_component_flags(self):
        with tempfile.TemporaryDirectory() as root:
            apk = Path(root) / 'app.apk'
            with zipfile.ZipFile(apk, 'w') as bundle:
                bundle.writestr('AndroidManifest.xml', '''<manifest package="demo"
                    xmlns:android="http://schemas.android.com/apk/res/android">
                    <uses-permission android:name="android.permission.CAMERA"/>
                    <application android:debuggable="true">
                    <service android:name=".Demo" android:exported="false"/>
                    </application></manifest>''')
                bundle.writestr('lib/x86/demo.so', b'example')
            result = analyze(str(apk))
            self.assertEqual(result.format, 'Android APK')
            info = json.loads(result.entries[0].source)
            self.assertEqual(info['permissions'][0]['name'], 'android.permission.CAMERA')
            self.assertEqual(info['components'][0]['exported'], 'false')
            self.assertEqual(info['native_libraries'], ['lib/x86/demo.so'])

    def test_malformed_manifest_does_not_hide_assets(self):
        with tempfile.TemporaryDirectory() as root:
            apk = Path(root) / 'app.apk'
            with zipfile.ZipFile(apk, 'w') as bundle:
                bundle.writestr('AndroidManifest.xml', bytes([3, 0, 1]))
                bundle.writestr('assets/file.txt', b'hello')
            result = analyze(str(apk))
            self.assertIn('Permissions unavailable', str(result.warnings))
            self.assertEqual(result.entries[-1].source, 'hello')
