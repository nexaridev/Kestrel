import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET
from kestrel.core.sandbox import prepare, summarize


class SandboxTests(unittest.TestCase):
    def test_configuration_maps_only_dedicated_session_folders(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            sample=root/'harmless.exe'
            sample.write_bytes(b'not executed fixture')
            config=prepare(sample,root/'sessions',10)
            xml=ET.parse(config).getroot()
            for name in ('Networking','ClipboardRedirection','vGPU','AudioInput','VideoInput','PrinterRedirection'):
                self.assertEqual(xml.findtext(name),'Disable')
            self.assertEqual(xml.findtext('ProtectedClient'),'Enable')
            mappings=xml.findall('./MappedFolders/MappedFolder')
            self.assertEqual(len(mappings),2)
            self.assertEqual(mappings[0].findtext('ReadOnly'),'true')
            self.assertEqual(mappings[1].findtext('ReadOnly'),'false')
            self.assertEqual(mappings[0].findtext('SandboxFolder'),r'C:\KestrelInput')
            for mapping in mappings:
                self.assertTrue(Path(mapping.findtext('HostFolder')).is_relative_to(config.parent))
            self.assertEqual((config.parent/'input/sample.exe').read_bytes(),sample.read_bytes())

    def test_summarizes_observations_without_claiming_safety(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'report.json'
            path.write_text(json.dumps({'schema':1,'file_events':[{'kind':'Created','path':'guest.txt'}],
                'audit_events':[{'id':4688,'fields':{'NewProcessName':'child.exe'}},{'id':5157,'fields':{'Application':'sample.exe','DestAddress':'1.2.3.4'}}]}))
            result=summarize(path)
            self.assertEqual(result['file_event_count'],1)
            self.assertTrue(any('child.exe' in line for line in result['findings']))
            self.assertTrue(any('Connection blocked' in line for line in result['findings']))
            self.assertIn('incomplete',result['limitations'])
