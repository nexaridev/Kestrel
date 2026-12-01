import importlib.util
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(importlib.util.find_spec('mcp'),'optional MCP SDK not installed')
class MCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_tools_and_scope_boundary(self):
        from kestrel.mcp_server import create_server
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'data.bin').write_bytes(b'hello')
            server=create_server(root)
            tools=await server.list_tools()
            self.assertEqual(len(tools),5)
            result=await server.call_tool('read_bytes',{'path':'data.bin','length':2})
            self.assertIn('6865',str(result))
            with self.assertRaises(Exception):
                await server.call_tool('read_bytes',{'path':str(root.parent)})
