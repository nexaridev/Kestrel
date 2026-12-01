from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from kestrel.core.build import (
    pyinstaller_arguments,
    reserve_build_directory,
    resolve_python_modules,
)


class BuildDirectoryTests(unittest.TestCase):
    def test_build_directory_is_unique_and_preserves_existing_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            first = reserve_build_directory(parent, "my app.py")
            marker = first / "keep.txt"
            marker.write_text("existing output", encoding="utf-8")

            second = reserve_build_directory(parent, "my app.py")

            self.assertEqual(first.name, "my_app-rebuilt")
            self.assertEqual(second.name, "my_app-rebuilt-2")
            self.assertEqual(marker.read_text(encoding="utf-8"), "existing output")

    def test_pyinstaller_arguments_include_multiple_modules(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "main.py"
            helper = root / "helper.py"
            package = root / "pkg"
            package.mkdir()
            (package / "__init__.py").write_text("", encoding="utf-8")
            package_module = package / "tools.py"
            for path in (source, helper, package_module):
                path.write_text("", encoding="utf-8")

            modules = resolve_python_modules(source, [helper, package_module])
            output = root / "main-rebuilt"
            args = pyinstaller_arguments(source, output, modules)

            self.assertIn("--hidden-import", args)
            self.assertIn("helper", args)
            self.assertIn("pkg.tools", args)
            self.assertIn("--paths", args)
            self.assertEqual(args[-1], str(source))
            self.assertIn(str(output / "_work"), args)

    def test_module_resolution_skips_entrypoint_and_rejects_ambiguous_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "main.py"
            first = root / "one" / "utils.py"
            second = root / "two" / "utils.py"
            first.parent.mkdir()
            second.parent.mkdir()
            for path in (source, first, second):
                path.write_text("", encoding="utf-8")

            self.assertEqual(resolve_python_modules(source, [source]), [])
            with self.assertRaisesRegex(ValueError, "Multiple selected files"):
                resolve_python_modules(source, [first, second])

    def test_module_resolution_rejects_non_importable_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "main.py"
            invalid = root / "not-a-module.py"
            source.write_text("", encoding="utf-8")
            invalid.write_text("", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "valid Python identifiers"):
                resolve_python_modules(source, [invalid])


if __name__ == "__main__":
    unittest.main()
