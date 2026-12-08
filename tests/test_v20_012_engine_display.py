"""Регрессии пользовательских версий; только синтетические данные."""
import ast
import importlib.util
from pathlib import Path
import re
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "pii_shield_windows"
STAGE = re.compile(r"\bStage\s+\d+[A-Z]*\b", re.IGNORECASE)


def docstring_nodes(tree):
    """Исключаем только документационные строки, а не строки интерфейса."""
    result = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if (node.body and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)):
                result.add(id(node.body[0].value))
    return result


class DisplaySourceTests(unittest.TestCase):
    def test_interface_has_no_fixed_development_stage(self):
        # Версия и идентификаторы адаптера остаются в engine.py.
        # В остальных модулях проверяем все строковые литералы, кроме docstring.
        for path in sorted(PACKAGE.glob("*.py")):
            if path.name == "engine.py":
                continue
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                docs = docstring_nodes(tree)
                found = [(node.lineno, node.value) for node in ast.walk(tree)
                         if isinstance(node, ast.Constant) and isinstance(node.value, str)
                         and id(node) not in docs and STAGE.search(node.value)]
                self.assertEqual(found, [])

    def test_application_metadata_uses_same_version(self):
        from pii_shield_windows import __version__
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["version"], __version__)
        self.assertIn(__version__, (ROOT / "README.md").read_text(encoding="utf-8").splitlines()[0])
        spec = importlib.util.spec_from_file_location(
            "gui_display_version_info", ROOT / "scripts" / "windows_version_info.py")
        metadata = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(metadata)
        numbers, fields = metadata.expected()
        self.assertEqual(numbers, tuple(map(int, __version__.split("."))) + (0,))
        self.assertEqual(fields["FileVersion"], __version__)
        self.assertEqual(fields["OriginalFilename"], f"PII-Shield-v{__version__}.exe")
        self.assertEqual(fields["ProductVersion"], f"{__version__} | {metadata.engine_stage()}")
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "version.txt"
            metadata.generate(out)
            self.assertIn(repr(fields["ProductVersion"]), out.read_text(encoding="utf-8"))


class DisplayGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        from pii_shield_windows.portable import PortableStore
        from pii_shield_windows.ui import MainWindow
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = PortableStore(Path(temp.name) / "vault", "synthetic-password")
        self.w = MainWindow(self.store)
        self.addCleanup(self.w.close)

    def test_original_status_preserves_count_and_warning(self):
        from pii_shield_windows.engine import fingerprint
        for raw, count in (("alpha", 0), ("sample@example.test", 1)):
            with self.subTest(count=count):
                # Один проект связан с одним документом; не подменяем прежний исходник.
                self.w.create_project(f"Макет {count}")
                self.assertEqual(self.w.source.status.text(),
                                 "Добавьте файл или вставьте текст: сканирование начнётся автоматически.")
                with patch.object(self.w, "_error", side_effect=AssertionError):
                    self.w._source_input({"text": raw, "sha256": fingerprint(raw.encode("utf-8")),
                                          "format": ".paste", "path": ""})
                self.assertEqual(len(self.store.current()["analysis"]["entities"]), count)
                expected = f"Обнаружено объектов: {count}. Предварительная проверка."
                self.assertEqual(self.w.source.status.text(), expected)
                self.assertEqual(self.w.source.status.label.accessibleName(), expected)
                self.w._refresh_all()
                self.assertEqual(self.w.source.status.text(), expected)

    def test_settings_follow_connected_adapter_not_saved_project(self):
        from PySide6.QtWidgets import QLabel
        from pii_shield_windows import __version__
        self.assertEqual(self.w.engine_label.text(), "Движок: " + self.w.engine.version)
        self.assertIn("Версия приложения: " + __version__,
                      [label.text() for label in self.w.tabs.widget(1).findChildren(QLabel)])
        self.assertTrue(self.w.windowTitle().startswith("Обезличиватель | Версия " + __version__))
        self.w.create_project("Макет")
        before = self.store.snapshot()
        with patch.object(self.w.engine, "version", "Синтетический адаптер 9.9.9"):
            self.w._refresh_all()
            self.assertEqual(self.w.engine_label.text(), "Движок: " + self.w.engine.version)
        self.w._refresh_all()
        self.assertEqual(self.w.engine_label.text(), "Движок: " + self.w.engine.version)
        self.assertEqual(self.store.snapshot(), before)


if __name__ == "__main__":
    unittest.main()
