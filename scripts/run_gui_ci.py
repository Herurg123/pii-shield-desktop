"""Запуск GUI-регрессий без блокирующих модальных диалогов на CI.

Непредусмотренное окно — ОШИБКА теста, а не повод ждать нажатия OK.
Тесты, проверяющие ожидаемые диалоги, могут локально их замокать.
"""
from __future__ import annotations

import sys
import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QFileDialog, QInputDialog, QMessageBox


def unexpected(*args, **kwargs):
    raise AssertionError("Unexpected modal dialog during headless GUI regression.")


def main():
    with (
        patch.object(QMessageBox, "warning", side_effect=unexpected),
        patch.object(QMessageBox, "critical", side_effect=unexpected),
        patch.object(QMessageBox, "information", side_effect=unexpected),
        patch.object(QMessageBox, "question", side_effect=unexpected),
        patch.object(QInputDialog, "getText", side_effect=unexpected),
        patch.object(QInputDialog, "getItem", side_effect=unexpected),
        patch.object(QFileDialog, "getOpenFileName", side_effect=unexpected),
        patch.object(QFileDialog, "getSaveFileName", side_effect=unexpected),
    ):
        suite = unittest.defaultTestLoader.discover("tests", "test_v*.py")
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
