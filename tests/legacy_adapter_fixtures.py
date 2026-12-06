"""Тестовые псевдонимы исторических адаптеров; не используются приложением."""
import hashlib
import unittest
from unittest.mock import patch
from pii_shield_windows import adapter_identity

STAGE23_ADAPTER = "synthetic-test-stage23-adapter"
STAGE23_SCOPED_ADAPTER = "synthetic-test-stage23-scoped-adapter"
STAGE27_SCOPED_ADAPTER = "synthetic-test-stage27-scoped-adapter"
STAGE24_27_SCOPED_ADAPTER = "synthetic-test-stage24-27-scoped-adapter"
STAGE29_SCOPED_ADAPTER = "synthetic-test-stage29-scoped-adapter"
STAGE29B_SCOPED_ADAPTER = "synthetic-test-stage29b-scoped-adapter"
STAGE29C_SCOPED_ADAPTER = "synthetic-test-stage29c-scoped-adapter"
STAGE29E_ADAPTER = "synthetic-test-stage29e-adapter"
STAGE29E_SCOPED_ADAPTER = "synthetic-test-stage29e-scoped-adapter"


def install():
    aliases = {
        hashlib.sha256(STAGE23_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage23", False, False),
        hashlib.sha256(STAGE23_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage23-scope-v1", True, False),
        hashlib.sha256(STAGE27_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage27-scope-v1", True, False),
        hashlib.sha256(STAGE24_27_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage24-27-scope-v1", True, False),
        hashlib.sha256(STAGE29_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage29-scope-v1", True, False),
        hashlib.sha256(STAGE29B_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage29b-scope-v1", True, False),
        hashlib.sha256(STAGE29C_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage29c-scope-v1", True, False),
        hashlib.sha256(STAGE29E_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage29e", False, True),
        hashlib.sha256(STAGE29E_SCOPED_ADAPTER.encode("utf-8")).hexdigest(): ("legacy-stage29e-scope-v1", True, True),
    }
    patcher = patch.dict(adapter_identity._HISTORICAL, aliases)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
