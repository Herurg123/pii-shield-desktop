"""Synthetic tests: analysis without export must never replace a Vault."""
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest
from pii_shield import Vault, LeakGuardError, ask_document, llm, mask_document, unmask_document
from pii_shield.cli import main

PASSWORD = "synthetic-only-passphrase"
EMAIL = "analysis-test@example.invalid"


def make_source(tmp_path, suffix="md"):
    source = tmp_path / ("sample." + suffix)
    source.write_text("Contact: " + EMAIL, encoding="utf-8")
    return source


@pytest.mark.parametrize("explicit", [False, True])
@pytest.mark.parametrize("operation", ["mask", "ask", "dry-run"])
def test_preserve_export_and_vault(tmp_path, explicit, operation, monkeypatch):
    source = make_source(tmp_path)
    kwargs = {"vault_path": tmp_path / "explicit.vault.json"} if explicit else {}
    first = mask_document(source, passphrase=PASSWORD, **kwargs)
    before = first.vault_path.read_bytes(), first.masked_path.read_bytes()
    monkeypatch.setenv("CORE_TEST_PASS", PASSWORD)
    with patch.object(llm, "send", side_effect=AssertionError("unexpected dispatch")) as send:
        if operation == "dry-run":
            args = ["ask", str(source), "-p", "Summarize", "--dry-run", "--pass-env", "CORE_TEST_PASS"]
            if explicit:
                args += ["--vault", str(first.vault_path)]
            assert main(args) != 0
        else:
            with pytest.raises(ValueError):
                if operation == "mask":
                    mask_document(source, passphrase=PASSWORD, write=False, **kwargs)
                else:
                    ask_document(source, "Summarize", passphrase=PASSWORD, **kwargs)
        assert not send.called
    assert (first.vault_path.read_bytes(), first.masked_path.read_bytes()) == before
    restored, unknown = unmask_document(first.masked_path, first.vault_path, passphrase=PASSWORD)
    assert not unknown and restored.read_bytes() == source.read_bytes()


def test_new_path_and_repeated_analysis(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "new.vault.json"
    report = mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert report.masked_path is None and report.vault_path == dest
    before = dest.read_bytes()
    assert EMAIL.encode() not in before
    assert Vault.load(dest, PASSWORD).to_dict() == report.vault.to_dict()
    with pytest.raises(ValueError):
        mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert dest.read_bytes() == before


def test_late_competing_writer(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "occupied.vault.json"
    competing = Vault()
    competing.save(tmp_path / "existing.vault.json", PASSWORD)
    original = (tmp_path / "existing.vault.json").read_bytes()
    real_link = os.link

    def occupy_then_link(staged, target):
        assert Path(staged).is_file() and Path(target) == dest
        dest.write_bytes(original)
        return real_link(staged, target)

    with patch("os.link", side_effect=occupy_then_link):
        with pytest.raises(ValueError):
            mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert dest.read_bytes() == original
    assert not list(tmp_path.glob(".vault_analysis_*"))


def test_concurrent_analysis_no_clobber(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "concurrent.vault.json"
    count = 4
    barrier = threading.Barrier(count, timeout=30)
    real_link = os.link

    def simultaneous_link(staged, target):
        barrier.wait()
        return real_link(staged, target)

    def attempt(_):
        try:
            return mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
        except ValueError:
            return None

    with patch("os.link", side_effect=simultaneous_link):
        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(attempt, range(count)))
    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    assert Vault.load(dest, PASSWORD).to_dict() == winners[0].vault.to_dict()
    assert not list(tmp_path.glob(".vault_analysis_*"))


def test_unsupported_link_fails_closed(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "unsupported.vault.json"
    with patch("os.link", side_effect=OSError("synthetic unsupported filesystem")):
        with pytest.raises(ValueError):
            mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert not dest.exists() and not list(tmp_path.glob(".vault_analysis_*"))


def test_existing_dangling_symlink(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "dangling.vault.json"
    missing = tmp_path / "missing.json"
    try:
        dest.symlink_to(missing)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable in this environment")
    with pytest.raises(ValueError):
        mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert dest.is_symlink() and not missing.exists()


def test_failed_encryption_leaves_no_new_vault(tmp_path):
    source = make_source(tmp_path, "txt")
    dest = tmp_path / "failed.vault.json"
    with patch.object(Vault, "save", side_effect=ValueError("synthetic encryption failure")):
        with pytest.raises(ValueError):
            mask_document(source, vault_path=dest, passphrase=PASSWORD, write=False)
    assert not dest.exists() and not list(tmp_path.glob(".vault_analysis_*"))


def test_normal_export_can_replace_complete_pair(tmp_path):
    source = make_source(tmp_path, "txt")
    first = mask_document(source, passphrase=PASSWORD)
    source.write_text("New: beta@example.invalid", encoding="utf-8")
    second = mask_document(source, passphrase=PASSWORD)
    assert second.vault_path == first.vault_path and second.masked_path == first.masked_path
    restored, unknown = unmask_document(second.masked_path, second.vault_path, passphrase=PASSWORD)
    assert not unknown and restored.read_bytes() == source.read_bytes()
