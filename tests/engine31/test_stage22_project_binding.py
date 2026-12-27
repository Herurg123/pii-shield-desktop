# -*- coding: utf-8 -*-
"""Regression tests for per-document tag scoping and export/Vault pairing.

All fixtures are synthetic; no network or genuine personal data is used.
"""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from pii_shield.pipeline import mask_document, unmask_document
from pii_shield.masker import mask_text, unmask_text
from pii_shield.tags import TAG_RE, STRICT_TAG_RE
from pii_shield.vault import Vault

PASSWORD = 'SYNTHETIC-STAGE22-TEST-ONLY'


class Stage22ProjectBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='stage22_binding_')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def pair(self, name='a', email='first.s22@example.invalid', text=None, **kwargs):
        src = self.root / f'{name}.txt'
        src.write_text(text or f'Контакт: {email}\nПовтор: {email}\n', encoding='utf-8')
        masked = self.root / f'{name}.masked.txt'
        vault = self.root / f'{name}.vault.json'
        result = mask_document(src, out=masked, vault_path=vault, passphrase=PASSWORD, **kwargs)
        return src, masked, vault, result

    def answer(self, name, content):
        p = self.root / name
        p.write_text(content, encoding='utf-8')
        return p

    def test_01_generated_tags_include_scope(self):
        _, masked, vault, result = self.pair()
        s = Vault.load(vault, PASSWORD).meta['tag_scope_v1']
        self.assertRegex(s, r'^[0-9a-f]{24}$')
        self.assertIn('#EMAIL_1#~p'+s, masked.read_text(encoding='utf-8'))
        self.assertEqual(result.vault.rendered('EMAIL_1'), '#EMAIL_1#~p'+s)

    def test_02_source_not_modified(self):
        src, _, _, _ = self.pair()
        self.assertEqual(src.read_text(encoding='utf-8'), 'Контакт: first.s22@example.invalid\nПовтор: first.s22@example.invalid\n')

    def test_03_repeats_receive_same_scoped_tag(self):
        _, masked, vault, _ = self.pair()
        self.assertEqual(masked.read_text(encoding='utf-8').count(Vault.load(vault, PASSWORD).rendered('EMAIL_1')), 2)

    def test_04_distinct_documents_have_distinct_scopes(self):
        _, _, a, _ = self.pair('a')
        _, _, b, _ = self.pair('b')
        self.assertNotEqual(Vault.load(a,PASSWORD).rendered('EMAIL_1'), Vault.load(b,PASSWORD).rendered('EMAIL_1'))

    def test_05_sequential_correct_vault(self):
        src, masked, vault, _ = self.pair()
        out, unknown = unmask_document(masked, vault, out=self.root/'restored.txt', passphrase=PASSWORD)
        self.assertEqual(out.read_bytes(),src.read_bytes())
        self.assertFalse(unknown)

    def test_06_sequential_copy_different_path(self):
        src, masked, vault, _ = self.pair()
        renamed=self.root/'copied.txt'; renamed.write_bytes(masked.read_bytes())
        out, _ = unmask_document(renamed, vault, out=self.root/'restored.txt', passphrase=PASSWORD)
        self.assertEqual(out.read_bytes(),src.read_bytes())

    def test_07_sequential_wrong_vault(self):
        _, masked, _, _ = self.pair('a','first.s22@example.invalid')
        _, _, vb, _ = self.pair('b','other.s22@example.invalid')
        with self.assertRaises(ValueError):
            unmask_document(masked, vb, out=self.root/'wrong.txt', passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_08_sequential_wrong_vault_existing_output(self):
        _, masked, _, _ = self.pair('a')
        _, _, vb, _ = self.pair('b','other.s22@example.invalid')
        output=self.answer('existing.txt','EXISTING-OUTPUT')
        with self.assertRaises(ValueError):
            unmask_document(masked,vb,out=output,passphrase=PASSWORD)
        self.assertEqual(output.read_text(encoding='utf-8'),'EXISTING-OUTPUT')

    def test_09_canonical_new_answer(self):
        _, _, va, _ = self.pair()
        token = Vault.load(va,PASSWORD).rendered('EMAIL_1')
        reply=self.answer('ai_answer.txt',f'Ответ нейросети: {token}; снова {token}')
        out,_=unmask_document(reply,va,out=self.root/'ai_restored.txt',mode='canonical',passphrase=PASSWORD)
        self.assertEqual(out.read_text(encoding='utf-8').count('first.s22@example.invalid'),2)

    def test_10_canonical_wrong_vault(self):
        _, _, va, _ = self.pair('a')
        _, _, vb, _ = self.pair('b','other.s22@example.invalid')
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        reply=self.answer('reply.txt',f'Новый текст {token}')
        with self.assertRaises(ValueError):
            unmask_document(reply,vb,out=self.root/'wrong.txt',mode='canonical',passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_11_canonical_missing_scope(self):
        _, _, va,_ = self.pair()
        reply=self.answer('reply.txt','#EMAIL_1#')
        with self.assertRaises(ValueError):
            unmask_document(reply,va,out=self.root/'wrong.txt',mode='canonical',passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_12_canonical_changed_scope(self):
        _, _, va,_ = self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        reply=self.answer('reply.txt',token[:-1]+('0' if token[-1]!='0' else '1'))
        with self.assertRaises(ValueError):
            unmask_document(reply,va,out=self.root/'wrong.txt',mode='canonical',passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_13_canonical_truncated_scope(self):
        _, _, va,_ = self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')[:-3]
        reply=self.answer('reply.txt',token)
        with self.assertRaises(ValueError):
            unmask_document(reply,va,out=self.root/'wrong.txt',mode='canonical',passphrase=PASSWORD)

    def test_14_canonical_wrong_number(self):
        _, _, va,_ = self.pair()
        scope=Vault.load(va,PASSWORD).meta['tag_scope_v1']
        reply=self.answer('reply.txt','#EMAIL_99999#~p'+scope)
        with self.assertRaises(ValueError):
            unmask_document(reply,va,out=self.root/'wrong.txt',mode='canonical',passphrase=PASSWORD)

    def test_15_canonical_scope_uppercase_tolerated(self):
        _, _, va,_ = self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        reply=self.answer('reply.txt',token.upper())
        out,_=unmask_document(reply,va,out=self.root/'answer.txt',mode='canonical',passphrase=PASSWORD)
        self.assertIn('first.s22@example.invalid',out.read_text(encoding='utf-8'))

    def test_16_exact_export_hash_present(self):
        _, masked, va,_ = self.pair()
        v=Vault.load(va,PASSWORD)
        import hashlib
        self.assertEqual(v.meta['export_sha256_v1'], hashlib.sha256(masked.read_bytes()).hexdigest())

    def test_17_modified_export_rejected(self):
        _, masked, va,_ = self.pair()
        masked.write_text(masked.read_text(encoding='utf-8')+'\nNEUTRAL NOTE',encoding='utf-8')
        with self.assertRaises(ValueError):
            unmask_document(masked,va,out=self.root/'wrong.txt',passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_18_modified_export_preserves_existing_result(self):
        _, masked, va,_ = self.pair()
        output=self.answer('saved.txt','DO-NOT-CHANGE')
        masked.write_bytes(masked.read_bytes()+b' ') 
        with self.assertRaises(ValueError):
            unmask_document(masked,va,out=output,passphrase=PASSWORD)
        self.assertEqual(output.read_text(encoding='utf-8'),'DO-NOT-CHANGE')

    def test_19_export_scope_is_not_a_secret(self):
        _, masked, va,_ = self.pair()
        self.assertIn(Vault.load(va,PASSWORD).meta['tag_scope_v1'],masked.read_text(encoding='utf-8'))
        self.assertNotIn('first.s22@example.invalid',va.read_text(encoding='utf-8'))
        self.assertTrue('"encrypted": true' in va.read_text(encoding='utf-8'))

    def test_20_legacy_direct_mask_text_unchanged(self):
        r=mask_text('test.s22@example.invalid')
        self.assertEqual(r.text,'#EMAIL_1#')
        text,unknown=unmask_text(r.text,r.vault,mode='canonical')
        self.assertEqual(text,'test.s22@example.invalid')
        self.assertFalse(unknown)

    def test_21_legacy_encrypted_vault_is_readable(self):
        vault=Vault();raw=vault.assign('EMAIL','test.s22@example.invalid')
        p=self.root/'legacy.vault.json';vault.save(p,PASSWORD)
        v=Vault.load(p,PASSWORD)
        self.assertEqual(raw,'#EMAIL_1#')
        self.assertEqual(unmask_text(raw,v,mode='canonical')[0],'test.s22@example.invalid')

    def test_22_scoped_token_rejected_by_legacy_vault(self):
        _, _, va,_ = self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        v=Vault();v.assign('EMAIL','legacy.s22@example.invalid')
        _,unknown=unmask_text(token,v)
        self.assertTrue(unknown)

    def test_23_invalid_mode_does_not_write(self):
        _, masked, va,_ = self.pair()
        with self.assertRaises(ValueError):
            unmask_document(masked,va,out=self.root/'wrong.txt',mode='unknown',passphrase=PASSWORD)
        self.assertFalse((self.root/'wrong.txt').exists())

    def test_24_write_false_vault_scope(self):
        src=self.root/'source.txt';src.write_text('test.s22@example.invalid', encoding='utf-8')
        export=self.root/'masked.txt';vault=self.root/'save.json'
        report=mask_document(src,out=export,vault_path=vault,passphrase=PASSWORD,write=False)
        self.assertFalse(export.exists())
        self.assertIsNone(report.masked_path)
        self.assertRegex(report.masked_text,r'#EMAIL_1#~p[0-9a-f]{24}')
        reply=self.answer('reply.txt', report.masked_text)
        out,_=unmask_document(reply,vault,out=self.root/'restored.txt',mode='canonical',passphrase=PASSWORD)
        self.assertEqual(out.read_text(encoding='utf-8'),'test.s22@example.invalid')

    def test_25_token_regex_consumes_scope(self):
        _,masked,va,_=self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        m=TAG_RE.fullmatch(token)
        self.assertIsNotNone(m)
        self.assertEqual(m.group('scope'),Vault.load(va,PASSWORD).meta['tag_scope_v1'])
        self.assertIsNotNone(STRICT_TAG_RE.fullmatch(token))

    def test_26_broken_scope_fails_closed(self):
        _,_,va,_=self.pair()
        token=Vault.load(va,PASSWORD).rendered('EMAIL_1')
        for corrupted in (token+'extra', token+'Z', token+'~', token.replace('~p','~q')):
            with self.subTest(corrupted=corrupted):
                (self.root/'bad_restored.txt').unlink(missing_ok=True)
                reply=self.answer('bad_answer.txt',corrupted)
                with self.assertRaises(ValueError):
                    unmask_document(reply,va,out=self.root/'bad_restored.txt',mode='canonical',passphrase=PASSWORD)
                self.assertFalse((self.root/'bad_restored.txt').exists())


class Vault01RestoreTargetTests(unittest.TestCase):
    """Только синтетические данные; проверка настоящего API и точек входа."""

    def setUp(self):
        import secrets
        self.tmp = tempfile.TemporaryDirectory(prefix="vault01_")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.password = secrets.token_urlsafe(24)
        self.email = "vault01@example.invalid"

    def snapshot(self, *paths):
        import hashlib
        return [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]

    def pair(self, suffix=".txt"):
        src = self.root / ("source" + suffix)
        masked = self.root / ("masked" + suffix)
        vault = self.root / "vault.txt"
        if suffix == ".docx":
            from docx import Document
            document = Document()
            document.add_paragraph(self.email)
            document.save(src)
        elif suffix == ".xlsx":
            from openpyxl import Workbook
            book = Workbook()
            book.active["A1"] = self.email
            book.save(src)
        elif suffix == ".json":
            import json
            src.write_text(json.dumps({"email": self.email}), encoding="utf-8")
        elif suffix == ".html":
            src.write_text("<html><body><p>" + self.email + "</p></body></html>", encoding="utf-8")
        else:
            src.write_text(self.email, encoding="utf-8")
        mask_document(src, out=masked, vault_path=vault, passphrase=self.password)
        self.assertIn(self.email, [x["original"] for x in Vault.load(vault, self.password).occurrences])
        return src, masked, vault

    def reject(self, src, masked, vault, target, mode):
        before = self.snapshot(src, masked, vault)
        with self.assertRaisesRegex(ValueError, "Vault|входной документ|обычным файлом"):
            unmask_document(masked, vault, out=target, mode=mode, passphrase=self.password)
        self.assertEqual(before, self.snapshot(src, masked, vault))
        self.assertTrue(Vault.load(vault, self.password).occurrences)

    def repeat(self, src, masked, vault, suffix=".txt"):
        from pii_shield.documents import open_document
        before = self.snapshot(src, masked, vault)
        out = self.root / ("restored" + suffix)
        out.write_bytes(b"separate-result")
        for mode in ("sequential", "canonical"):
            written, unknown = unmask_document(masked, vault, out=out, mode=mode, passphrase=self.password)
            self.assertEqual(written, out)
            self.assertFalse(unknown)
            self.assertIn(self.email, "\n".join(open_document(written).read_units()))
        self.assertEqual(before, self.snapshot(src, masked, vault))

    def test_vault01_direct_and_relative(self):
        import os
        src, masked, vault = self.pair()
        for mode in ("sequential", "canonical"):
            for target in (vault, masked, Path(os.path.relpath(vault)), Path(os.path.relpath(masked))):
                self.reject(src, masked, vault, target, mode)
            if os.name == "nt":
                self.reject(src, masked, vault, vault.with_name("VAULT.TXT"), mode)
        self.repeat(src, masked, vault)

    def test_vault01_hardlinks(self):
        import os
        src, masked, vault = self.pair()
        for name, protected in (("vault-alias.txt", vault), ("input-alias.txt", masked)):
            alias = self.root / name
            try:
                os.link(protected, alias)
            except OSError as exc:
                self.skipTest("Нативная жёсткая ссылка недоступна: " + str(exc))
            for mode in ("sequential", "canonical"):
                self.reject(src, masked, vault, alias, mode)
        self.repeat(src, masked, vault)

    def test_vault01_symlinks(self):
        src, masked, vault = self.pair()
        for name, protected in (("vault-link.txt", vault), ("input-link.txt", masked),
                                ("dangling.txt", self.root / "missing.txt")):
            alias = self.root / name
            try:
                alias.symlink_to(protected)
            except OSError as exc:
                self.skipTest("Нативная символическая ссылка недоступна: " + str(exc))
            for mode in ("sequential", "canonical"):
                self.reject(src, masked, vault, alias, mode)
                self.assertTrue(alias.is_symlink())
        self.assertFalse((self.root / "missing.txt").exists())
        self.repeat(src, masked, vault)

    def test_vault01_default_collision(self):
        src, masked, vault = self.pair()
        default = masked.with_name(masked.stem.replace(".masked", "") + ".restored" + masked.suffix)
        vault.rename(default)
        for mode in ("sequential", "canonical"):
            self.reject(src, masked, default, None, mode)
        self.repeat(src, masked, default)

    def test_vault01_pdf_suffix(self):
        import hashlib
        import fitz
        vault = Vault()
        token = vault.assign("EMAIL", self.email)
        masked = self.root / "masked.pdf"
        document = fitz.open()
        try:
            document.new_page().insert_text((50, 50), token)
            document.save(str(masked))
        finally:
            document.close()
        vault.meta["export_sha256_v1"] = hashlib.sha256(masked.read_bytes()).hexdigest()
        vpath = self.root / "vault.txt"
        vault.save(vpath, self.password)
        before = self.snapshot(masked, vpath)
        for mode in ("sequential", "canonical"):
            with self.assertRaisesRegex(ValueError, "Vault"):
                unmask_document(masked, vpath, out=vpath.with_suffix(".pdf"),
                                mode=mode, passphrase=self.password)
            out, unknown = unmask_document(masked, vpath, out=self.root / "restored.pdf",
                                           mode=mode, passphrase=self.password)
            self.assertEqual(out, self.root / "restored.txt")
            self.assertIn(self.email, out.read_text(encoding="utf-8"))
            self.assertFalse(unknown)
            self.assertEqual(before, self.snapshot(masked, vpath))
            self.assertTrue(Vault.load(vpath, self.password).occurrences)

    def test_vault01_document_formats(self):
        for suffix in (".docx", ".xlsx", ".csv", ".json", ".html"):
            src, masked, vault = self.pair(suffix)
            for mode in ("sequential", "canonical"):
                for target in (vault, masked):
                    self.reject(src, masked, vault, target, mode)
            self.repeat(src, masked, vault, suffix)

    def test_vault01_existing_result_on_other_refusals(self):
        src, masked, vault = self.pair()
        result = self.root / "existing.txt"
        result.write_bytes(b"DO-NOT-CHANGE")
        before = self.snapshot(src, masked, vault, result)
        for mode in ("sequential", "canonical"):
            with self.assertRaises(Exception):
                unmask_document(masked, vault, out=result, mode=mode, passphrase=self.password + "-wrong")
            self.assertEqual(before, self.snapshot(src, masked, vault, result))
        token = Vault.load(vault, self.password).rendered("EMAIL_1")
        masked.write_text(token.replace("EMAIL_1", "EMAIL_99999"), encoding="utf-8")
        before = self.snapshot(src, masked, vault, result)
        for mode in ("sequential", "canonical"):
            with self.assertRaises(ValueError):
                unmask_document(masked, vault, out=result, mode=mode, passphrase=self.password)
            self.assertEqual(before, self.snapshot(src, masked, vault, result))
        self.assertTrue(Vault.load(vault, self.password).occurrences)

    def test_vault01_cli_and_mcp(self):
        import json
        import os
        import subprocess
        import sys
        src, masked, vault = self.pair()
        before = self.snapshot(src, masked, vault)
        env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8",
                   VAULT01_TEST_PASS=self.password, DOCS_MASKED_VAULT_PASSPHRASE=self.password,
                   DOCS_MASKED_HOME=str(self.root / "mcp"))
        for mode in ("sequential", "canonical"):
            for target in (vault, masked, self.root / "cli.txt"):
                result = subprocess.run([sys.executable, "-m", "pii_shield.cli", "unmask",
                    str(masked), "--vault", str(vault), "-o", str(target),
                    "--mode", mode, "--pass-env", "VAULT01_TEST_PASS"],
                    env=env, capture_output=True, timeout=30)
                self.assertEqual(result.returncode == 0, target.name == "cli.txt")
                self.assertEqual(before, self.snapshot(src, masked, vault))
            self.assertIn(self.email, (self.root / "cli.txt").read_text(encoding="utf-8"))
            for target in (vault, masked, self.root / "mcp.txt"):
                request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "unmask_document", "arguments": {
                               "path": str(masked), "vault_path": str(vault),
                               "out": str(target), "mode": mode}}}
                result = subprocess.run([sys.executable, str(Path(__file__).with_name("mcp_server.py"))],
                    input=json.dumps(request) + "\n", text=True, encoding="utf-8",
                    env=env, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 0)
                response = json.loads(result.stdout)
                self.assertEqual(response["id"], 1)
                self.assertEqual(response["result"]["isError"], target.name != "mcp.txt")
                self.assertEqual(before, self.snapshot(src, masked, vault))
            self.assertIn(self.email, (self.root / "mcp.txt").read_text(encoding="utf-8"))
        self.repeat(src, masked, vault)


if __name__ == '__main__':
    unittest.main(verbosity=2)
