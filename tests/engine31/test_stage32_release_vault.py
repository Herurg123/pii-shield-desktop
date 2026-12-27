# -*- coding: utf-8 -*-
"""Целевые регрессии выпуска RC6: сохранность Vault, нативные пути, DOCX и MCP."""
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pii_shield import Vault, mask_document, unmask_document
from pii_shield.documents import DocxAdapter, open_document


class ReleaseVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rc6_synthetic_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.password = secrets.token_urlsafe(24)
        self.email = "release-vault@example.invalid"

    def snapshot(self,*paths):
        return [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]

    def pair(self, suffix=".txt"):
        src, masked = (self.root / (name+suffix) for name in ("source","masked"))
        vault = self.root/"map.txt"
        if suffix == ".docx":
            from docx import Document
            d = Document()
            p = d.add_paragraph()
            p.add_run(self.email[:8]).bold = True
            p.add_run(self.email[8:]).italic = True
            d.save(src)
        else:
            src.write_text(self.email, encoding="utf-8")
        mask_document(src,out=masked,vault_path=vault,passphrase=self.password)
        self.assertEqual(Vault.load(vault,self.password).occurrences[0]["original"],self.email)
        return src,masked,vault

    def reject(self, source, vault, target, mode, protected):
        before = self.snapshot(*protected)
        with self.assertRaisesRegex(ValueError,"Vault|входной документ|обычным файлом"):
            unmask_document(source,vault,out=target,mode=mode,passphrase=self.password)
        self.assertEqual(before,self.snapshot(*protected))
        self.assertTrue(Vault.load(vault,self.password).occurrences)

    def test_native_parent_and_protected_aliases(self):
        src, masked, vault = self.pair()
        protected = (src,masked,vault)
        source_link, vault_link = self.root/"input-link.txt",self.root/"map-link.txt"
        source_link.symlink_to(masked)
        vault_link.symlink_to(vault)
        link = self.root.parent/(self.root.name+"_alias")
        if os.name == "nt":
            p = subprocess.run(["cmd.exe","/d","/c","mklink","/J",str(link),str(self.root)],
                               capture_output=True,timeout=30)
            self.assertEqual(p.returncode,0,"Нативный junction не создан")
        else:
            link.symlink_to(self.root,target_is_directory=True)
        try:
            self.assertTrue(os.path.samefile(link,self.root))
            self.assertTrue(os.path.samefile(source_link,masked))
            self.assertTrue(os.path.samefile(vault_link,vault))
            for mode in ("sequential","canonical"):
                for target in (link/masked.name,link/vault.name,masked,vault):
                    self.reject(source_link,vault_link,target,mode,protected)
                if os.name == "nt":
                    self.assertTrue(os.path.samefile(masked,masked.with_name(masked.name.upper())))
                    self.reject(source_link,vault_link,masked.with_name(masked.name.upper()),mode,protected)
                out = self.root/"separate.txt"
                before = self.snapshot(*protected)
                written, unknown = unmask_document(source_link,vault_link,out=out,mode=mode,
                                                    passphrase=self.password)
                self.assertEqual((written,unknown),(out,[]))
                self.assertEqual(out.read_text(encoding="utf-8"),self.email)
                self.assertEqual(before,self.snapshot(*protected))
        finally:
            if os.name == "nt":
                os.rmdir(link)
            else:
                link.unlink()

    def test_pdf_effective_targets_and_default_collision(self):
        import fitz
        masked = self.root/"masked.pdf"
        vpath = self.root/"map.txt"
        vault = Vault()
        token = vault.assign("EMAIL",self.email)
        with fitz.open() as document:
            document.new_page().insert_text((50,50),token)
            document.save(str(masked))
        vault.meta["export_sha256_v1"] = hashlib.sha256(masked.read_bytes()).hexdigest()
        vault.save(vpath,self.password)
        protected = (masked,vpath)
        for i,p in enumerate(protected):
            hard = self.root/f"hard{i}.txt"
            sym = self.root/f"symbolic{i}.txt"
            os.link(p,hard)
            sym.symlink_to(p)
            self.assertTrue(os.path.samefile(hard,p))
            for mode in ("sequential","canonical"):
                self.reject(masked,vpath,hard.with_suffix(".PDF"),mode,protected)
                self.reject(masked,vpath,sym.with_suffix(".PDF"),mode,protected)
                self.assertTrue(sym.is_symlink())
                self.assertTrue(os.path.samefile(hard,p))
        default = self.root/"masked.restored.txt"
        os.link(vpath,default)
        for mode in ("sequential","canonical"):
            self.reject(masked,vpath,None,mode,protected)
            self.assertTrue(os.path.samefile(default,vpath))
            before = self.snapshot(*protected)
            out = self.root/"safe.PDF"
            written, unknown = unmask_document(masked,vpath,out=out,mode=mode,passphrase=self.password)
            self.assertEqual((written,unknown),(out.with_suffix(".txt"),[]))
            self.assertEqual(written.read_text(encoding="utf-8"),self.email+"\n")
            self.assertEqual(before,self.snapshot(*protected))

    def test_docx_actual_stage_and_publish_failure(self):
        src,masked,vault = self.pair(".docx")
        expected_units = open_document(src).read_units()
        self.assertIn(self.email,expected_units)
        target = self.root/"result.docx"
        target.write_bytes(b"synthetic previous result")
        original_replace = os.replace
        for mode in ("sequential","canonical"):
            before = self.snapshot(src,masked,vault,target)
            seen = []
            def refuse_publish(a,b,*args,**kwargs):
                if Path(b) == target:
                    # Проверка именно завершённого настоящего временного DOCX.
                    self.assertEqual(open_document(a).read_units(),expected_units)
                    self.assertNotEqual(Path(a),target)
                    seen.append(True)
                    raise OSError("synthetic final publish failure")
                return original_replace(a,b,*args,**kwargs)
            with patch("os.replace",side_effect=refuse_publish):
                with self.assertRaisesRegex(OSError,"synthetic final publish failure"):
                    unmask_document(masked,vault,out=target,mode=mode,passphrase=self.password)
            self.assertEqual(seen,[True])
            self.assertEqual(before,self.snapshot(src,masked,vault,target))
            self.assertFalse(list(self.root.glob(".docx_restore_*")))
            self.assertTrue(Vault.load(vault,self.password).occurrences)
            written, unknown = unmask_document(masked,vault,out=target,mode=mode,passphrase=self.password)
            self.assertEqual((written,unknown),(target,[]))
            self.assertEqual(open_document(target).read_units(),open_document(src).read_units())
            self.assertEqual(before[:3],self.snapshot(src,masked,vault))

    def test_docx_actual_stage_late_alias(self):
        src,masked,vault = self.pair(".docx")
        expected_units = open_document(src).read_units()
        self.assertIn(self.email,expected_units)
        before = self.snapshot(src,masked,vault)
        original_write = DocxAdapter.write_units
        for mode in ("sequential","canonical"):
            target = self.root/("late-"+mode+".docx")
            seen = []
            def write_and_inject(adapter,units,out,*args,**kwargs):
                result = original_write(adapter,units,out,*args,**kwargs)
                self.assertEqual(open_document(result).read_units(),expected_units)
                os.link(vault,target)
                seen.append(True)
                return result
            with patch.object(DocxAdapter,"write_units",write_and_inject):
                self.reject(masked,vault,target,mode,(src,masked,vault))
            self.assertEqual(seen,[True])
            self.assertTrue(os.path.samefile(target,vault))
            self.assertFalse(list(self.root.glob(".docx_restore_*")))
            self.assertEqual(before,self.snapshot(src,masked,vault))
            target.unlink()
            written,unknown = unmask_document(masked,vault,out=target,mode=mode,passphrase=self.password)
            self.assertEqual((written,unknown),(target,[]))
            self.assertEqual(open_document(target).read_units(),open_document(src).read_units())
            self.assertEqual(before,self.snapshot(src,masked,vault))

    def test_installed_rc6_cli_mcp_utf8(self):
        from importlib.metadata import version
        from pii_shield import __version__
        self.assertEqual(__version__,"0.1.0rc6")
        self.assertEqual(version("pii-shield-core"),__version__)
        env = dict(os.environ,DOCS_MASKED_HOME=str(self.root),
                   DOCS_MASKED_VAULT_PASSPHRASE=self.password)
        cli = subprocess.run([sys.executable,"-I","-X","utf8","-m","pii_shield.cli","--version"],
                             cwd=self.root,env=env,capture_output=True,timeout=30)
        self.assertEqual(cli.returncode,0)
        self.assertEqual(cli.stdout.decode("utf-8").strip(),"pii-shield 0.1.0rc6")
        def exchange(requests):
            payload = "".join(json.dumps(x,ensure_ascii=False)+"\n" for x in requests).encode("utf-8")
            p = subprocess.run([sys.executable,"-I","-X","utf8","-m","mcp_server"],
                               cwd=self.root,env=env,input=payload,capture_output=True,timeout=45)
            self.assertEqual(p.returncode,0,"MCP завершился с ошибкой")
            responses = [json.loads(line) for line in p.stdout.decode("utf-8").splitlines()]
            self.assertEqual([x["id"] for x in responses],[x["id"] for x in requests if "id" in x])
            return responses
        def call(ident,name,arguments):
            return {"jsonrpc":"2.0","id":ident,"method":"tools/call",
                    "params":{"name":name,"arguments":arguments}}
        def payload(response):
            result = response["result"]
            self.assertFalse(result["isError"],"Ошибка инструмента MCP")
            return json.loads(result["content"][0]["text"])
        text = "ИИН: 000000000009; БИН: 000040000009"
        init,tools,masked = exchange([
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}},
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"},
            call(3,"mask_text",{"text":text})])
        self.assertEqual(init["result"]["serverInfo"],{"name":"pii-shield-core","version":__version__})
        self.assertEqual({x["name"] for x in tools["result"]["tools"]},
                         {"mask_text","unmask_text","verify_text","scan_document","mask_document","unmask_document"})
        data = payload(masked)
        self.assertEqual(data["by_type"],{"IIN":1,"BIN":1})
        self.assertTrue(data["safe_to_send"])
        file = self.root/"vaults"/(data["vault_id"]+".json")
        before = self.snapshot(file)
        self.assertEqual(Vault.load(file,self.password).stats(),{"IIN":1,"BIN":1})
        restored,checked = exchange([
            call(4,"unmask_text",{"text":data["masked_text"],"vault_id":data["vault_id"],"mode":"sequential"}),
            call(5,"verify_text",{"text":data["masked_text"]})])
        self.assertEqual(payload(restored),{"text":text,"unknown_tags":[]})
        self.assertTrue(payload(checked)["safe_to_send"])
        self.assertEqual(before,self.snapshot(file))
