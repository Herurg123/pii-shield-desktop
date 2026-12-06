"""Synthetic-only controls for the private outer payload checker.
Run with trusted build_readme_pdf on PYTHONPATH and a draft README path.
"""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import zipfile

from build_readme_pdf import build
from release_payload_gate import check, REQUIRED


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def probe(readme_draft):
    version = '0.20.006'
    exe = f'PII-Shield-v{version}.exe'
    raw = Path(readme_draft).read_bytes().replace(b'@DESKTOP_VERSION@', version.encode())
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        md, pdf = root/'README.md', root/'README.pdf'
        md.write_bytes(raw)
        build(md, pdf, version)
        base = {n:b'SYNTHETIC TEST PLACEHOLDER NOT REAL LICENSE OR SBOM'
                for n in sorted(REQUIRED | {exe, '_internal/runtime.dll'})}
        base['README.md'] = raw
        base['README.pdf'] = pdf.read_bytes()
        archive, manifest = root/'test.zip', root/'manifest.json'
        results = []

        def run(name, files, expected, *, manifest_files=None, symlink=None,
                wrong_zip=False, wrong_manifest=False, empty_dir=None):
            with zipfile.ZipFile(archive, 'w') as z:
                for n, b in files.items():
                    if n == symlink:
                        i = zipfile.ZipInfo(n)
                        i.create_system = 3
                        i.external_attr = (stat.S_IFLNK | 0o777) << 16
                        z.writestr(i, b)
                    else:
                        z.writestr(n, b)
                if empty_dir:
                    z.writestr(empty_dir, b'')
            rows = [{'path':n, 'bytes':len(b), 'sha256':digest(b)} for n,b in
                    (manifest_files if manifest_files is not None else files).items()]
            meta = {'schema':1, 'scope':'windows-x64-outer-payload', 'version':version,
                    'core_commit':'a'*40, 'desktop_commit':'b'*40,
                    'archive_sha256':'0'*64 if wrong_zip else digest(archive.read_bytes()), 'files':rows}
            manifest.write_text(json.dumps(meta), encoding='utf-8')
            expected_hash = '0'*64 if wrong_manifest else digest(manifest.read_bytes())
            try:
                outcome = check(archive, manifest, expected_hash)
                ok = outcome['status'] == 'OUTER_PAYLOAD_MATCH_NOT_RELEASE_APPROVAL'
            except (ValueError, RuntimeError, zipfile.BadZipFile):
                ok = False
            results.append({'case':name, 'expected':expected, 'observed':ok, 'matches':ok == expected})

        run('complete synthetic structure', base, True)
        run('unlisted file', {**base, '_internal/extra.dll':b'synthetic'}, False, manifest_files=base)
        run('forbidden .env', {**base, '_internal/.env':b'synthetic'}, False)
        run('forbidden document', {**base, '_internal/test.docx':b'synthetic'}, False)
        run('missing license', {k:v for k,v in base.items() if k != 'LICENSE'}, False)
        run('missing SBOM', {k:v for k,v in base.items() if k != 'SBOM.spdx.json'}, False)
        run('empty EXE', {**base, exe:b''}, False)
        run('symlink', {**base, '_internal/link.txt':b'placeholder'}, False, symlink='_internal/link.txt')
        run('reserved path', {**base, '_internal/NUL.txt':b'x'}, False)
        run('traversal', {**base, '_internal/../escape':b'x'}, False)
        run('wrong ZIP SHA', base, False, wrong_zip=True)
        run('wrong manifest SHA', base, False, wrong_manifest=True)
        run('changed README', {**base, 'README.md':base['README.md']+b'\nChange'}, False)
        run('changed member', {**base, '_internal/runtime.dll':b'other'}, False, manifest_files=base)
        run('unexpected empty dir', base, False, empty_dir='_internal/unlisted/')
        run('case collision', {**base, '_internal/RUNTIME.DLL':b'x'}, False)
        return results


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('readme_draft', type=Path)
    args = p.parse_args()
    results = probe(args.readme_draft)
    print(json.dumps(results, indent=2))
    raise SystemExit(0 if all(r['matches'] for r in results) else 1)
