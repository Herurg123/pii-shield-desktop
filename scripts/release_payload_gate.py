"""Private prototype: bind Windows ZIP to a separately reviewed outer inventory.
Does not verify real PE code, nested objects, SBOM claims, licenses or release approval.
Use trusted local release_evidence and build_readme_pdf modules, never from a ZIP.
"""
import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path

from release_evidence import HEX, MAX_JSON, file_hash, inventory, path_key, require
from build_readme_pdf import verify_pdf


REQUIRED = {'README.md', 'README.pdf', 'UPDATE_WINDOWS.txt', 'BUILD.md',
            'LICENSE', 'LICENSES/docs-masked-MIT.txt', 'THIRD_PARTY_NOTICES.md',
            'SBOM.spdx.json'}


def load_manifest(path, expected):
    require(isinstance(expected, str) and HEX.fullmatch(expected), 'manifest digest required')
    with open(path, 'rb') as f:
        raw = f.read(MAX_JSON + 1)
    require(len(raw) <= MAX_JSON and hashlib.sha256(raw).hexdigest() == expected,
            'manifest digest/size mismatch')
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'duplicate JSON key')
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs)


def check(archive, manifest, expected_manifest_sha256):
    meta = load_manifest(manifest, expected_manifest_sha256)
    require(meta['schema'] == 1 and meta['scope'] == 'windows-x64-outer-payload', 'manifest scope')
    version = meta['version']
    require(isinstance(version, str) and re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', version), 'version')
    require(all(isinstance(meta[k], str) and re.fullmatch(r'[0-9a-f]{40}', meta[k])
                for k in ('core_commit', 'desktop_commit')), 'source refs')
    require(isinstance(meta['archive_sha256'], str) and HEX.fullmatch(meta['archive_sha256']), 'ZIP digest')
    exe = f'PII-Shield-v{version}.exe'
    required = REQUIRED | {exe}
    expected = {}
    for r in meta['files']:
        p = r['path']; key = path_key(p)
        parts = key.split('/')
        require(p not in expected and type(r['bytes']) is int and r['bytes'] >= 0
                and isinstance(r['sha256'], str) and HEX.fullmatch(r['sha256']), 'invalid manifest row')
        require(p in required or p.startswith(('_internal/', 'LICENSES/')), 'unexpected root path')
        require(not any(t in {'.git', 'pii-shield-data', 'writer.lock'} or t == '.env'
                        or t.startswith('.env.') or t.endswith('.pii') for t in parts), 'forbidden path')
        require(not (p.startswith('_internal/') and Path(p).suffix.lower() in
                     {'.docx','.xlsx','.xlsm','.doc','.xls','.csv','.vault'}), 'unexpected document in runtime')
        expected[p] = (r['bytes'], r['sha256'])
    require(required <= expected.keys() and all(expected[p][0] > 0 for p in required), 'required payload missing or empty')
    require(any(p.startswith('_internal/') and v[0] > 0 for p, v in expected.items()), 'runtime missing')
    dirs = {'/'.join(p.split('/')[:i]) + '/' for p in expected for i in range(1,len(p.split('/')))}
    with open(archive, 'rb') as f:
        size, digest = file_hash(f)
        require(digest == meta['archive_sha256'], 'ZIP digest mismatch')
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            rows = inventory(z)
            actual = {r['path']: (r['bytes'], r['sha256']) for r in rows}
            require(actual == expected, 'outer inventory mismatch')
            require(all(not i.is_dir() or i.filename in dirs for i in z.infolist()), 'unexpected directory')
            require(all(z.getinfo(n).file_size <= MAX_JSON for n in ('README.md','README.pdf')), 'README size cap')
            verify_pdf(z.read('README.pdf'), z.read('README.md'), version)
        f.seek(0)
        require(file_hash(f) == (size, digest), 'ZIP changed during inspection')
    return {'status': 'OUTER_PAYLOAD_MATCH_NOT_RELEASE_APPROVAL', 'files': len(expected),
            'archive_sha256': digest, 'manifest_sha256': expected_manifest_sha256,
            'version': version, 'core_commit': meta['core_commit'], 'desktop_commit': meta['desktop_commit']}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive', type=Path); p.add_argument('manifest', type=Path)
    p.add_argument('--manifest-sha256', required=True)
    a = p.parse_args()
    print(json.dumps(check(a.archive, a.manifest, a.manifest_sha256), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
