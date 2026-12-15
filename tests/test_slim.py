"""Verify the shipped archives without executing any vendor or patched program."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

import pefile
from package_review import verify_zip
from project_paths import MANIFESTS
from slim_build import DIST, VERSION, SETUP_SHA, ORIGINAL, SOURCE, read_sources


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(ORIGINAL.is_file() and SOURCE.is_dir(), 'requires vendor setup and extracted files')
class TestPreview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = DIST / f'WeType-Lite-{VERSION}-preview.zip'
        cls.lab = DIST / f'WeType-Lite-Sandbox-{VERSION}.zip'
        cls.hashes = json.loads((MANIFESTS / 'slim-approved.json').read_text('utf-8'))

    def test_exact_package_members(self):
        names = {('Sandbox/' if k in ('Patch.json', 'Install-Preview.ps1') else '') + k: v
                 for k, v in self.hashes.items()}
        names['Sandbox/' + ORIGINAL.name] = SETUP_SHA
        verify_zip(self.lab, names)
        with zipfile.ZipFile(self.lab) as z:
            p = json.loads(z.read('Preview.json'))
        files = p['files']
        self.assertEqual(len(files), 653)
        self.assertEqual(len(p['removed']), 12)
        self.assertEqual(len(p['changed']), 6)
        self.assertFalse(any(n.lower().endswith(('.db','.sqlite','.log','.mmkv','.dmp','.pb'))
                             for n in files))
        synthetic = {k:self.hashes[k] for k in ('SLIM.md','Changes.csv','Sync-Checks.csv','Preview.json')}
        synthetic.update({'App/' + k:v for k,v in files.items()})
        verify_zip(self.app, synthetic)
        clean = read_sources()
        omitted = {entry['path']:entry['before'] for entry in p['removed']}
        self.assertEqual(omitted,{n:h for n,h in clean.items() if n not in files})
        self.assertEqual(set(clean), set(files) | set(omitted))
        self.assertEqual(sorted(n for n,h in files.items() if clean[n] != h), sorted(p['changed']))

    def test_independent_rebuild_and_code_ledger(self):
        with zipfile.ZipFile(self.app) as app, zipfile.ZipFile(self.lab) as lab:
            patch = json.loads(lab.read('Sandbox/Patch.json'))
            csvrows = list(csv.DictReader(io.StringIO(app.read('Changes.csv').decode('utf-8-sig'))))
            self.assertEqual(len(csvrows), 78)
            self.assertEqual(len(list(csv.DictReader(io.StringIO(
                app.read('Sync-Checks.csv').decode('utf-8-sig'))))), 533)
            keys = dict(zip(('wetype_update.exe','wetype_server.exe','wetype_renderer.exe',
                             'libwxhld.dll','wetap_business.dll','ime_net.dll'), 'USRLBN'))
            notify = {'U':0xAC4B9D,'S':0x15DE89,'R':0x511D3C}
            self.assertEqual({Path(e['path']).name for e in patch['modules']},set(keys))
            for e in patch['modules']:
                name = e['path']
                key = keys[Path(name).name]
                orig = (SOURCE / name).read_bytes()
                new = app.read('App/' + name)
                self.assertEqual(sha(orig),e['before'])
                self.assertEqual(sha(new),e['after'])
                replay = bytearray(orig[:e['length']])
                for edit in e['edits']:
                    pos = edit['offset']
                    data = bytes.fromhex(edit['hex'])
                    replay[pos:pos+len(data)] = data
                self.assertEqual(sha(replay),sha(new))
                with pefile.PE(data=new, fast_load=True) as image:
                    self.assertTrue(image.verify_checksum())
                    self.assertEqual(image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size,0)
                    rebuilt = bytearray(orig[:len(new)])
                    for row in csvrows:
                        if row['Module'] != key:
                            continue
                        pos = image.get_offset_from_rva(int(row['RVA'],16))
                        old, edit = bytes.fromhex(row['Before']), bytes.fromhex(row['After'])
                        self.assertEqual(len(old),len(edit))
                        self.assertEqual(rebuilt[pos:pos+len(old)],old)
                        rebuilt[pos:pos+len(edit)] = edit
                    if key in notify:
                        p = image.get_offset_from_rva(notify[key])
                        self.assertEqual(orig[p:p+6], new[p:p+6])
                    for s in image.sections:
                        if s.Characteristics & 0x20000000:
                            a, b = s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData
                            self.assertEqual(sha(rebuilt[a:b]),sha(new[a:b]), name)

    @unittest.skipUnless(shutil.which('powershell.exe'), 'Windows PowerShell needed')
    def test_reject_unexpected_inputs(self):
        # Deliberately omit the installer. No test passes the install switch.
        # Let Windows PowerShell locate its own built-ins when Python runs under pwsh 7.
        env = {k:v for k,v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
        def reject(script, *args, expected):
            proc = subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',
                                   str(script),*args],capture_output=True,timeout=30,env=env)
            self.assertNotEqual(proc.returncode,0)
            self.assertIn(expected,proc.stdout+proc.stderr)

        with tempfile.TemporaryDirectory(dir=DIST) as temp, zipfile.ZipFile(self.lab) as lab:
            root = Path(temp)
            demo = root/'Sandbox'
            script = demo/'Install-Preview.ps1'
            for item in ['Sandbox/Install-Preview.ps1','New-PreviewSandbox.ps1','Sandbox/Patch.json']:
                lab.extract(item, root)
            generator = root/'New-PreviewSandbox.ps1'
            (demo/'synthetic.txt').write_bytes(b'test')
            (demo/'another.txt').write_bytes(b'test')
            reject(generator,expected=b'Unexpected Sandbox contents')
            self.assertFalse((root/'WeType-Lite.wsb').exists())
            fake = root / 'fake'
            target = fake / VERSION / 'wetype_update.exe'
            target.parent.mkdir(parents=True)
            target.write_bytes(b'wrong version')
            reject(script,'-CheckExtractedRoot',str(fake),expected=b'File identity check failed')
            self.assertEqual(target.read_bytes(),b'wrong version')
            (demo/'Patch.json').write_bytes(b'{}')
            reject(script,expected=b'File identity check failed')


if __name__ == '__main__':
    unittest.main()
