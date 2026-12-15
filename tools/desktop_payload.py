"""Assemble the desktop input runtime from the fixed, unpaired program archive."""
import hashlib
import json
import struct
from pathlib import Path
import tempfile
from types import SimpleNamespace
import zipfile

import pefile
import side_build as side
from verify_side import DIST, require, verify
from slim_build import audit, source_modules, FILES, compare_sync, verify_sync

VERSION = side.VERSION
STAGE = DIST/'desktop-msi'
APP = STAGE/'App'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def check_sync_dispatch(original, current):
    """Keep both triggers, the queued callback, and the three transfer paths."""
    for rva, target in [
        (0x1f7a68, 0x1f44d0), (0x1fce1f, 0x1f44d0), (0x1f4637, 0x282c10),
        (0x282d64, 0x283150), (0x2831cd, 0x281840), (0x281896, 0x2817c0),
        (0x28181e, 0x2824e0), (0x282824, 0x4c24e0), (0x282855, 0x4c2c60),
        (0x282889, 0x4b4bb0),
    ]:
        # The async task records the address of the callback using LEA.
        op = b'\x48\x8d\x0d' if rva == 0x282d64 else b'\xe8'
        expected = op + struct.pack('<i', target - rva - len(op) - 4)
        p = original.off(rva)
        require(original.b[p:p+len(expected)] == expected == current[p:p+len(expected)],
                f'sync dispatch {rva:#x}')
    for start, end in [(0x1f7a36, 0x1f7a6d), (0x4bfc4d, 0x4bfc86)]:
        p = original.off(start)
        require(original.b[p:p+end-start] == current[p:p+end-start], f'sync guard {start:#x}')


def verify_sync_paths(app):
    checks = {}
    with source_modules():
        evidence = verify_sync.verify_all()
        for k in ('U','S','L'):
            original = audit.Image(k)
            current = (app / side.local(FILES[k])).read_bytes()
            if k == 'L':
                check_sync_dispatch(original, current)
            pair = SimpleNamespace(key=k, a=original, old=original.b, new=current)
            checks[k] = len(compare_sync(pair, evidence))
    require(sum(checks.values()) == len(evidence) == 533, 'dictionary references')
    return checks


def assemble(app):
    verify(side.SRC, side.PIN)
    edits, files = [], {}
    with zipfile.ZipFile(side.SRC) as archive:
        manifest = json.loads(archive.read('Preview.json'))['files']
        require(len(manifest) == 653, 'original preview inventory')
        for original, pin in sorted(manifest.items()):
            leaf = Path(original).name
            if leaf in side.SKIP:
                continue
            data = archive.read('App/' + original)
            require(side.digest(data) == pin, original)
            name = original
            if leaf in side.TARGETS:
                name = side.local(original)
                data = side.customize(original, data, edits, desktop=True)
                require(b'uiAccess=\'true\'' not in data and b'uiAccess="true"' not in data, name)
                with pefile.PE(data=data, fast_load=True) as image:
                    require(image.verify_checksum(), name)
                    require(not image.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size, name)
                if '_tip_x' in leaf:
                    require('wetype_tip_core_'.encode('utf-16le') not in data, name)
            dest = app / name
            require(dest.resolve().is_relative_to(app.resolve()) and ':' not in name
                    and name not in files and '\\' not in name, name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open('xb') as f:
                f.write(data)
            files[name] = side.digest(data)
    require(len(files) == 649 and len(set(k for k,_,_ in edits)) == 7, 'desktop count')
    require(not any('Private package folder' in e[2] for e in edits), 'desktop redirects')
    return {'version':VERSION, 'preview':side.PIN, 'files':files, 'sync':verify_sync_paths(app)}


def verified(app=APP):
    meta = json.loads((STAGE/'Desktop.json').read_text('utf-8'))
    require(meta['preview'] == side.PIN and meta['version'] == VERSION and len(meta['files']) == 649,
            'payload manifest')
    expected = meta['files']
    actual = set()
    for path in app.rglob('*'):
        require(path.resolve() == path and not path.is_junction() and not path.is_symlink(), 'unexpected link')
        if path.is_file():
            name = path.relative_to(app).as_posix()
            require(name in expected, 'unknown payload file')
            verify(path, expected[name])
            actual.add(name)
    require(set(expected) == actual, 'payload content')
    return meta


if __name__ == '__main__':
    STAGE.mkdir(exist_ok=True)
    require(not APP.exists(), 'desktop stage already exists')
    with tempfile.TemporaryDirectory(dir=STAGE) as tmp:
        app = Path(tmp)/'App'
        meta = assemble(app)
        app.rename(APP)
        (STAGE/'Desktop.json').write_text(json.dumps(meta, sort_keys=True, indent=2)+'\n', encoding='utf-8')
    verified()
    print('Desktop files', len(meta['files']), 'sync', meta['sync'], 'manifest', digest(STAGE/'Desktop.json'))
