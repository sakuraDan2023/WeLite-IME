"""Validate the MSI offline or check the installed program and TSF registration."""
import argparse
import ctypes as w
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile

from build_desktop import MSI, STAGE, TOOL, PIN, TOOL_PIN, VERSION, PRODUCT, APP, CLS
from desktop_payload import digest, verified, verify_sync_paths
from verify_side import DIST, require, verify
from verify_acceptance import CLASSES, APP as TEST, HASH
import settings_ui
import typing_features
import typing_menu
import desktop_settings as native


def read_streams(out):
    api = w.WinDLL('msi.dll', winmode=0x800)
    def call(fn, *args):
        rc = getattr(api, fn)(*args)
        if rc:
            raise OSError(fn, rc)
    db = w.c_uint()
    call('MsiOpenDatabaseW', str(MSI), None, w.byref(db))
    try:
        for query, file in [
            ("SELECT `Data` FROM `_Streams` WHERE `Name`='WeLite.cab'", 'WeLite.cab'),
            ("SELECT `Data` FROM `Binary` WHERE `Name`='WeLiteProfileTool'", 'helper.exe'),
            ("SELECT `Data` FROM `Icon` WHERE `Name`='WeLiteProfile.exe'", 'icon.exe')
        ]:
            view, rec = w.c_uint(), w.c_uint()
            try:
                call('MsiDatabaseOpenViewW', db, query, w.byref(view))
                call('MsiViewExecute', view, 0)
                call('MsiViewFetch', view, w.byref(rec))
                buf = w.create_string_buffer(1 << 20)
                with (out / file).open('xb') as f:
                    while True:
                        count = w.c_uint(len(buf))
                        call('MsiRecordReadStream', rec, 1, buf, w.byref(count))
                        f.write(buf.raw[:count.value])
                        if not count.value:
                            break
            finally:
                api.MsiCloseHandle(rec)
                api.MsiCloseHandle(view)
    finally:
        api.MsiCloseHandle(db)


def com_check(out, extracted, file_ids):
    verify(TEST, HASH)
    home = out/'pair'
    home.mkdir()
    shutil.copyfile(TEST, home/TEST.name)
    for name, pin in CLASSES.items():
        verify(DIST/name, pin)
        dest = home / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(DIST/name, dest)
    folder = home/'WeLite-3.0.3.11-side2-local-trial'
    for name in (typing_menu.TIP64, typing_menu.TIP32,
                 VERSION+'/welite_tip_x64.dll', VERSION+'/welite_tip_x86.dll'):
        dst = folder/name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(extracted/file_ids[name], dst)
    run = subprocess.run([str(home/TEST.name),'--pairs'], cwd=home, capture_output=True, timeout=70)
    print(run.stdout.decode('ascii', errors='replace'), flush=True)
    require(not run.returncode and not run.stderr and b'Disposable profile removed' in run.stdout and
            run.stdout.count(b' 00000000') == 4, 'isolated COM identity checks')


def reviewed_hashes():
    verify(STAGE/'Desktop.json', PIN)
    hashes = verified()['files'].copy()
    require(hashes[settings_ui.MODULE] == settings_ui.BASE, 'settings input')
    hashes[settings_ui.MODULE] = settings_ui.RESULT
    require(hashes[native.HOST] == native.INPUT, 'settings host input')
    hashes[native.HOST] = native.OUTPUT
    for name, result in typing_features.RESULT.items():
        require(hashes[name] == typing_features.BASE[name], 'typing module input')
        hashes[name] = result
    for name, result in typing_menu.RESULT.items():
        require(hashes[name] == typing_menu.BASE[name], 'typing menu input')
        hashes[name] = result
    hashes[TOOL.name] = TOOL_PIN
    require(len(hashes) == 650, 'reviewed file count')
    return hashes


def check_installation():
    """Only inspect the fixed program tree and WeLite's own registry entries."""
    import winreg
    root = Path(os.environ['ProgramW6432']) / 'WeLite'
    require(root.resolve() == root and root.is_dir(), 'installed program directory')
    expected = reviewed_hashes()
    files = set()
    for path in root.rglob('*'):
        require(not path.is_symlink() and not path.is_junction()
                and path.resolve() == path, 'unexpected link')
        if path.is_file():
            name = path.relative_to(root).as_posix()
            require(name in expected, 'unknown program file')
            verify(path, expected[name])
            files.add(name)
    require(files == set(expected), 'installed files')
    for arch, bits in [('x86', winreg.KEY_WOW64_32KEY), ('x64', winreg.KEY_WOW64_64KEY)]:
        key = 'Software\\Classes\\CLSID\\' + CLS + '\\InprocServer32'
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | bits) as server:
            path = Path(winreg.QueryValueEx(server, '')[0])
            require(path == root / VERSION / f'welite_tip_{arch}.dll', f'{arch} COM path')
    subprocess.run([str(root / TOOL.name), '--check'], check=True, timeout=20)
    print('Installed files:', len(files), 'sync references:', verify_sync_paths(root))


def validate():
    hashes = reviewed_hashes()
    file_ids = json.loads((STAGE/'files.json').read_text('utf-8'))
    require(file_ids.keys() == hashes.keys() and len(set(file_ids.values())) == 650, 'file ids')
    with tempfile.TemporaryDirectory(dir=STAGE) as tmp:
        out = Path(tmp)
        read_streams(out)
        verify(out/'icon.exe', TOOL_PIN)
        verify(out/'helper.exe', TOOL_PIN)
        dest = out/'files'
        dest.mkdir()
        result = subprocess.run([str(Path(os.environ['SystemRoot'])/'System32/expand.exe'),
                                 str(out/'WeLite.cab'),'-F:*',str(dest)], capture_output=True)
        require(not result.returncode, 'cabinet expansion')
        require({f.name for f in dest.iterdir()} == set(file_ids.values()), 'cabinet members')
        for name, expected in hashes.items():
            verify(dest/file_ids[name], expected)
        # Check the final package, including the restored server, against the
        # same synchronization references as the original desktop tree.
        with tempfile.TemporaryDirectory(dir=out) as tree:
            from slim_build import FILES
            from side_build import local
            for key in ('U', 'S', 'L'):
                name = local(FILES[key])
                path = Path(tree) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(dest/file_ids[name], path)
            sync = verify_sync_paths(Path(tree))
        com_check(out, dest, file_ids)
    info = dict(package=MSI.name, sha256=digest(MSI), product=PRODUCT,
                files=len(hashes), embedded_helper_checked=True, bytes=MSI.stat().st_size,
                settings=settings_ui.RESULT, host=hashes[native.HOST], sync=sync,
                typing={name: hashes[name] for name in typing_features.RESULT},
                menu=typing_menu.RESULT,
                com_both_orders=True, system_switch='separate live test')
    (DIST/'Desktop-Verified.json').write_text(json.dumps(info, indent=2)+'\n',encoding='utf-8')
    print(info)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--installed', action='store_true', help='check the installed desktop version')
    if parser.parse_args().installed:
        check_installation()
    else:
        validate()
