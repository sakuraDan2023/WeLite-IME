"""Build the offline-only local trial from the verified, unpaired program tree."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from verify_pad import COMPONENTS, verify_inputs
from project_paths import NATIVE
from verify_side import ABI, DIST, PROBES, require, verify
from verify_typing import EDITION, PIN, PROGRAM

ARCHIVE = 'WeLite-Offline-' + ABI + '-x64'
KIT = f'WeLite-{ABI}-{EDITION}'
# Keep the two workers, typed input and rendering dependencies and both
# versions of the isolated TIP for the startup tests. No settings process.
BINARIES = {
    'welite_renderer.exe', 'welite_server.exe', 'welite_tip_x64.dll', 'welite_tip_x86.dll',
    'WeUIResource.dll', 'wetap_business.dll', 'libwxhld.dll', 'dbghelp.dll', 'heif.dll',
    'libde265.dll', 'ime_net.dll', 'wcwss.dll', 'XNet.dll', 'tensorflowlite_c.dll'
}
GUIDE = """WeLite 3.0.3.11　Windows x64 离线试打

解压到独立目录，双击 WeLite.exe。无需安装 Python、管理员权限或系统注册。
在试打窗口切换到英文键盘，输入 nihao，按空格选“你好”。数字键选词，退格修正，Esc 取消。
只用虚构测试词。退出时请关闭编辑窗口，等控制台自动退出以完成临时容器清理。
如果文件校验失败，请重新解压到一个空目录。不要直接运行内部程序。

这是独立窗口内的离线测试，未接入 Win + 空格。没有配对、在线同步或永久个人词库。
每次运行创建新的 AppContainer，输入服务和候选窗没有网络能力。
未包含更新及设置宿主。引擎仍依赖部分网络库，未证明所有非打字代码均已移除。
可选复测命令
WeLite.exe --test   原生候选、多窗口试打和文本服务回调
WeLite.exe --focus  点击自动试打窗口，验证 Windows 在该进程内分发固定按键
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def allowed():
    verify_inputs()
    manifest = json.loads((DIST / KIT / 'Side.json').read_bytes())['files']
    names = {ABI + '/' + f for f in BINARIES}
    names.update(f'WeliteCore_{ABI}/{arch}/welite_tip_core.dll' for arch in ['x64', 'x86'])
    dictionaries = [n for n in manifest if n.startswith(ABI + '/BuildIn/')]
    require(len(dictionaries) == 33, 'built-in dictionary count')
    names.update(dictionaries)
    inputs = {KIT + '/' + n: manifest[n] for n in sorted(names)}
    inputs.update(COMPONENTS)
    inputs.update({PROGRAM.name: PIN, 'PrivateTip32.exe': PROBES['PrivateTip32.exe']})
    return inputs


def create(parent):
    target = parent / ARCHIVE
    target.mkdir()
    entries = allowed()
    for name, sha in entries.items():
        dest = target / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(DIST / name, dest)
        verify(dest, sha)
    doc = target / 'ReadMe.txt'
    doc.write_bytes(GUIDE.replace('\n','\r\n').encode('utf-8-sig'))
    entries[doc.name] = digest(doc.read_bytes())
    hashes = parent / 'offline.txt'
    hashes.write_text(''.join(f'{h} {p}\n' for p,h in entries.items()), encoding='utf-8')
    csc = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    app = target / 'WeLite.exe'
    subprocess.run([str(csc), '/nologo', '/target:exe', '/platform:x64', '/optimize+',
                    '/codepage:65001', f'/out:{app}', f'/resource:{hashes},OfflineHashes',
                    str(NATIVE / 'PortableTrial.cs')], check=True)
    entries[app.name] = digest(app.read_bytes())
    subprocess.run([str(app), '--check'], cwd=target, check=True)
    return target, entries


def main():
    out = DIST / (ARCHIVE + '.zip')
    with tempfile.TemporaryDirectory(dir=DIST, prefix='pack-') as tmp:
        parent = Path(tmp)
        stage, files = create(parent)
        package = parent / out.name
        with zipfile.ZipFile(package, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=3) as z:
            for name in sorted(files):
                z.write(stage / name, ARCHIVE + '/' + name)
        with zipfile.ZipFile(package) as z:
            require(sorted(z.namelist()) == sorted(ARCHIVE + '/' + p for p in files), 'archive members')
            for name, sha in files.items():
                require(digest(z.read(ARCHIVE + '/' + name)) == sha, name)
            z.extractall(parent / 'verify')
        extracted = parent / 'verify' / ARCHIVE
        # The launcher must refuse an extra file, even inside a nested folder.
        extra = extracted / KIT / ABI / 'unexpected.txt'
        extra.write_bytes(b'fixture')
        exe = str(extracted / 'WeLite.exe')
        require(subprocess.run([exe, '--check'], cwd=extracted, capture_output=True).returncode == 3,
                'unexpected input accepted')
        extra.unlink()
        test = subprocess.run([exe, '--test'], cwd=extracted, capture_output=True, timeout=130)
        result = test.stdout.decode('ascii', errors='replace')
        if test.returncode or test.stderr:
            print(result[-1800:])
        require(test.returncode == 0 and not test.stderr, 'archive trial failed')
        require(result.count('Disposable profile removed') == 3 and
                'pad fixed sequence events=10 commits=2 readback=1' in result and
                'pad sink visits=20' in result, 'incomplete trial')
        package.replace(out)
        with out.open('rb') as f:
            sha = hashlib.file_digest(f, 'sha256').hexdigest()
        report = dict(sha256=sha, bytes=out.stat().st_size, entries=len(files),
                      archive_hashes_checked=True, unexpected_file_rejected=True,
                      native_single=True, native_two_windows=True, local_sink=True,
                      system_switch_tested=False, phone_sync_available=False)
        out.with_suffix('.json').write_text(json.dumps(report,indent=2) + '\n', encoding='utf-8')
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
