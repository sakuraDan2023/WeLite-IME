"""Read the pinned WeType 3.0.3.11 installer as data. Never load or execute it."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path
import struct
import uuid

import pefile
from iced_x86 import Decoder, Mnemonic, OpKind

from project_paths import DIST
SETUP = DIST / "WeTypeSetup_3.0.3.11_3.exe"
SHA256 = "7ec49332039ab4c049191b66558f4568d5e33c35d97439ac02a64f1d69ad8f3a"
PLUGIN = "ec586d0bfa80dbdbdc3e3c9c4ba63a349305588a7d66ad9233864154f3d82350"
CLASS = "86598fb9-66a2-463e-b9c2-aeb906d477ad"
PROFILE = "607fdf85-fcc8-4dbd-a365-41296f980c9c"
CATEGORIES = {
    "DISPLAYATTRIBUTEPROVIDER": "046b8c80-1647-40f7-9b21-b93b81aabc1b",
    "COMLESS": "364215d9-75bc-11d7-a6ef-00065b84435c",
    "INPUTMODECOMPARTMENT": "ccf05dd7-4a87-11d7-a6e2-00065b84435c",
    "UIELEMENTENABLED": "49d2f9cf-1f5e-11d7-a6d3-00065b84435c",
    "KEYBOARD": "34745c63-b2f0-4784-8b67-5e12c8701a31",
    "IMMERSIVESUPPORT": "13a016df-560b-46cd-947a-4c3af1e0e35d",
    "SYSTRAYSUPPORT": "25504fb4-7bab-4bc1-9c69-cf81890f0ef5",
}


def need(condition, label):
    if not condition:
        raise ValueError(label)


def block(f):
    n, = struct.unpack('<I', f.read(4))
    size = n & 0x7fffffff
    need(5 <= size <= 32 << 20, 'unexpected block size')
    b = f.read(size)
    need(len(b) == size, 'short block')
    if not n >> 31:
        return b
    need(b[:5] == b'\x5d\x00\x00\x00\x04', 'unexpected LZMA properties')
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
        {'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 26}])
    data = decoder.decompress(b[5:], max_length=(32 << 20) + 1)
    need(len(data) <= 32 << 20, 'expanded block too large')
    return data


def nsis_header(f):
    f.seek(135168)
    _, magic, size, _ = struct.unpack('<I16sII', f.read(28))
    need(magic == b'\xef\xbe\xad\xdeNullsoftInst', 'NSIS signature')
    header = block(f)
    origin = f.tell()
    need(len(header) == size == 135466, 'NSIS header')
    return header, origin


def package(f):
    need(hashlib.file_digest(f, 'sha256').hexdigest() == SHA256, 'unexpected setup hash')
    header, origin = nsis_header(f)
    sections, num, commands, n, strings, _, end = struct.unpack_from('<7I', header, 12)
    need(num == 2 and n == 2987 and strings - commands == n * 28, 'NSIS blocks')
    for section, expected in enumerate([(129, 751), (2920, 52)]):
        pos = sections + section * ((commands - sections) // num)
        need(struct.unpack_from('<II', header, pos + 12) == expected, 'section start/length')
    op = list(struct.iter_unpack('<7i', header[commands:strings]))
    table = header[strings:end].decode('utf-16le', errors='surrogatepass')

    def name(i):
        return table[i:table.index('\0', i)]

    def extract(i, leaf):
        need(op[i][0] == 20 and name(op[i][2]).split('\\')[-1] == leaf, 'payload ' + leaf)
        f.seek(origin + op[i][3])
        return block(f)

    for i, method in [(1457, 'pluginInstall'), (1486, 'StartInstall'),
                      (2127, 'pluginInstall'), (2677, 'StartInstall'),
                      (2924, 'PrepareSystemCore'), (2947, 'InstallFailed'),
                      (2958, 'DeleteWetypeRegKey'), (2965, 'WriteRegistryIni'),
                      (2971, 'SetWetypeRegValue')]:
        need(op[i][0] == 44 and op[i][1] == op[130][2] and name(op[i][2]) == method, method)
    need(op[2926][0] == 26 and name(op[2926][2]) == '0' and
         op[2926][3:5] == (0, 2951) and op[2949][0] == 3, 'failure branch')
    plugin = extract(130, 'WeChatInstallDll.dll')
    need(hashlib.sha256(plugin).hexdigest() == PLUGIN, 'installer plugin')
    return plugin, {k: extract(i, leaf) for k, i, leaf in [
        ('uninstall', 144, 'Uninstall.exe'),
        ('downloader', 170, 'wetype_installer.exe'), ('service', 173, 'wetype_service.exe'),
        ('tip64', 178, 'wetype_tip_x64.dll'), ('tip32', 179, 'wetype_tip_x86.dll'),
        ('core64', 864, 'wetype_tip_core.dll'), ('core32', 866, 'wetype_tip_core.dll')]}


def check_uninstaller(data):
    need(hashlib.sha256(data).hexdigest() ==
         '2a3fd923c04015d77b43f9167deab9a0dd077046b91a6f01bfb5b9d82b52dea3', 'uninstaller')
    f = io.BytesIO(data)
    f.seek(135168)
    flag, magic, size, _ = struct.unpack('<I16sII', f.read(28))
    need(flag == 1 and magic == b'\xef\xbe\xad\xdeNullsoftInst', 'uninstall NSIS signature')
    header = block(f)
    need(len(header) == size == 27460, 'uninstall header')
    commands, count, strings, _, end = struct.unpack_from('<5I', header, 20)
    need(count == 717 and strings - commands == count * 28, 'uninstall blocks')
    table = header[strings:end].decode('utf-16le', errors='surrogatepass')
    for i, method in [(26, 'DeleteAllProfileCache'), (31, 'DeleteWetypeRegKey'),
                      (364, 'UninstallService'), (427, 'UnRegSvr32Dll')]:
        cmd, plugin, name = struct.unpack_from('<iii', header, commands + 28 * i)
        need(cmd == 44 and table[plugin:table.index('\0', plugin)].endswith('WeChatInstallDll.dll')
             and table[name:table.index('\0', name)] == method, method)


class ReadPE:
    def __init__(self, data, bits):
        self.data, self.bits = data, bits
        self.pe = pefile.PE(data=data, fast_load=True)
        self.pe.parse_data_directories(directories=[0])
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        need(self.pe.FILE_HEADER.Machine == {32: 0x14c, 64: 0x8664}[bits], 'architecture')

    def raw(self, rva, n):
        pos = self.pe.get_offset_from_rva(rva)
        return self.data[pos:pos+n]

    def ins(self, rva):
        x = Decoder(self.bits, self.raw(rva, 15), ip=rva).decode()
        need(not x.is_invalid, hex(rva))
        return x

    def exported(self, name, rva):
        need(any(e.name == name.encode() and e.address == rva
                 for e in self.pe.DIRECTORY_ENTRY_EXPORT.symbols), name)

    def call(self, rva, target):
        x = self.ins(rva)
        need(x.mnemonic == Mnemonic.CALL and x.near_branch_target == target, hex(rva))

    def push(self, rva, value):
        x = self.ins(rva)
        need(x.mnemonic == Mnemonic.PUSH and x.immediate(0) == value, hex(rva))

    def slot(self, rva, offset):
        x = self.ins(rva)
        need(x.mnemonic == Mnemonic.CALL and x.op0_kind == OpKind.MEMORY and
             x.memory_displacement == offset, hex(rva))

    def label(self, rva, value, wide=False):
        encoded = (value + '\0').encode('utf-16le' if wide else 'ascii')
        x = self.ins(rva)
        need(x.mnemonic == Mnemonic.PUSH and
             self.raw(x.immediate(0) - self.base, len(encoded)) == encoded, value)

    def guid(self, rva, value):
        need(self.raw(rva, 16) == uuid.UUID(value).bytes_le, value)


def check_plugin(data):
    p = ReadPE(data, 32)
    for name, pos in [('PrepareSystemCore', 0x5adb40), ('StartInstall', 0x5a3e80),
                      ('WriteRegistryIni', 0x59e6f0), ('SetCurrentIME', 0x5ae1c0)]:
        p.exported(name, pos)
    for site, dest in [(0x5adc84, 0x5abff0), (0x5b9e98, 0x5a3c30),
                       (0x5a3c69, 0x59ed40), (0x5a208a, 0x5ac320),
                       (0x5ac5a2, 0x5ac240), (0x5ac66e, 0x5ac240),
                       (0x5a20fb, 0x5ade30), (0x5a3d0e, 0x5ae230),
                       (0x5ae2a0, 0x596b50), (0x5ae2a9, 0x5b1300)]:
        p.call(site, dest)
    p.label(0x5adc7f, 'prepare-system-core', True)
    p.label(0x5ac397, 'regsvr32.exe', True)
    p.label(0x5adeb8, 'install system-core-prepared', True)
    p.label(0x5adf5b, 'start', True)
    p.label(0x5b13ee, '0x0804:', True)
    p.label(0x5b15ae, 'InstallLayoutOrTip')
    p.label(0x5b15d1, 'SetDefaultLayoutOrTip')
    p.guid(0x76aed0, CLASS)
    p.guid(0x76aec0, PROFILE)
    p.guid(0x7794d0, '71c6e74c-0f28-11d8-a82a-00065b84435c')
    for rva in (0x5b1366, 0x5b1728, 0x5ae2c2, 0x5ae2df, 0x5ae2f3):
        p.push(rva, p.base + 0x76aed0)
    for rva in (0x5b1394, 0x5b1721, 0x5ae2b6, 0x5ae2d3, 0x5ae2ee):
        p.push(rva, p.base + 0x76aec0)
    for site, value in [(0x5b15fc, 0), (0x5b163d, 0), (0x5b171a, 0x30000000),
                        (0x5b172d, 0x804), (0x5ae2b4, 1), (0x5ae2d1, 1)]:
        p.push(site, value)
    for site, slot in [(0x5b1735, 0xc), (0x5ae2c8, 0x44),
                       (0x5ae2e5, 0x4c), (0x5ae300, 0x24)]:
        p.slot(site, slot)


def check_tips(images):
    p = ReadPE(images['tip64'], 64)
    q = ReadPE(images['tip32'], 32)
    p.exported('DllRegisterServer', 0x6b40)
    q.exported('DllRegisterServer', 0x6780)
    for site, target in [(0x6b92, 0x1e400), (0x6ba4, 0x1e940), (0x6baf, 0x1e740)]:
        p.call(site, target)
    for site, target in [(0x67cd, 0x18d10), (0x67e3, 0x19130), (0x67f1, 0x19050)]:
        q.call(site, target)
    p.guid(0x1f90d8, CLASS)
    p.guid(0x1f90e8, PROFILE)
    p.guid(0x1f9560, '892f230f-fe00-4a41-a98e-fcd6de0d35ef')
    for rva, slot in [(0x1e9ae, 0x18), (0x1ea1e, 0x28), (0x1eab8, 0xa8)]:
        need(p.ins(rva).memory_displacement == slot, 'profile vtable slot')
    need(p.ins(0x1ba00).immediate(1) == 0x804 and p.ins(0x1b9e0).immediate(1) == 102,
         'language and display name')
    for i, category in enumerate(CATEGORIES.values()):
        source = p.ins([0x1610, 0x1617, 0x1625, 0x1633, 0x1641, 0x164f, 0x165d][i])
        p.guid(source.ip_rel_memory_address, category)
        store = p.ins([0x161e, 0x162c, 0x163a, 0x1648, 0x1656, 0x1664, 0x166b][i])
        need(store.op0_kind == OpKind.MEMORY and store.ip_rel_memory_address == 0x25b530 + 16*i,
             'category initialization')
        need(p.ins(0x1e7ac + i * 43).ip_rel_memory_address == 0x25b530 + 16 * i,
             'category argument')
        need(p.ins(0x1e7b9 + i * 43).mnemonic == Mnemonic.CALL, 'category call')
    p.guid(0x1f91b0, '49d2f9ce-1f5e-11d7-a6d3-00065b84435c')
    need(p.ins(0x1e8d8).memory_displacement == 0x20, 'category removal')


def host_matches(images):
    """Only fixed HKLM paths and program files. Do not query user data or logs."""
    import os
    import winreg
    need(struct.calcsize('P') == 8, 'use 64-bit Python')
    windows = Path(os.environ['SystemRoot'])
    program = Path(os.environ['ProgramFiles']) / 'Tencent/WeType'
    base = program / '3.0.3.11'
    cls, profile = '{' + CLASS + '}', '{' + PROFILE + '}'
    tip = 'SOFTWARE\\Microsoft\\CTF\\TIP\\' + cls
    paths = {'tip64': windows / 'System32/wetype_tip.dll',
             'tip32': windows / 'SysWOW64/wetype_tip.dll',
             'service': base / 'wetype_service.exe', 'downloader': base / 'wetype_installer.exe',
             'uninstall': base / 'Uninstall.exe',
             'core64': program / 'WetypeCore_3.0.3.11/x64/wetype_tip_core.dll',
             'core32': program / 'WetypeCore_3.0.3.11/x86/wetype_tip_core.dll'}
    matches = {name: path.read_bytes() == images[name] for name, path in paths.items()}
    system_core = windows / 'System32/wetype_tip_core_3.0.3.11.dll'
    matches['system_core64'] = system_core.read_bytes() == images['core64']
    manifest = (windows / 'System32/wetype_system_core_manifest.v1').read_text('utf-8').splitlines()
    matches['system_manifest'] = (
        len(manifest) == 2 and manifest[0] == 'WETYPE_SYSTEM_CORE_MANIFEST_V1'
        and Path(manifest[1]) == system_core)
    for name, view in [('tip64', winreg.KEY_WOW64_64KEY), ('tip32', winreg.KEY_WOW64_32KEY)]:
        def machine(sub):
            return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_READ | view)
        with machine('SOFTWARE\\Classes\\CLSID\\' + cls + '\\InprocServer32') as key:
            matches[name + '_com'] = (Path(winreg.QueryValueEx(key, '')[0]) == paths[name] and
                                      winreg.QueryValueEx(key, 'ThreadingModel')[0] == 'Apartment')
        with machine(tip + '\\Category\\Category') as key:
            actual = {winreg.EnumKey(key, i).strip('{}').lower()
                      for i in range(winreg.QueryInfoKey(key)[0])}
            matches[name + '_categories'] = actual == set(CATEGORIES.values())
        with machine(tip + '\\LanguageProfile\\0x00000804\\' + profile) as key:
            matches[name + '_enabled'] = winreg.QueryValueEx(key, 'Enable')[0] == 1
            matches[name + '_resource'] = winreg.QueryValueEx(
                key, 'Display Description')[0].casefold() == ('@' + str(paths['tip64']) + ',-102').casefold()
        with machine('SOFTWARE\\Tencent\\WeType') as key:
            matches[name + '_install'] = (winreg.QueryValueEx(key, 'Version')[0] == '3.0.3.11' and
                                          Path(winreg.QueryValueEx(key, 'InstallPath')[0]) == base)
    return matches


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', action='store_true', help='also read original HKLM entries and program files')
    args = parser.parse_args()
    with SETUP.open('rb') as f:
        plugin, images = package(f)
    check_plugin(plugin)
    check_tips(images)
    check_uninstaller(images['uninstall'])
    report = {'version': '3.0.3.11', 'setup_sha256': SHA256, 'plugin_sha256': PLUGIN,
              'payload_sha256': {k: hashlib.sha256(v).hexdigest() for k, v in images.items()},
              'checked_static_landmarks': True, 'categories': list(CATEGORIES),
              'observed_activate_flags_in_code': '0x30000000', 'executed_installer': False}
    if args.host:
        report['host_matches'] = host_matches(images)
    print(json.dumps(report, indent=2))
    need(all(report.get('host_matches', {}).values()), 'installed version differs from pinned installer')


if __name__ == '__main__':
    main()
