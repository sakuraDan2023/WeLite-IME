"""Build the isolated WeType 3.0.3.11 x64 preview from a pinned vendor distribution.

No user profile, installed IME, registry, server, credentials or running process
are inputs. The signed setup is never executed by this builder.
"""
from pathlib import Path
import contextlib
import csv
import hashlib
import io
import json
import os
import re
import struct
import tempfile
import zipfile

import pefile
from iced_x86 import Decoder, FlowControl
from project_paths import ROOT, DIST, AUDIT, DOCS, MANIFESTS, SCRIPTS
import audit
import verify_sync

VERSION = '3.0.3.11'
SOURCE = DIST / 'slim-source'
ORIGINAL = DIST / 'WeTypeSetup_3.0.3.11_3.exe'
SETUP_SHA = '7ec49332039ab4c049191b66558f4568d5e33c35d97439ac02a64f1d69ad8f3a'
TREE_SHA = '4c83c77fa0a22225a1288fd20b32ff3d7a9a200f5cbdd78745ad59e1dd4aa9db'
KEYS = ('U', 'S', 'R', 'L', 'B', 'N')
FILES = {k: VERSION + '/' + audit.modules[k].name for k in KEYS}
ABSENT = {
    'record_windows_plugin.dll': '语音录音插件',
    'sentry_flutter_plugin.dll': 'Flutter 诊断插件',
    'desktop_drop_plugin.dll': '文件拖放插件',
    'CrashRpt1500.dll': '原生崩溃收集',
    'CrashSender1500.exe': '原生崩溃发送程序',
    'crashrpt_lang.ini': '崩溃发送界面',
    'wetype_tip_arm.dll': '非 x64 平台',
    'wetype_tip_arm64.dll': '非 x64 平台',
    'wetype_tip_arm64ec.dll': '非 x64 平台',
    'voice_engine/vad/CMS_40dim_chi.bin': '语音活动检测',
    'voice_engine/vad/configure.16k.20221116.offline': '语音活动检测',
    'voice_engine/vad/model_16k_20210121_iter07.bin': '语音活动检测',
}
DROP = {VERSION + '/' + name: reason for name, reason in ABSENT.items()}
PLUGINS = {
    0xFCAFF8: ('desktop_drop_plugin.dll', 'DesktopDropPluginRegisterWithRegistrar'),
    0xFCB0A6: ('record_windows_plugin.dll', 'RecordWindowsPluginCApiRegisterWithRegistrar'),
    0xFCB1E8: ('sentry_flutter_plugin.dll', 'SentryFlutterPluginRegisterWithRegistrar'),
}
CRASH = {
    'U': (0x6D50E3, 0x6D62A0, 0xB5309D, 0xAC4B98, 0xAC4B9D),
    'S': (0xB680E, 0xB9D60, 0x1C4148, 0x15DE84, 0x15DE89),
    'R': (0x7D521, 0x8F510, 0x16ED47, 0x511D37, 0x511D3C),
}
# Force an already existing early exit. Targets must stay in the same unwind range.
EXITS = {
    'U': [
        (0xABDDAF, 0xABDFCF, '单条业务统计'),
        (0x8841DE, 0x884243, '语音窗口与原生语音桥创建'),
        (0x92BE1D, 0x92BE9D, '语音片段抽样上传调度'),
        (0x883EF7, 0x883FE1, '文件传输窗口创建'),
        (0x9FA733, 0x9FA8D5, '文件传输 P2P 初始化'),
        (0xA99D14, 0xA9A40B, '自动补丁下载调度'),
        (0x6EF9A0, 0x6EF9B3, '启动时获取问 AI 多轮页面'),
        (0xAA553F, 0xAA5555, '候选问 AI 的远程配置取值'),
    ],
    'S': [
        (0x1600AD, 0x1603EC, '单条业务统计'),
        (0xDAB24, 0xDB212, '组信息更新后的剪贴板分支'),
        (0xDB64E, 0xDB6EB, '输入焦点触发的剪贴板拉取'),
    ],
    'R': [(0x51323B, 0x51345B, '单条业务统计')],
    'L': [
        (0x2284D3, 0x229243, '上屏与删除事件组装'),
        (0x245329, 0x245DA6, '选择后删除内容统计'),
        (0x35E27F, 0x35E2CD, '上屏报告入队，保留原事件转发'),
        (0x35D5BC, 0x35DA5F, '上屏报告请求，保留锁释放'),
        (0x339B29, 0x339CAC, '云候选点击归因'),
    ],
    'N': [(0x36D67, 0x3719C, '网络统计请求批量发送')],
}
# Conditional branches that normally enter an optional feature. Keep fall-through.
FALL_THROUGH = {
    'U': [(0xAD9656, 0xAD965D, '跟踪事件定时器及启动时的缓存处理')],
    'S': [(0x1895C4, 0x18960A, '本地剪贴板历史处理'),
          (0xDECA8, 0xDECF8, '跨设备剪贴板发送处理')],
    'R': [(0x12717A, 0x127211, '推荐表情资源下载')],
    'L': [(0x81DE3F, 0x81DE4F, '引擎日志请求，保留锁释放')],
    'B': [(0xE64B1, 0xE64F1, '已缓存统计的重发')],
}
# Each jump keeps the same live objects and enters the original cleanup path.
SHORTCUTS = {
    'U': [(0x700274, 0x70056A, '状态栏问 AI 点击分支'),
          (0xA735E4, 0xA74689, '语音回顾保存，走原有失败返回和解锁路径')],
    'S': [(0xDCC30, 0xDD5CC, '剪贴板组推送事件 4'),
          (0xDD39A, 0xDD5CC, '剪贴板版本推送事件 7'),
          (0xD0970, 0xD1165, '向微信投递推荐表情'),
          (0x117855, 0x117B82, '剪贴板操作内容报告'),
          (0x117C19, 0x119B88, '候选词点击内容报告'),
          (0x162BF4, 0x163734, '独立 Sentry HTTP 异常报告')],
}
# Adjust the five parsed options and their two serialization paths only.
OPTIONS = [
    ('候选表情', 0x1B8EFB, 0x1B9674, 0x155CC4),
    ('候选推荐', 0x1B8F15, 0x1B96A7, 0x155D0C),
    ('云纠错', 0x1B9099, 0x1B988E, 0x155D97),
    ('按输入云搜索', 0x1B90B4, 0x1B98C2, 0x155E02),
    ('云联想', 0x1B90CF, 0x1B98F6, 0x155E6E),
]


def need(value, note):
    if not value:
        raise ValueError(note)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode()


def read_sources():
    need(ORIGINAL.resolve() == ORIGINAL and SOURCE.resolve() == SOURCE, 'Redirected source')
    with ORIGINAL.open('rb') as f:
        need(hashlib.file_digest(f, 'sha256').hexdigest() == SETUP_SHA, 'Unexpected setup')
    # Only inspect the isolated distribution tree. Pin its entire content before use.
    files = {}
    for p in sorted(SOURCE.rglob('*')):
        need(not p.is_symlink() and p.resolve() == p, 'Redirected source item')
        if p.is_file():
            name = p.relative_to(SOURCE).as_posix()
            need(name.isascii() and ':' not in name, 'Unexpected filename')
            with p.open('rb') as stream:
                files[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    tree = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    need(sha(tree) == TREE_SHA and set(DROP) <= files.keys(), 'Unexpected vendor tree')
    return files


@contextlib.contextmanager
def source_modules():
    saved = audit.modules.copy()
    try:
        for key, name in FILES.items():
            audit.modules[key] = SOURCE / name
        yield
    finally:
        audit.modules.update(saved)


def loads(pe):
    pe.parse_data_directories(directories=[1, 13])
    return {(d.dll.decode().lower(), i.name or i.ordinal, i.address - pe.OPTIONAL_HEADER.ImageBase)
            for attr in ('DIRECTORY_ENTRY_IMPORT', 'DIRECTORY_ENTRY_DELAY_IMPORT')
            for d in getattr(pe, attr, []) for i in d.imports}


class PreviewImage:
    def __init__(self, key, src_hash):
        self.key = key
        self.a = audit.Image(key)
        self.old = self.a.b
        need(sha(self.old) == src_hash, 'Source changed during build')
        self.new = bytearray(self.old)
        self.edits = []
        self.rows = []
        self.insns = {}
        self.removed = set()

    def edit(self, pos, before, after, label, rva=None):
        need(pos >= 0 and before and len(before) == len(after) and before != after, label)
        end = pos + len(before)
        need(self.old[pos:end] == self.new[pos:end] == before, 'Original bytes differ: '+label)
        need(all(end <= e['offset'] or pos >= e['offset']+len(e['hex'])//2
                 for e in self.edits), 'Overlapping edits')
        self.new[pos:end] = after
        self.edits.append(dict(offset=pos, hex=after.hex()))
        if rva is not None:
            self.rows.append([self.key, f'0x{rva:X}', label, before.hex(), after.hex()])

    def instruction(self, ip):
        fn = self.a.scope(ip)
        need(fn is not None, f'Missing unwind entry {ip:X}')
        if fn not in self.insns:
            self.insns[fn] = {i.ip:i for i in self.a.decode(fn)}
        return self.insns[fn][ip]

    def code(self, ip, replacement, label, n=None):
        n = n or self.instruction(ip).len
        need(len(replacement) <= n, 'Instruction too short: '+label)
        at = self.a.off(ip)
        old = self.old[at:at+n]
        new = replacement.ljust(n, b'\x90')
        need(all(not i.is_invalid for i in Decoder(64, new, ip=ip)), 'Invalid replacement')
        self.edit(at, old, new, label, ip)

    def branch(self, ip, dest, label, how):
        i = self.instruction(ip)
        self.instruction(dest)
        need(self.a.scope(ip) == self.a.scope(dest) and ip < dest, label)
        n = i.len
        if how == 'shortcut':
            while n < 5:
                n += self.instruction(ip+n).len
        else:
            need(i.flow_control == FlowControl.CONDITIONAL_BRANCH and i.near_branch_target == dest, label)
        if how == 'fallthrough':
            self.code(ip, b'', label)
            return
        if n == 2:
            op = b'\xEB' + struct.pack('b', dest-ip-2)
        else:
            op = b'\xE9' + struct.pack('<i', dest-ip-5)
        need(Decoder(64, op, ip=ip).decode().near_branch_target == dest, 'Jump target')
        self.code(ip, op, label, n)

    def imported(self, ip):
        i = self.instruction(ip)
        if i.flow_control == FlowControl.CALL:
            addr = i.near_branch_target
            p = self.a.off(addr)
            i = Decoder(64, self.old[p:p+6], ip=addr).decode()
        need(i.is_ip_rel_memory_operand, f'Unexpected call {ip:X}')
        return self.a.imports[i.ip_rel_memory_address].lower()

    def remove_imports(self):
        a = self.a
        pos, n = struct.unpack_from('<II', self.old, a.dirs+8)
        start = a.off(pos)
        need(n%20 == 0 and a.u(a.dirs+88) == 0, 'Unsupported imports')
        table = self.old[start:start+n]
        keep = bytearray()
        gone = set()
        for idx in range(0,n-20,20):
            name = a.cstr(a.u(start+idx+12)).lower()
            if name in self.removed:
                gone.add(name)
            else:
                keep.extend(table[idx:idx+20])
        need(gone == self.removed and table[-20:] == bytes(20), 'Import list changed')
        self.edit(start, table, keep.ljust(n, b'\0'), 'import directory')
        self.edit(a.dirs+12, self.old[a.dirs+12:a.dirs+16],
                  struct.pack('<I', len(keep)+20), 'import size')

    def apply(self):
        a, key = self.a, self.key
        for changes, mode in ((EXITS,'exit'),(FALL_THROUGH,'fallthrough'),(SHORTCUTS,'shortcut')):
            for spec in changes.get(key, []):
                self.branch(*spec, mode)
        if key in CRASH:
            ip, fn, thunk, start, notify = CRASH[key]
            need(self.instruction(ip).near_branch_target == fn, 'Native crash initialization')
            self.code(ip, b'', '跳过原生崩溃收集初始化')
            # Five dedicated CrashRpt leaf import thunks. Leave no stale references.
            for j, ordinal in enumerate((29,7,9,18,23)):
                loc = thunk + 6*j
                p = a.off(loc)
                i = Decoder(64, self.old[p:p+6], ip=loc).decode()
                need(self.old[p:p+2] == b'\xff\x25' and
                     a.imports[i.ip_rel_memory_address].lower() == f'crashrpt1500.dll!#{ordinal}',
                     'Unexpected CrashRpt import')
                self.code(loc, b'\xb8\x01\x00\x00\x00\xc3', '移除 CrashRpt 导入 '+str(ordinal), 6)
            self.removed.add('crashrpt1500.dll')
            need(self.imported(start).endswith('!business_start_auto_report_cache'), 'Cache start')
            need(self.imported(notify).endswith('!business_net_start_receive_notify'), 'Group notify')
            self.code(start, b'', '统计缓存启动，保留紧随其后的设备组通知')
        if key == 'U':
            # Only calls with an unused return value and caller-owned parameters.
            for ip, dest, label in [
                (0x8ED9C9, 0xABEB10, '工具窗口刷新问 AI 多轮页面'),
                (0x6EEFA6, 0xADA940, '宿主安装统计'),
                (0x6EF9D0, 0xAD9770, '宿主启动时的服务端存活统计'),
                (0x6EF9E6, 0xADB500, '宿主启动时的进程性能统计'),
            ]:
                i = self.instruction(ip)
                need(i.flow_control == FlowControl.CALL and i.near_branch_target == dest, label)
                self.code(ip, b'', label)
            for ip, (name, symbol) in PLUGINS.items():
                need(self.imported(ip) == (name+'!'+symbol).lower(), name)
                self.code(ip, b'', ABSENT[name]+'注册')
                self.removed.add(name)
            need(self.imported(0x8CE725).endswith('!setwindowshookexw'), 'Voice shortcut')
            self.code(0x8CE725, b'\x31\xc0', '语音快捷键录入订阅')
            need(self.instruction(0x89314C).near_branch_target == 0xAE5A20, 'Preload')
            self.code(0x89314C, b'\x31\xc0', 'WebView 预加载选项')
        if key == 'S':
            need(self.imported(0xC3AF3).endswith('!addclipboardformatlistener'), 'Clipboard listener')
            self.code(0xC3AF3, b'\x31\xc0', '剪贴板变更订阅')
            for label, read, write, config in OPTIONS:
                need(self.instruction(read).near_branch_target == 0x36DB10, label)
                self.code(read, b'\x31\xc0', label+'选项读取')
                for i in (write,config):
                    need(str(self.instruction(i)).startswith('movzx edx,byte ptr'), label)
                    self.code(i, b'\x31\xd2', label+'选项序列化')
        if self.removed:
            self.remove_imports()
        cert, size = struct.unpack_from('<II',self.old,a.dirs+32)
        need(size > 0 and cert + size == len(self.old), 'Unexpected overlay')
        # Modified files must never be presented as vendor-signed.
        self.edit(a.dirs+32, self.old[a.dirs+32:a.dirs+40], bytes(8), 'certificate directory')
        del self.new[cert:]
        checksum_pos = a.dirs-112+64
        temp = self.new[checksum_pos:checksum_pos+4]
        self.new[checksum_pos:checksum_pos+4] = bytes(4)
        checksum = sum(memoryview(self.new).cast('H'))
        while checksum >> 16:
            checksum = (checksum & 65535) + (checksum >> 16)
        self.new[checksum_pos:checksum_pos+4] = temp
        self.edit(checksum_pos, temp, struct.pack('<I', checksum+len(self.new)), 'PE checksum')
        self.validate()
        return dict(path=FILES[key], before=sha(self.old), after=sha(self.new),
                    length=len(self.new), edits=self.edits)

    def validate(self):
        old = pefile.PE(data=self.old,fast_load=True)
        new = pefile.PE(data=bytes(self.new),fast_load=True)
        try:
            expected = {imp for imp in loads(old) if imp[0] not in self.removed}
            need(loads(new) == expected, 'Unexpected ordinary or delayed import change')
            need(new.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size == 0, 'Stale signature')
            need(new.OPTIONAL_HEADER.AddressOfEntryPoint == old.OPTIONAL_HEADER.AddressOfEntryPoint,
                 'Entry point changed')
            need(new.verify_checksum(), 'Invalid PE checksum')
            replay = bytearray(self.old[:len(self.new)])
            for e in self.edits:
                offset, data = e['offset'], bytes.fromhex(e['hex'])
                replay[offset:offset+len(data)] = data
            need(replay == self.new, 'Unaccounted modification')
        finally:
            old.close()
            new.close()



def compare_sync(im, evidence):
    """Compare exact bytes at every reference; also check caller sets after editing."""
    a = im.a
    compared = []
    for key, kind, loc, value in evidence:
        if key != im.key:
            continue
        ip = int(loc, 16)
        p = a.off(ip)
        need(p is not None, loc)
        if kind in ('instruction', 'compiled string', 'request type', 'parameter', 'engine import'):
            n = Decoder(64, im.old[p:p+15], ip=ip).decode().len
        elif kind == 'enum':
            n = 24
        elif kind.startswith('dispatch event'):
            n = 4
        elif kind in ('CommandType','PushMsgEvent','FuncSwitch'):
            n = len(audit.descriptor(im.old, p).SerializeToString())
        elif kind == 'direct rel32 callers':
            import ast
            va, size, offset = a.ss[0]
            direct = []
            for match in re.compile(rb'[\xe8\xe9]').finditer(im.new, offset, offset+size-4):
                src = match.start()-offset+va
                if src+5+struct.unpack_from('<i',im.new,match.end())[0] == ip:
                    direct.append(hex(src))
            need(direct == ast.literal_eval(value), 'Dictionary callers changed')
            n = 5
        elif kind == 'export':
            n = 5
            exp, length = struct.unpack_from('<II', im.old, a.dirs)
            start = a.off(exp)
            need(im.old[start:start+length] == im.new[start:start+length], 'Export table changed')
        elif kind in ('group download callback','serializer','request RTTI',
                      'type getter','callback slot','initial dictionary IDs'):
            n = 8
        else:
            raise ValueError('Unhandled evidence type: '+kind)
        need(im.old[p:p+n] == im.new[p:p+n], f'Sync bytes changed at {key} {loc}')
        compared.append((key, kind, loc, value))
    return compared


def csv_bytes(headers, rows):
    stream = io.StringIO(newline='')
    writer = csv.writer(stream)
    writer.writerow(headers)
    writer.writerows(rows)
    return stream.getvalue().encode('utf-8-sig')


def clean_inputs(files):
    # Check every remaining native executable, including 32-bit TIP dependencies.
    removed = {Path(p).name.lower() for p in DROP if p.endswith('.dll')}
    for name in files:
        if name in DROP or name in FILES.values() or not name.lower().endswith(('.exe','.dll')):
            continue
        pe = pefile.PE(str(SOURCE / name), fast_load=True)
        try:
            need(not any(i[0] in removed for i in loads(pe)), 'Missing dependency: '+name)
        finally:
            pe.close()


def compile_preview():
    inputs = read_sources()
    clean_inputs(inputs)
    rows, plans, protected, edited = [], [], [], {}
    with source_modules():
        evidence = verify_sync.verify_all()
        with (AUDIT / 'Dictionary-Checks.csv').open(encoding='utf-8-sig', newline='') as stream:
            need(list(csv.reader(stream))[1:] == list(map(list, evidence)), 'Audit changed')
        for key in KEYS:
            name = FILES[key]
            im = PreviewImage(key, inputs[name])
            plans.append(im.apply())
            rows.extend(im.rows)
            protected.extend(compare_sync(im, evidence))
            edited[name] = bytes(im.new)
    need(sorted(protected) == sorted(evidence) and len(evidence) == 533, 'Incomplete sync evidence')
    outputs = {n: sha(edited[n]) if n in edited else h for n,h in inputs.items() if n not in DROP}
    omit = [dict(path=n, before=inputs[n], reason=label) for n,label in DROP.items()]
    recipe = dict(version=VERSION, setup=SETUP_SHA, modules=plans, omit=omit)
    details = dict(version=VERSION, source_tree= TREE_SHA, setup=SETUP_SHA,
                   code_changes=len(rows), sync_sites=len(protected),
                   files=outputs, removed=omit, changed=[p['path'] for p in plans])
    data = {
        'Changes.csv': csv_bytes(['Module','RVA','Change','Before','After'], rows),
        'Sync-Checks.csv': csv_bytes(['Module','Kind','RVA','UnchangedEvidence'], protected),
        'Preview.json': json_bytes(details),
    }
    return inputs, edited, data, json_bytes(recipe)


def make_zip(path, contents, level=6):
    """contents maps exact archive relative names to (bytes or Path, expected sha256)."""
    need(len({name.casefold() for name in contents}) == len(contents), 'Duplicate name')
    with tempfile.NamedTemporaryFile(dir=DIST, suffix='.zip', delete=False) as t:
        temp = Path(t.name)
    try:
        with zipfile.ZipFile(temp,'w') as archive:
            for name,(obj,h) in contents.items():
                need(not name.startswith('/') and '\\' not in name and ':' not in name and
                     not set(name.split('/')) & {'','..','.'}, 'Unexpected archive name')
                if isinstance(obj,Path):
                    need(obj.resolve() == obj and obj.is_file(), 'Invalid file')
                    data = obj.read_bytes()
                else:
                    data = obj
                need(sha(data) == h, 'Unreviewed source: '+name)
                style = zipfile.ZIP_STORED if name.endswith(ORIGINAL.name) else zipfile.ZIP_DEFLATED
                archive.writestr(zipfile.ZipInfo(name),data,compress_type=style,compresslevel=level)
        from package_review import verify_zip
        verify_zip(temp,{name:v[1] for name,v in contents.items()})
        os.replace(temp,path)
    finally:
        temp.unlink(missing_ok=True)
    print(path.name, len(contents), path.stat().st_size, 'bytes verified', flush=True)


def build():
    inputs, edited, data, recipe = compile_preview()
    helpers = json.loads((MANIFESTS/'slim-approved.json').read_text(encoding='utf-8'))
    need(set(helpers) == {'SLIM.md','New-PreviewSandbox.ps1','Install-Preview.ps1',
                          'Patch.json','Changes.csv','Sync-Checks.csv','Preview.json'},
         'Unexpected helper whitelist')
    for name, value in {**data,'Patch.json':recipe}.items():
        need(sha(value) == helpers[name], 'Unexpected output: '+name)
    doc = (DOCS/'SLIM.md',helpers['SLIM.md'])
    payload = {'SLIM.md':doc}
    manifest = json.loads(data['Preview.json'])
    for name,h in manifest['files'].items():
        payload['App/'+name] = (edited.get(name,SOURCE/name),h)
    for name, obj in data.items():
        payload[name] = (obj, helpers[name])
    make_zip(DIST/'WeType-Lite-3.0.3.11-preview.zip',payload)
    sandbox = {
        'SLIM.md':doc,
        'New-PreviewSandbox.ps1':(SCRIPTS/'New-PreviewSandbox.ps1',helpers['New-PreviewSandbox.ps1']),
        'Sandbox/Install-Preview.ps1':(SCRIPTS/'Install-Preview.ps1',helpers['Install-Preview.ps1']),
        'Sandbox/'+ORIGINAL.name:(ORIGINAL,SETUP_SHA),
        'Sandbox/Patch.json':(recipe,helpers['Patch.json']),
        'Changes.csv':payload['Changes.csv'],
        'Sync-Checks.csv':payload['Sync-Checks.csv'],
        'Preview.json':payload['Preview.json'],
    }
    make_zip(DIST/'WeType-Lite-Sandbox-3.0.3.11.zip',sandbox)


if __name__ == '__main__':
    build()
