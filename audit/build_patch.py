"""Offline WeType 3.0.3.11 x64 plugin removal. Only writes to dist/patch."""
import hashlib
import json
from pathlib import Path
import struct
import sys

BASE = Path(__file__).resolve().parent
SOURCE = Path(r'C:\Program Files\Tencent\WeType\3.0.3.11\wetype_update.exe')
SHA = 'ca6a28ad11f1918f72e4eaf2e2b8224a3f55686a08bad6962c6206d31a51210a'
PLUGINS = {
    'record_windows_plugin.dll': ('RecordWindowsPluginCApiRegisterWithRegistrar', 0xfcb0a6),
    'sentry_flutter_plugin.dll': ('SentryFlutterPluginRegisterWithRegistrar', 0xfcb1e8),
}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def patch(original, selected):
    require(digest(original) == SHA, 'Unsupported input hash')
    require(selected and set(selected) <= PLUGINS.keys(), 'Unknown profile')
    b = bytearray(original)
    def u32(pos):
        return struct.unpack_from('<I', b, pos)[0]
    def offset(rva):
        for addr, size, raw in sections:
            if addr <= rva < addr + size:
                return rva - addr + raw
        raise ValueError('Unmapped address')
    def string(rva):
        p = offset(rva)
        return b[p:b.index(0,p)].decode('ascii')
    pe = u32(60)
    opt = pe + 24
    require(b[pe:pe+6] == b'PE\0\0\x64\x86' and b[opt:opt+2] == b'\x0b\x02', 'Expected AMD64')
    dirs = opt + 112
    sections = [struct.unpack_from('<III', b, opt+240+40*i+12) for i in range(6)]
    start = offset(u32(dirs+8))
    size = u32(dirs+12)
    require(not u32(dirs+88) and size % 20 == 0, 'Unexpected import layout')
    keep = bytearray()
    removed = {}
    for p in range(start, start+size-20, 20):
        name = string(u32(p+12)).lower()
        if name not in selected:
            keep.extend(b[p:p+20])
            continue
        symbol, call = PLUGINS[name]
        lookup = offset(u32(p))
        entry, end = struct.unpack_from('<QQ', b, lookup)
        require(not end and string(entry+2) == symbol, 'Unexpected exports used')
        slot = u32(p+16)
        loc = offset(call)
        require(b[loc:loc+6] == b'\xff\x15' + struct.pack('<i',slot-call-6), 'Call mismatch')
        b[loc:loc+6] = b'\x90'*6
        removed[name] = dict(symbol=symbol, call_rva=hex(call), iat_rva=hex(slot))
    require(set(removed) == set(selected), 'Plugin missing')
    require(b[start+size-20:start+size] == bytes(20), 'Missing terminator')
    b[start:start+size] = keep.ljust(size,b'\0')
    struct.pack_into('<I', b, dirs+12, len(keep)+20)
    # Never present a modified image as vendor signed.
    cert, length = struct.unpack_from('<II',b,dirs+32)
    require(cert+length == len(b) and length > 0, 'Unexpected overlay')
    del b[cert:]
    b[dirs+32:dirs+40] = bytes(8)
    b[opt+64:opt+68] = bytes(4)
    checksum = sum(memoryview(b).cast('H'))
    while checksum >> 16:
        checksum = (checksum & 65535) + (checksum >> 16)
    struct.pack_into('<I',b,opt+64,checksum+len(b))
    return b, removed

if __name__ == '__main__':
    source = Path(sys.argv[1]) if len(sys.argv)>1 else SOURCE
    original = source.read_bytes()
    for profile, targets in [('record',list(PLUGINS)[:1]),('sentry',list(PLUGINS)[1:]),('both',list(PLUGINS))]:
        data, removed = patch(original, targets)
        folder = BASE/'dist'/'patch'/profile
        folder.mkdir(parents=True,exist_ok=True)
        target = folder/'wetype_update.exe'
        require(not target.is_symlink() and (not target.exists() or
                (target.is_file() and not target.samefile(source))), 'Invalid target')
        tmp = target.with_suffix('.tmp')
        with tmp.open('xb') as f:
            f.write(data)
        tmp.replace(target)
        info = dict(profile=profile,original=SHA,patched=digest(data),removed=removed)
        (folder/'manifest.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
        print(profile, digest(data))
