"""Produce a local, unregistered side-by-side trial. Never run vendor setup here."""
from pathlib import Path
import collections, csv, hashlib, io, json, os, re, struct, tempfile, uuid, zipfile
import pefile

from project_paths import DIST
SRC = DIST/'WeType-Lite-3.0.3.11-preview.zip'
PIN = 'ab31e7ae68bb6016b3008245fe189a073012dc8ee3b074e97a777096be364c94'
VERSION = '3.0.3.11'
DEST = DIST/'WeLite-3.0.3.11-side2'
IDS = [
    ('86598fb9-66a2-463e-b9c2-aeb906d477ad','445c3c7a-fd1f-51df-9935-55872fa0fba0'),
    ('607fdf85-fcc8-4dbd-a365-41296f980c9c','ebe9b42b-1356-5cb4-8700-5e75e8f80ca4'),
]
TARGETS = {'wetype_tip_x64.dll','wetype_tip_x86.dll','wetype_tip_core.dll',
           'wetype_renderer.exe','wetype_update.exe','wetype_server.exe'}
SKIP = {'wetype_service.exe','wetype_installer.exe','Uninstall.exe','wetype_tip.dll'}
# Use same-length local names only. Do not edit protocol messages, remote URLs, product
# version, C++ symbols, cryptographic constants, protection code or OS registration.
NAMES = r"""Software\Tencent\WeType
Software\WeType Project\WeType
Software\Policies\WeType Project\WeType\Preferences
Software\Classes\*\shell\WeTypeFileTransfer
Software\Classes\Directory\shell\WeTypeFileTransfer
Software\Classes\wetype
Global\com.tencent.wetype.installer
com.tencent.wetype.event.user_input_when_installing
Local\WeTypeRefetchDebugHwndV1
Local\WeTypeRefetchDebugOwnerMutexV1
Local\wetype.event.
Local\wetype.mutex.
\\.\pipe\wetype.
\Tencent\WeType
\WeType
\Wetype
\wetype
WeTypeSharedData.pb
wetypeshareddata
WeType Management Service
WetypeCore_
WeType.ActiveKeyboardLayout.v1
WeType.QueryActiveInputProfile.v1
WeTypeRefetchDebugWindow
WeTypeUpdateEventDispatchWnd
WetypeUpdateInfo
WetypeMultiProcessInfo
WetypeRendererInfo
WeType Task Message Window
WeType Candidate Window
WeType Native Candidate
WeType Candidate Shadow and Emoji
WeType.NativeCandidate
WeType.NativeLargeEmoji
WeType.NativeVMode
wetype.renderer.window
wetype.server.window
wetype.statusbar.window
wetype.flutter.setting
wetype.update.util.window
wetype.renderer.message
wetype_update.exe
WETYPE_UPDATE.EXE
wetype_server.exe
wetype_renderer.exe
wetype_tip_x64.dll
wetype_tip_x86.dll
wetype_tip_core.dll
wetype_tip.dll
wetype_tool.exe
wetype_broker32.exe
wetype_broker64.exe
wetype_installer.exe
wetype_service.exe
wetype_config.ini""".splitlines()
COMPLETE = r"""WeType
Wetype
wetype
WeTypeUpdate
WetypeUpdate
WETYPEUPDATE
WetypeRenderer
wetypeserver
wetype_server
wetype_update
wetype_renderer
wetype_tip
wetype_tip_core
wetype_candidate
wetype_test_server
wetypeserver_test""".splitlines()
REPLACE = {'WeType':'WeLite','Wetype':'Welite','wetype':'welite','WETYPE':'WELITE'}

def check(ok, error):
    if not ok:
        raise ValueError(error)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def local(s):
    for old,new in REPLACE.items():
        s=s.replace(old,new)
    return s

def private_folders(name, pe, buf, changes):
    # These folder redirects are exclusively for the disposable AppContainer trials.
    # Keep DONT_VERIFY, replace NO_PACKAGE_REDIRECTION with FORCE_PACKAGE_REDIRECTION.
    # Validate that the only altered parameter is for a known data-folder GUID.
    folders={
        'a520a1a4-1780-4ff6-bd18-167343c5af16':'LocalAppDataLow',
        '3eb685db-65f9-4cf6-a03a-e3ef65729f3d':'RoamingAppData',
        'f1b32785-6fba-4fcf-9d55-7b8e7f157091':'LocalAppData',
        '374de290-123f-4565-9164-39c4925e467b':'Downloads',
    }
    matches=list(re.finditer(rb'[\x68\xba]\x00\x40\x01\x00',buf))
    count=4 if name.endswith('update.exe') else (1 if '_tip_x' in name else 2)
    check(len(matches)==count,name)
    for m in matches:
        p=m.end()
        if buf[p:p+3]==b'\x48\x8d\x0d':
            address=pe.get_rva_from_offset(p)+7+struct.unpack_from('<i',buf,p+3)[0]
        else:
            check(buf[p]==0x68 and pe.FILE_HEADER.Machine==0x14c, name)
            address=struct.unpack_from('<I',buf,p+1)[0]-pe.OPTIONAL_HEADER.ImageBase
        fid=folders[str(uuid.UUID(bytes_le=pe.get_data(address,16)))]
        check(buf[p-2]==1 and pe.get_section_by_offset(p-2).Name.startswith(b'.text'),name)
        buf[p-2]=2
        changes.append((local(name),hex(p-2),'Private package folder: '+fid))

def customize(name, data, changes, local_pipes=False, private_setup=False, private_config=False,
              *, desktop=False):
    check(not desktop or not any((local_pipes,private_setup,private_config)), 'mixed desktop/container build')
    buf=bytearray(data)
    with pefile.PE(data=data,fast_load=True) as pe:
        cert=pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if cert.Size:
            check(cert.VirtualAddress+cert.Size==len(buf),name)
            del buf[cert.VirtualAddress:]
            struct.pack_into('<II',buf,cert.get_file_offset(),0,0)
        edits={}
        def add(offset,old,new,what):
            check(len(old)==len(new) and old!=new,what)
            area=pe.get_section_by_offset(offset)
            check(area and area.Name.rstrip(b'\0') in (b'.data',b'.rdata',b'.rsrc'),(name,hex(offset),what))
            check(data[offset:offset+len(old)]==old,what)
            if offset in edits:
                check(edits[offset][:2]==(old,new),what)
            else:
                edits[offset]=(old,new,what)
        if private_setup and name.endswith('.exe'):
            # Installer defaults are normally below ProgramData. In the trial, use
            # the throwaway package's private local application data instead.
            old=uuid.UUID('62ab5d82-fdc1-4dc3-a9dd-070d1d495d97').bytes_le
            private=uuid.UUID('f1b32785-6fba-4fcf-9d55-7b8e7f157091').bytes_le
            check(data.count(old)==1,name)
            add(data.index(old),old,private,'Container-local setup defaults')
        for src,dst in IDS:
            old=uuid.UUID(src).bytes_le
            count=int('tip' in name or name.endswith('wetype_update.exe'))
            check(data.count(old)==count,(name,src))
            if count:
                add(data.index(old),old,uuid.UUID(dst).bytes_le,'TSF '+src)
        for encoding in ['ascii','utf-16le']:
            nul='\0'.encode(encoding)
            for s in NAMES+COMPLETE:
                val=s.encode(encoding)
                pos=0
                while (start:=data.find(val,pos))!=-1:
                    pos=start+len(val)
                    if s in COMPLETE and (data[start-len(nul):start]!=nul or data[pos:pos+len(nul)]!=nul):
                        continue
                    # Replace just the brand token where a whitelisted string was found.
                    for token in re.finditer('wetype',s,re.I):
                        t=token.group()
                        add(start+token.start()*len(nul),t.encode(encoding),local(t).encode(encoding),s)
        if desktop:
            if '_tip_x' in name:
                # The optional system core has a different prefix from the normal core file.
                old='wetype_tip_core_'.encode('utf-16le')
                check(data.count(old)==1, name)
                add(data.index(old),old,'welite_tip_core_'.encode('utf-16le'),'versioned core identity')
            if name.endswith('wetype_renderer.exe'):
                # Request only normal desktop permissions. Do not request UIAccess.
                old=b" uiAccess='true' />"
                check(data.count(old)==1,'renderer manifest')
                add(data.index(old),old,b" uiAccess='false'/>",'ordinary UI privilege')
        for off,(old,new,what) in sorted(edits.items()):
            check(buf[off:off+len(old)]==old, (name,what))
            buf[off:off+len(old)]=new
            changes.append((local(name),hex(off),what))
        for section in pe.sections:
            if section.Characteristics & 0x20000000:
                a=section.PointerToRawData
                b=a+section.SizeOfRawData
                check(data[a:b]==buf[a:b], 'Executable code changed')
        if local_pipes:
            pipe=rb'\\.\pipe\welite.'
            scoped=rb'\\.\pipe\LOCAL\w'
            check(len(pipe)==len(scoped), 'pipe length')
            check(buf.count(pipe)==int('_tip_x' not in name), 'pipe count')
            if pipe in buf:
                pos=buf.index(pipe)
                check(pe.get_section_by_offset(pos).Name.startswith(b'.rdata'), 'pipe data section')
                buf[pos:pos+len(pipe)]=scoped
                changes.append((local(name),hex(pos),'AppContainer-only named pipe'))
        if not desktop:
            private_folders(name,pe,buf,changes)
        if private_setup and name.endswith('.exe'):
            # Ask for the same package-only path used by the other folder lookups.
            # The output string has already been zeroed by the 16-byte store.
            # Reuse the redundant UTF-16 zero store for the longer flag argument.
            before=bytes.fromhex('66448939 4c897c2420 4c8d4c2420 4533c0 33d2')
            after=bytes.fromhex('4c897c2420 4c8d4c2420 4533c0 ba00400200 90')
            p=pe.get_offset_from_rva({'wetype_server.exe':0x91bd1,'wetype_renderer.exe':0x329b31,
                                      'wetype_update.exe':0xdaa0f1}[Path(name).name])
            check(buf[p-23:p]==bytes.fromhex('4533ff0f57c00f11014c89791041be070000004c897118'),name)
            check(len(before)==len(after) and buf[p:p+len(before)]==before,name)
            check(buf[p+19:p+22]==b'\x48\x8d\x0d', name)
            guid_rva=pe.get_rva_from_offset(p)+26+struct.unpack_from('<i',buf,p+22)[0]
            where=pe.get_offset_from_rva(guid_rva)
            check(buf[where:where+16]==private,name)
            buf[p:p+len(after)]=after
            changes.append((local(name),hex(p),'Private setup folder flags'))
            if private_config:
                # The INI fallback uses FOLDERID_System, separately from ProgramData.
                # Redirect only the verified path constructor, keeping the original
                # version lookup, request format, network and authentication code.
                q=pe.get_offset_from_rva({'wetype_server.exe':0x925d4,'wetype_renderer.exe':0x32a534,
                                          'wetype_update.exe':0xdaaaf4}[Path(name).name])
                check(buf[q-21:q]==bytes.fromhex('0f57c00f11014533f64c89711048c7411807000000'),name)
                old=bytes.fromhex('66448931 4c89758f 4c8d4d8f 4533c0 33d2')
                new=bytes.fromhex('4c89758f 4c8d4d8f 4533c0 ba00400200 90')
                check(buf[q:q+17]==old and len(old)==len(new) and
                      buf[q+17:q+20]==b'\x48\x8d\x0d' and buf[q+24]==0xe8,name)
                system=uuid.UUID('1ac14e77-02e7-4e5d-b744-2eb1ae5198b7').bytes_le
                dest=pe.get_rva_from_offset(q)+24+struct.unpack_from('<i',buf,q+20)[0]
                check(pe.get_data(dest,16)==system and buf.count(system)==1,name)
                buf[q:q+17]=new
                # Reuse the known private folder GUID instead of editing the original GUID.
                struct.pack_into('<i',buf,q+20,guid_rva-pe.get_rva_from_offset(q)-24)
                changes.append((local(name),hex(q),'Private INI fallback and package flags'))
        c=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I',buf,c,0)
        checksum=sum(memoryview(buf).cast('H'))
        while checksum >> 16:
            checksum=(checksum & 65535)+(checksum >> 16)
        struct.pack_into('<I',buf,c,checksum+len(buf))
    with pefile.PE(data=bytes(buf),fast_load=True) as updated:
        check(updated.verify_checksum() and not updated.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size,name)
    for s in [r'Software\Tencent\WeType',r'\Tencent\WeType', r'\\.\pipe\wetype.',
              'WeTypeSharedData.pb',r'Local\wetype.mutex.',r'Local\wetype.event.',
              'WeType Management Service','wetype.server.window','wetype.update.util.window',
              'wetype.renderer.window','wetype_server.exe','wetype_update.exe','wetype_renderer.exe']:
        for enc in ['ascii','utf-16le']:
            check(s.encode(enc) not in buf,(name,s))
    return bytes(buf)

def build(control=False,local_pipes=False,private_setup=False,private_config=False):
    check(not private_config or (private_setup and local_pipes and not control),'Expected local trial')
    if control:
        from slim_build import read_sources, SOURCE
        canonical=read_sources()
    changes=[]
    hashes={}
    with SRC.open('rb') as stream:
        check(hashlib.file_digest(stream,'sha256').hexdigest()==PIN,'Preview checksum mismatch')
        with zipfile.ZipFile(stream) as z:
            p=json.loads(z.read('Preview.json'))
            check(len(p['files'])==653, 'Unexpected package')
            for name,expected in (canonical if control else p['files']).items():
                leaf=Path(name).name
                if leaf in SKIP or (control and name not in p['files'] and leaf not in
                   ('CrashRpt1500.dll','crashrpt_lang.ini','record_windows_plugin.dll',
                    'sentry_flutter_plugin.dll','desktop_drop_plugin.dll')):
                    continue
                b=(SOURCE/name).read_bytes() if control else z.read('App/'+name)
                check(digest(b)==expected, name)
                if leaf in TARGETS:
                    b=customize(name,b,changes,local_pipes,private_setup,private_config)
                    name=local(name)
                check('..' not in name.split('/') and ':' not in name and not name.startswith('/'),name)
                check(name not in hashes,name)
                hashes[name]=digest(b)
                yield name,b
    check(len(set(n for n,off,label in changes))==7,'Expected seven identity modules')
    meta={'base':p['setup'] if control else PIN,'build':('control' if control else 'side2')+('-local' if local_pipes else ''),
          'tsf_registered':False,'class':IDS[0][1],'profile':IDS[1][1],
          'renamed':dict(collections.Counter(n for n,_,_ in changes)),'files':hashes}
    if private_setup: meta['build']+='-trial'
    if private_config: meta['build']+='-config'
    csvout=io.StringIO(newline='')
    writer=csv.writer(csvout)
    writer.writerow(['Module','FileOffset','OriginalLocalIdentifier'])
    writer.writerows(changes)
    yield 'Local-Names.csv',csvout.getvalue().encode('utf-8-sig')
    yield 'Side.json',(json.dumps(meta,indent=2,sort_keys=True)+'\n').encode()

CONTROL=DIST/'WeLite-3.0.3.11-control'

def stage(control=False,local_pipes=False,private_setup=False,private_config=False):
    dest=CONTROL if control else DEST
    if local_pipes: dest=dest.with_name(dest.name+'-local')
    if private_setup: dest=dest.with_name(dest.name+'-trial')
    if private_config: dest=dest.with_name(dest.name+'-config')
    check(not dest.exists() and DIST.resolve()==DIST, 'Use an empty destination')
    with tempfile.TemporaryDirectory(dir=DIST,prefix='side-stage-') as tmp:
        folder=Path(tmp)/'trial'
        for name,data in build(control,local_pipes,private_setup,private_config):
            dst=folder/name
            dst.parent.mkdir(parents=True,exist_ok=True)
            dst.write_bytes(data)
        meta=json.loads((folder/'Side.json').read_bytes())
        for n,h in meta['files'].items():
            check(digest((folder/n).read_bytes())==h,n)
        folder.rename(dest)
        print(dest, len(meta['files']),meta['renamed'],digest((dest/'Side.json').read_bytes()))

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--control',action='store_true')
    parser.add_argument('--local-pipes',action='store_true')
    parser.add_argument('--private-setup',action='store_true')
    parser.add_argument('--private-config',action='store_true')
    args=parser.parse_args()
    stage(args.control,args.local_pipes,args.private_setup,args.private_config)
