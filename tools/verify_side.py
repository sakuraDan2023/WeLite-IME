"""Read-only validation of the test kits, then disposable COM checks only.
Never runs registration, installers or standalone users' input sessions.
"""
import csv
import hashlib
import json
import struct
from pathlib import Path
import subprocess
import uuid
import zipfile

from project_paths import ROOT, DIST
ABI = '3.0.3.11'
SOURCE = DIST / 'WeType-Lite-3.0.3.11-preview.zip'
IDS = [
    ('86598fb9-66a2-463e-b9c2-aeb906d477ad','445c3c7a-fd1f-51df-9935-55872fa0fba0'),
    ('607fdf85-fcc8-4dbd-a365-41296f980c9c','ebe9b42b-1356-5cb4-8700-5e75e8f80ca4'),
]
MANIFESTS = {
    'side2':'79dc3a2e398843e845de38eb834cb10b92bd4f92ac927a6290d51eb150f4f369',
    'control':'8b95ccf3dd571b2544f7ee74471f6078c779825b12276ca854c1c1059b75ae1a',
    'side2-local':'c852be9e447fe5d6f64901760ac0e3ab42fed630ab75a324f2a8e8029f93e8cc',
}
PROBES = {
    'WeLiteProbe.exe':'776360b5ebda445028aecf67ef1d7f43a869743dd62f96273172fc0c545e985d',
    'PrivateTip32.exe':'1eee2e8865ff21f1dbf2b18c1b4f4c7610aef947b5c97ed03c9705dfbe6b9b19',
}
TYPING_MANIFEST = '9334bced37afe3ae28baf571f322c580ed05eca9488d2a20f092617367d42350'
CONFIG_MANIFEST = 'a977883baf090c82a35499f08c8a602927fbae47e78ce0a31fb63f24050a7a98'
def require(ok, label):
    if not ok:
        raise ValueError(label)

def verify(file, expected):
    require(file.resolve()==file and file.is_file() and file.stat().st_nlink==1, file.name)
    with file.open('rb') as f:
        require(hashlib.file_digest(f,'sha256').hexdigest()==expected,file.name)

def check_kit(edition, z, *, files_only=False):
    kit=DIST / ('WeLite-'+ABI+'-'+edition)
    manifest=kit/'Side.json'
    config_kit=edition=='side2-local-trial-config'
    trial_kit=edition=='side2-local-trial' or config_kit
    verify(manifest, CONFIG_MANIFEST if config_kit else TYPING_MANIFEST if trial_kit else MANIFESTS[edition])
    doc=json.loads(manifest.read_bytes())
    require(not doc['tsf_registered'] and doc['build']==edition,edition)
    files=doc['files']
    expected=set(files)|{'Side.json','Local-Names.csv'}
    found=set()
    for f in kit.rglob('*'):
        require(f.resolve()==f and not f.is_symlink() and not f.is_junction(),'Unexpected link')
        if f.is_file():
            found.add(f.relative_to(kit).as_posix())
    require(found==expected,'Unexpected file list')
    for n,h in files.items():
        verify(kit/n,h)
    identities=0
    for name in doc['renamed']:
        data=(kit/name).read_bytes()
        count=int('tip' in name or name.endswith('update.exe'))
        identities+=count
        for old,new in IDS:
            require(uuid.UUID(old).bytes_le not in data and data.count(uuid.UUID(new).bytes_le)==count,name)
        for t in (r'Software\Tencent\WeType',r'\Tencent\WeType','WeTypeSharedData.pb',
                  'wetype.flutter.setting','wetype.update.util.window','wetype.server.window',
                  'wetype.renderer.window',r'\\.\pipe\wetype.',r'Local\wetype.event.',r'Local\wetype.mutex.'):
            for encoding in ('ascii','utf-16le'):
                require(t.encode(encoding) not in data,name+' '+t)
    require(identities==5, 'Unexpected number of TSF identity modules')
    if edition.startswith('side2'):
        import pefile
        # Independently check all executable sections against the earlier verified preview.
        # Check the three private setup lookups separately from the 14 folder flags.
        flags=setup=0
        for name in doc['renamed']:
            old=z.read('App/'+name.replace('Welite','Wetype').replace('welite','wetype'))
            new=(kit/name).read_bytes()
            with pefile.PE(data=new,fast_load=True) as image:
                require(image.verify_checksum(),name)
                if trial_kit and name.endswith('.exe'):
                    pos=image.get_offset_from_rva({'welite_server.exe':0x91bd1,
                          'welite_renderer.exe':0x329b31,'welite_update.exe':0xdaa0f1}[Path(name).name])
                    before=bytes.fromhex('66448939 4c897c2420 4c8d4c2420 4533c0 33d2')
                    after=bytes.fromhex('4c897c2420 4c8d4c2420 4533c0 ba00400200 90')
                    end=pos+len(before)
                    require(old[pos:end]==before and new[pos:end]==after,name)
                    old=old[:pos]+after+old[end:]
                    program_data=uuid.UUID('62ab5d82-fdc1-4dc3-a9dd-070d1d495d97').bytes_le
                    local=uuid.UUID('f1b32785-6fba-4fcf-9d55-7b8e7f157091').bytes_le
                    start=old.index(program_data)
                    require(new[start:start+16]==local and program_data not in new,name)
                    setup+=1
                    if config_kit:
                        rva={'welite_server.exe':0x925d4,'welite_renderer.exe':0x32a534,
                             'welite_update.exe':0xdaaaf4}[Path(name).name]
                        off=image.get_offset_from_rva(rva)
                        prefix=bytes.fromhex('66448931 4c89758f 4c8d4d8f 4533c0 33d2 488d0d')
                        private=bytes.fromhex('4c89758f 4c8d4d8f 4533c0 ba00400200 90 488d0d')
                        require(old[off:off+20]==prefix and new[off:off+20]==private,name)
                        for src,expected in [(old,uuid.UUID('1ac14e77-02e7-4e5d-b744-2eb1ae5198b7').bytes_le),
                                             (new,local)]:
                            ref=rva+24+struct.unpack_from('<i',src,off+20)[0]
                            dest=image.get_offset_from_rva(ref)
                            require(src[dest:dest+16]==expected and src[off+24]==0xe8,name)
                        old=old[:off]+new[off:off+24]+old[off+24:]
                for section in image.sections:
                    if not section.Characteristics & 0x20000000:continue
                    a=section.PointerToRawData
                    b=a+section.SizeOfRawData
                    require(len(old)>=b and len(new)>=b,name)
                    for i,(before,after) in enumerate(zip(old[a:b],new[a:b]),a):
                        if before==after:continue
                        require(old[i-3] in [0x68,0xba] and old[i-2:i+2]==b'\0@\1\0'
                                and new[i-2:i+2]==b'\0@\2\0',name)
                        flags+=1
        require(flags==14, 'Unexpected data directory flags')
        require(setup==(3 if trial_kit else 0), 'Unexpected setup lookups')
    if files_only:
        return len(files)
    require(not trial_kit,'Use verify_typing.py to run private typing tests')
    args={'control':['--control'],'side2':[],'side2-local':['--local-pipes']}[edition]
    trial=subprocess.run([str(DIST/'WeLiteProbe.exe'),*args,'--identity'],cwd=DIST,
                         capture_output=True,text=True,timeout=100)
    print(trial.stdout,flush=True)
    require(not trial.returncode and not trial.stderr and 'Disposable profile removed' in trial.stdout, edition)
    for result in ('isolated','tip-new','tip-stock','tip-instance','core','engine','tip-x86'):
        require(result+' passed 0x00000000' in trial.stdout, result)
    require('paths-private folder mask outside package 0x0' in trial.stdout,edition)
    return (edition,len(files),len(doc['renamed']),identities,'passed','passed','passed','passed')

def main():
    for name,h in PROBES.items():
        verify(DIST/name,h)
    verify(SOURCE,'ab31e7ae68bb6016b3008245fe189a073012dc8ee3b074e97a777096be364c94')
    with zipfile.ZipFile(SOURCE) as z:
        rows=[check_kit(e,z) for e in MANIFESTS]
    with (DIST/'Side-Identity.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer=csv.writer(stream)
        writer.writerow(['Trial','VerifiedFiles','ChangedModules','IdPairs','x86Factory','x64Factory',
                         'EngineVersionAndSize','PrivateDataPaths'])
        writer.writerows(rows)

if __name__=='__main__':
    main()
