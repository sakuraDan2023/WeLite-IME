"""Build only reviewed artifacts. Never enumerate a user profile or installed data."""
from pathlib import Path
import hashlib, json, os, sys, tempfile, zipfile
from project_paths import DIST, AUDIT, MANIFESTS, SCRIPTS
from build_patch import PLUGINS, SHA, SOURCE, patch
from inventory import analyze

SETUP = 'WeTypeSetup_3.0.3.11_3.exe'
REPORT = ('Reverse-Inventory.md','Reverse-Inventory.html','Audit-Files.csv','Behavior-Trace.csv',
          'Protocol-Fields.csv','Evidence.csv','inventory.py','audit.py','trace_cases.py','render_report.py',
          'Dictionary-Sync.md','Dictionary-Checks.csv','verify_sync.py')
LAB = ('Test-WeTypeUpdate.ps1','Get-WeTypeImports.ps1','Get-WeTypeMaps.ps1','Measure-WeType.ps1',
       'README.md','Analysis.md',SETUP)
REVIEW = REPORT + ('LAB.md','New-OfflineSandbox.ps1','build_patch.py','Measure-WeType.ps1',
                   'Get-WeTypeImports.ps1','Get-WeTypeMaps.ps1','payload/'+SETUP)
PROFILES={'record': list(PLUGINS)[:1], 'sentry': list(PLUGINS)[1:], 'both': list(PLUGINS)}
REVIEW += tuple(f'payload/patch/{mode}/{name}' for mode in PROFILES for name in ('manifest.json','wetype_update.exe'))
NAMES = {'audit': REPORT, 'review': REVIEW, 'lab': LAB}

def need(condition,message):
    if not condition: raise ValueError(message)

def source(name):
    if name.startswith('payload/'): return DIST / name[8:]
    if name == SETUP: return DIST / name
    return (SCRIPTS if name.endswith('.ps1') else AUDIT) / name

def approved(mode):
    rules=json.loads((MANIFESTS/'approved-files.json').read_text(encoding='utf-8-sig'))[mode]
    need(set(rules)==set(NAMES[mode]),'Unexpected file list')
    return rules

def sha(stream):
    return hashlib.file_digest(stream,'sha256').hexdigest()

def verify_zip(path, rules):
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        need(len(names)==len(rules) and set(names)==set(rules),'Extra, missing or duplicate entry')
        need(not z.comment,'Unexpected ZIP comment')
        for entry in z.infolist():
            need(not entry.comment and not entry.extra,'Unexpected entry metadata')
            with z.open(entry) as stream:
                need(sha(stream)==rules[entry.filename],'Unapproved bytes: '+entry.filename)

def verify_update_text(original, candidate, profile):
    """Independent .text comparison for the pinned 3.0.3.11 update image."""
    need(hashlib.sha256(original).hexdigest()==SHA,'Unexpected original')
    # This file has a single executable section. Keep these regions independent
    # of build_patch.PLUGINS so changes in the patcher cannot expand this limit.
    start, size, base = 0x400, 0x1024C00, 0x1000
    allowed = {'record': (0xFCB0A6,), 'sentry': (0xFCB1E8,),
               'both': (0xFCB0A6, 0xFCB1E8)}
    need(profile in allowed, 'Unknown comparison profile')
    old, new = memoryview(original), memoryview(candidate)
    cursor = start
    for rva in allowed[profile]:
        slot = start + rva - base
        need(old[cursor:slot] == new[cursor:slot], 'Unexpected change to update code')
        need(old[slot:slot+6] != new[slot:slot+6], 'Missing approved plugin change')
        cursor = slot + 6
    need(old[cursor:start+size] == new[cursor:start+size], 'Unexpected change to update code')


def verify_copies():
    original = SOURCE.read_bytes()
    need(hashlib.sha256(original).hexdigest()==SHA,'Unexpected original')
    def refs(path):
        return {(x[2],x[3],x[4]) for x in analyze(path) if x[1]=='IAT ref'}
    baseline = refs(SOURCE)
    for profile,plugins in PROFILES.items():
        artifact = DIST / 'patch' / profile / SOURCE.name
        rebuilt,removed = patch(original,plugins)
        candidate = artifact.read_bytes()
        need(rebuilt==candidate,'Non-reproducible copy: '+profile)
        verify_update_text(original, candidate, profile)
        symbols = {v['symbol'] for v in removed.values()}
        need(refs(artifact)=={x for x in baseline if x[0] not in symbols},'Unexpected imports')
        print(profile, 'verified executable section and imports')

def build(mode):
    rules=approved(mode)
    DIST.mkdir(exist_ok=True)
    if mode=='review': verify_copies()
    destination=DIST / ('WeType-'+mode.title()+'-3.0.3.11.zip')
    with tempfile.NamedTemporaryFile(dir=DIST,suffix='.zip',delete=False) as t:
        temp=Path(t.name)
    try:
        with zipfile.ZipFile(temp,'w') as z:
            for name in NAMES[mode]:
                path=source(name)
                need(path.resolve()==path and path.is_file(),'Not a regular source: '+name)
                data=path.read_bytes()
                need(hashlib.sha256(data).hexdigest()==rules[name],'Unapproved input: '+name)
                entry=zipfile.ZipInfo(name)
                entry.compress_type=zipfile.ZIP_STORED if name.endswith('.exe') else zipfile.ZIP_DEFLATED
                z.writestr(entry,data)
        verify_zip(temp,rules)
        os.replace(temp,destination)
    finally:
        temp.unlink(missing_ok=True)
    print(destination.name, len(rules), 'verified')

if __name__=='__main__':
    build(sys.argv[1] if len(sys.argv)>1 else 'review')
