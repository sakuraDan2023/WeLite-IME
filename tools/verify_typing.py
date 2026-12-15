"""Verify the offline kit and exercise fixed pinyin. --editor is explicitly interactive."""
import argparse
import datetime
import json
import re
import subprocess
import zipfile
from verify_side import DIST, PROBES, SOURCE, TYPING_MANIFEST, check_kit, require, verify

PROGRAM = DIST/'WeLiteTest.exe'
PIN = '9168d7dfff50769b42e6e0b75340481bdbef7097a0316a41218d4e059941bfc3'
EDITION = 'side2-local-trial'
CASES = [
    ('nihao Space','你好',1),('shijie Space','世界',1),('zhongguo Space','中国',1),
    ('nihap Backspace o Space','你好',1),('zhongwen Space','中文',1),
    ('shurufa Space','输入法',1),('shi 2','时',2),('nihao 1','你好',1),
]

def check_files():
    verify(PROGRAM,PIN)
    verify(DIST/'PrivateTip32.exe',PROBES['PrivateTip32.exe'])
    verify(SOURCE,'ab31e7ae68bb6016b3008245fe189a073012dc8ee3b074e97a777096be364c94')
    with zipfile.ZipFile(SOURCE) as z:
        count=check_kit(EDITION,z,files_only=True)
    require(count==649,'file count')
    return count

def check_dictionary_paths(edition=EDITION):
    """Compare the archived evidence against the actual isolated trial. No network."""
    from types import SimpleNamespace
    from slim_build import audit, source_modules, FILES, compare_sync, verify_sync
    compared={}
    require(edition in (EDITION,EDITION+'-config'),'trial edition')
    kit=DIST/('WeLite-3.0.3.11-'+edition)
    with source_modules():
        evidence=verify_sync.verify_all()
        for k in ('U','S','L'):
            original=audit.Image(k)
            current=(kit/FILES[k].replace('wetype_','welite_')).read_bytes()
            pair=SimpleNamespace(key=k,a=original,old=original.b,new=current)
            compared[k]=len(compare_sync(pair,evidence))
    require(sum(compared.values())==len(evidence)==533,'sync comparison')
    return compared

def check_native(log,two=False):
    """Report only outcomes for the fixed, verified words, never manual input."""
    require('link status server=0 renderer=0 client=0' in log,'process lifecycle')
    for stage in (12,22):
        require(re.search(rf'^link {stage} [1-9]\d* 1 1$',log,re.M),'worker endpoint')
        require(f'link {stage+5} 0 0 0' in log,'worker process check')
    found=re.search(r'native candidate shows=(\d+) hides=(\d+) size=(\d+)x(\d+)',log)
    require(found,'candidate observation')
    shows,hides,width,height=map(int,found.groups())
    minimum=4 if two else 5
    require(shows>=minimum and hides>=minimum and width>0 and height>0,'candidate lifecycle')
    if two:
        require('two editors first=0 second=0' in log,'two editor exits')
        require(log.count('link 17 0 0 0')>=2 and log.count('link 27 0 0 0')>=2,'two active clients')
        require('link 54 2 2 1' in log and 'link 54 1 1 4' in log,'two editor readback')
        lost=re.search(r'^link 55 ([01]) ([01]) 0$',log,re.M)
        require(lost,'connection state')
        if lost[1]=='1':
            require('link 56 2 1 0' in log,'restore pending syllable')
        return dict(status='passed',native_window_shows=shows,native_window_hides=hides,
                    service_reconnected=lost[1]=='1',renderer_reconnected=lost[2]=='1',
                    restored_by_editor='ni' if lost[1]=='1' else '',
                    service_commits=3,renderer_selections=3,
                    first_editor='中文你好',second_editor='时')
    require('link 53 5 5 5' in log,'renderer answers and service commits')
    selections=re.findall(r'^link 51 (\d+) (\d+) (\d+)$',log,re.M)
    readbacks=re.findall(r'^link 52 (\d+) (\d+) (\d+)$',log,re.M)
    tests=[CASES[i] for i in [0,1,3,6]]+[('ma Esc nihao 1','你好',1)]
    require(len(selections)==len(readbacks)==len(tests),'native tests')
    editor=''
    results=[]
    for n,(keys,word,choice) in enumerate(tests,1):
        editor+=word
        idx,selected,available=map(int,selections[n-1])
        require((idx,selected)==(n,choice) and selected<=available,keys)
        require(tuple(map(int,readbacks[n-1]))==(n,len(editor),n),keys)
        results.append(dict(keys=keys,returned_index_one_based=selected,candidates=available,
                            verified_commit=word,verified_edit_text=editor))
    return dict(status='passed',native_window_shows=shows,native_window_hides=hides,
                last_visible_size=[width,height],renderer_selections=5,service_commits=5,rows=results)

def run(mode):
    cmd=[str(PROGRAM),'--private-setup','--'+mode]
    process=subprocess.run(cmd,cwd=DIST,capture_output=True,encoding='ascii',errors='replace',timeout=95)
    log=process.stdout
    require(not process.stderr and 'Disposable profile removed' in log,'cleanup or stderr')
    for test in ('isolated','tip-new','tip-stock','tip-instance','core','engine','tip-x86'):
        require(test+' passed 0x00000000' in log,test)
    for check in ('paths-private','paths-defaults'):
        require(check+' folder mask outside package 0x0\n' in log,check)
    result={'mode':mode,'profile_removed':True,'programdata_access_denied':
            'paths-common folder mask outside package 0x80070005' in log}
    if mode=='server-test':
        # This is an optional vendor command line, never part of the production launch.
        if 'exited early with process status 0' in log and process.returncode==1:
            result.update(status='early_exit',exit_code=0,stayed_alive_4s=False)
        else:
            require(process.returncode==0 and '4s probe=00000000' in log,'unexpected test-mode result')
            result.update(status='alive',stayed_alive_4s=True)
        return result
    linked=mode in ('link','two-editors')
    require(process.returncode==0 and 'FAILED' not in log and (linked or 'engine phase 3000' in log),mode+' failed\n'+log)
    workers={}
    for name,w,p,k,e in re.findall(r'worker welite_(\w+)\.exe windows=(\d+) replies=(\d+) known=(\d+) engine=(\d+)',log):
        workers[name]={'windows':int(w),'responded':int(p),'class_mask':int(k),'engine_loaded':bool(int(e))}
        require(int(w)>=1 and int(p)==int(w),'window unresponsive')
    expected={'engine':set(),'group':{'update','server','renderer'},'pair':{'server','renderer'}}['pair' if linked else mode]
    require(set(workers)==expected,'wrong workers')
    if workers:
        require(workers['server']['engine_loaded'] and workers['server']['class_mask']&2,'server')
        require(workers['renderer']['class_mask']&192==192,'Direct2D and decoration')
        if 'update' in workers:
            require(workers['update']['class_mask']&1,'settings host')
        if linked:
            result.update(check_native(log,mode=='two-editors'),workers=workers)
            return result
        require('alive at deadline) '+' '.join(['00000000']*len(workers)) in log,'early exit')
    metrics=re.search(r'pages=(\d+) events=(\d+) words=(\d+) commits=(\d+)',log)
    require(metrics and int(metrics[4])==8,'commit count')
    rows=re.findall(r'^case ([\d ]+)$',log,re.M)
    require(len(rows)==len(CASES),'case count')
    lines=[]
    final=''
    for i,(row,(keys,want,choice)) in enumerate(zip(rows,CASES),1):
        idx,steps,observed,selected,total,*codepoints=map(int,row.split())
        text=''.join(chr(c) for c in codepoints)
        final+=text
        require(idx==i and selected==choice and observed>=choice and text==want and total==len(final),keys)
        lines.append(dict(keys=keys,observed=min(12,observed),selected=selected,committed=text,editor=final))
    require(steps==53,'input operation count')
    result.update(status='passed',workers=workers,editor='Win32 app-local WM_KEYDOWN, no system TIP activation',
                  engine='libwxhld.dll',pages=int(metrics[1]),events=int(metrics[2]),visited=int(metrics[3]),
                  commits=int(metrics[4]),rows=lines,additional=['，。 Enter','Backspace x3','ma Esc','queued NIHAO1'])
    return result

def main():
    parser=argparse.ArgumentParser()
    modes=parser.add_mutually_exclusive_group()
    modes.add_argument('--native',action='store_true',help='Open the editor with the private server and native renderer.')
    modes.add_argument('--native-test',action='store_true',help='Run the fixed service and renderer tests.')
    modes.add_argument('--editor',action='store_true',help='Open the local editor after verification. No recording.')
    modes.add_argument('--check-only',action='store_true',help='Verify the files and exit.')
    args=parser.parse_args()
    count=check_files()
    if args.check_only:
        print('Verified',count,'files and the test executables.')
        return
    if args.native_test:
        checks=check_dictionary_paths()
        trials=[]
        for i in range(3):
            for mode in ('link','two-editors'):
                trial=run(mode)
                trials.append(trial)
                print(mode,i+1,trial['status'],'commits',trial['service_commits'],flush=True)
        result={'time':datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
                'edition':EDITION,'manifest_sha256':TYPING_MANIFEST,'probe_sha256':PIN,
                'program_files':count,'static_dictionary_checks':checks,'trials':trials,
                'real_typing_service':True,'native_candidate_window':True,'update_host_started':False,
                'system_tsf_registration':False,'cross_device_sync_tested':False}
        (DIST/'Native-Results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        return
    if args.editor or args.native:
        label='原生候选试打' if args.native else '离线试打'
        print(f'正在打开「WeLite · {label}」。试打期间请保留此终端窗口。',flush=True)
        option='--native' if args.native else '--editor'
        trial=subprocess.run([str(PROGRAM),'--private-setup',option],cwd=DIST,
                             stdout=subprocess.PIPE,encoding='ascii',errors='replace')
        if trial.returncode:
            print(trial.stdout,flush=True)
        raise SystemExit(trial.returncode)
    trials=[]
    for mode in ['engine','group','pair','group','pair','group','server-test']:
        trial=run(mode)
        trials.append(trial)
        print(mode,trial['status'],trial.get('commits',''),flush=True)
    result={'time':datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
            'edition':EDITION,'manifest_sha256':TYPING_MANIFEST,'probe_sha256':PIN,'program_files':count,
            'vendor_renderer_supplied_test_rows':False,'system_registration_tested':False,
            'cross_device_sync_tested':False,'runs':trials}
    out=DIST/'Typing-Results.json'
    out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

if __name__=='__main__':
    main()
