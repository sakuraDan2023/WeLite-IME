"""Read-only static inventory of WeType 3.0.3.11 x64. No third-party modules."""
from pathlib import Path
import csv, hashlib, re, struct, bisect
root = Path(r'C:\Program Files\Tencent\WeType')
base = root/'3.0.3.11'
files = [*base.glob('*.exe'), *base.glob('*.dll'), root/'WetypeCore_3.0.3.11/x64/wetype_tip_core.dll',Path(r'C:\Windows\System32\wetype_tip.dll')]
markers = """
CheckPerformanceAndReport CheckServerAndReport CheckAndStopNetworkAndReport CheckShouldEnableCrashReportAndSetIfNeeded
DoInstallReport DoPatchReport DoConfigSettingsReport DoProcessKeyCostReport DoKeyBoardLostReport
StartAutoReportCache ReportLocalCacheLog ReportTaskFailLog InstantReport TriggerDelayReportTimer
DoReportNetWorkRequest ReportClipboardPush ReportCloudCandidates ReportCloudResultEmitType
ReportEmitInputReq ReportEmitInputItem CloudReportEmitInput reportEmitAndActInfo enable_session_perf_report
setUserDictSync SyncUserHotWords UserDictSyncerFullImpl UserDictSyncerIncImpl TryBackUpUserDict
CompleteUserDictSilentUpload SyncUserDictIncrementalDataReq GetUserDictCandidate CheckDictMd5 DownLoadDict
enable_cloud_correction enable_cloud_most_likely enable_cloud_search_by_input enable_candidate_recommend
enable_candidate_expression enable_candidate_ask_ai ai_search_result_update
CreateVoiceWindow VoiceInputSummaryReporter AsrResultReportReq enable_voice_click_key enable_voice_long_press_key
voice_summary_enabled voice_input_enabled setVoiceShortcutGlobalEnabled setVoiceSmartSummary
CreateFileTransferWindow CreateCandidateWindow CreateFlutterWindow CreateAboutWindow
AddClipBoardItem ClipboardDataManager SendClipboardMsgReq PushClipboardMsg
CheckVersionOrRestartServer CheckWetypeService CheckUpdateAndReport auto_update_disabled
AutoUpdateManager PatcherLauncher PatchCleanup create_patch_process_failed
CreateTipTextService GetCloudResult GetCloudMostLikelySequel GetConcatedCandidate
wetype.weixin.qq.com wetype995.weixin.qq.com
""".split()
wanted = re.compile(r'^(business_.*|net_start_.*|.*RegisterWithRegistrar|CreateProcess(?:AsUser|WithToken)?W|GetClipboardData|SetClipboardData|AddClipboardFormatListener|RemoveClipboardFormatListener|GetAsyncKeyState|OpenClipboard|StartServiceW|CreateServiceW|GetForegroundWindow|GetWindowTextW|SetWindowsHookExW|RegisterHotKey|GetRawInputData|GetUserNameW|GetComputerNameExW|GetAdaptersInfo|GetAdaptersAddresses|BitBlt|GetLastInputInfo|WinHttpSendRequest|GetKeyboardState|GetClipboardSequenceNumber|GetClipboardOwner|CryptProtectData|waveInOpen|MFStartup|GetDefaultAudioEndpoint|crInstallW|crSendErrorReportW)$')
def analyze(f):
    b = f.read_bytes()
    def u(p): return struct.unpack_from('<I',b,p)[0]
    def h(p): return struct.unpack_from('<H',b,p)[0]
    opt = u(60)+24
    if h(opt-20)!=0x8664: return
    dirs = opt+112
    ss=[struct.unpack_from('<III',b,opt+h(opt-4)+40*i+12) for i in range(h(opt-18))]
    def off(v):
        for va,size,raw in ss:
            if va<=v<va+size: return v-va+raw
        raise ValueError((f,v))
    def name(v):
        p=off(v)
        return b[p:b.index(0,p)].decode('ascii','replace')
    funcs=[]
    if u(dirs+24):
        p=off(u(dirs+24))
        funcs=[(u(i),u(i+4)) for i in range(p,p+u(dirs+28),12)]
    def scope(v):
        i=bisect.bisect_right(funcs,(v,2**32))-1
        return hex(funcs[i][0]) if i>=0 and v<funcs[i][1] else ''
    sha=hashlib.sha256(b).hexdigest()
    def row(kind,label,addr,ref=None,dll=''):
        return [f.name,kind,label,hex(addr),hex(ref) if ref else '',scope(ref) if ref else '',dll,sha]
    calls,lea={},{}
    va,size,raw=ss[0]
    for m in re.compile(rb'\xff[\x15\x25]|[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]').finditer(b,raw,raw+size-4):
        ip=m.start()-raw+va
        dest=ip+len(m[0])+4+struct.unpack_from('<i',b,m.end())[0]
        (calls if len(m[0])==2 else lea).setdefault(dest,[]).append(ip)
    branches={}
    for m in re.compile(rb'[\xe8\xe9]').finditer(b,raw,raw+size-4):
        ip=m.start()-raw+va
        dest=ip+5+struct.unpack_from('<i',b,m.end())[0]
        if va<=dest<va+size and b[dest-va+raw:dest-va+raw+2]==b'\xff\x25':
            branches.setdefault(dest,[]).append(ip)
    if u(dirs+8):
        p=off(u(dirs+8))
        while u(p+12):
            dll=name(u(p+12))
            x=off(u(p) or u(p+16))
            slot=u(p+16)
            while u(x) or u(x+4):
                if not u(x+4):
                    label=name(u(x)+2)
                    if wanted.fullmatch(label):
                        for ref in calls.get(slot,[None]):
                            yield row('IAT ref' if ref else 'import',label,slot,ref,dll)
                            for caller in branches.get(ref,[]):
                                yield row('via thunk',label,ref,caller,dll)
                x+=8
                slot+=8
            p+=20
    for marker in markers:
        for m in re.finditer(re.escape(marker.encode()),b):
            r=next((m.start()-s+v for v,n,s in ss if s<=m.start()<s+n),None)
            if r is None: continue
            for ref in lea.get(r,[None]):
                yield row('LEA ref' if ref else 'string',marker,r,ref)
if __name__=='__main__':
    with open('Evidence.csv','w',newline='',encoding='utf-8-sig') as out:
        w=csv.writer(out)
        w.writerow(['File','Kind','Marker','RVA','ReferenceRVA','RuntimeFunctionRVA','DLL','SHA256'])
        for f in files:
            if f.name.startswith(('wetype_','wetap_','ime_net','libwxhld','flurry','record_','sentry_','WXP2P')):
                w.writerows(analyze(f))


