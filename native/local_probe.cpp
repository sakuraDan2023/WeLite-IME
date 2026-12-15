// The parent never loads a vendor DLL. Offline checks use disposable, capability-free
// AppContainers. Only the validation build has an explicit phone pairing mode.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <userenv.h>
#include <sddl.h>
#include <psapi.h>
#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstring>
#include <fstream>
#include <thread>
#ifdef WELITE_VALIDATION_ONLY
#include <msctf.h>
#endif

namespace fs = std::filesystem;
#include "probe_engine.hpp"
static void check(bool ok, const char* op){
    if (!ok) throw std::runtime_error(std::string(op)+" error "+std::to_string(GetLastError()));
}
struct Handle {
    HANDLE value{};
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE) CloseHandle(value);}
};
#include "local_link.hpp"
#ifdef WELITE_SWITCH_PAD
#include "pad_channel.hpp"
#endif
static std::wstring variable(const wchar_t* name){
    wchar_t v[32768];
    DWORD n=GetEnvironmentVariableW(name,v,32768);
    check(n && n<32768,"environment");
    return v;
}
struct Disposable {
    std::wstring name;
    PSID sid{};
    Disposable(){
        GUID id;
        check(SUCCEEDED(CoCreateGuid(&id)),"new id");
        wchar_t text[42]; StringFromGUID2(id,text,42);
        name=L"WeLite.Test."+std::wstring(text+1,36);
        HRESULT hr=CreateAppContainerProfile(name.c_str(), L"WeLite isolated test",
            L"One offline local loader check",nullptr,0,&sid);
        if(FAILED(hr)) throw std::runtime_error("CreateAppContainerProfile "+std::to_string(hr));
    }
    ~Disposable(){
        if(sid) FreeSid(sid);
        HRESULT hr=DeleteAppContainerProfile(name.c_str());
        if(FAILED(hr)) fwprintf(stderr,L"Temporary profile cleanup failed %ls %08lx\n",name.c_str(),(unsigned long)hr);
        else puts("Disposable profile removed");
    }
    fs::path directory(){
        LPWSTR str=nullptr,folder=nullptr;
        check(ConvertSidToStringSidW(sid,&str),"SID text");
        HRESULT hr=GetAppContainerFolderPath(str,&folder);
        LocalFree(str);
        check(SUCCEEDED(hr),"AppContainer path");
        fs::path result(folder); CoTaskMemFree(folder);
        if(!_wcsicmp(result.filename().c_str(),L"AC")) result=result.parent_path();
        check(result.is_absolute() && !_wcsicmp(result.filename().c_str(),name.c_str()) &&
              fs::equivalent(result.parent_path(),fs::path(variable(L"LOCALAPPDATA"))/L"Packages"),"private root");
        return result;
    }
};
#ifdef WELITE_VALIDATION_ONLY
#include "profile_local.hpp"
#endif
static DWORD check_inside(const std::wstring& test) {
    Handle token;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.value)) return 101;
    DWORD isApp=0,size=0;
    if(!GetTokenInformation(token.value,TokenIsAppContainer,&isApp,sizeof(isApp),&size)||!isApp) return 102;
    BYTE caps[4096]{};
    if(!GetTokenInformation(token.value,TokenCapabilities,caps,sizeof(caps),&size) ||
        reinterpret_cast<TOKEN_GROUPS*>(caps)->GroupCount!=0) return 103;
    BOOL assigned=FALSE;
    if(!IsProcessInJob(GetCurrentProcess(),nullptr,&assigned)||!assigned) return 104;
    SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32)) return 105;
    if(test==L"isolated") return 0;
#ifdef WELITE_SWITCH_PAD
    if(test==L"pad-worker")return swpad::worker();
#endif
    if(test.rfind(L"paths-",0)==0){
        const auto pack=fs::current_path().parent_path().parent_path().parent_path().parent_path();
        if(test==L"paths-defaults" || test==L"paths-common"){
            PWSTR out=nullptr;
            auto hr=SHGetKnownFolderPath(test==L"paths-common"?FOLDERID_ProgramData:FOLDERID_LocalAppData,
                                         test==L"paths-common"?0:0x24000,nullptr,&out);
            if(FAILED(hr)) return DWORD(hr);
            auto prefix=pack.wstring()+L"\\";
            bool inside=out&&!_wcsnicmp(out,prefix.c_str(),prefix.size());
            CoTaskMemFree(out);
            return inside?0:1;
        }
        DWORD flags=test==L"paths-private"?0x24000:0x14000;
        DWORD problems=0,bit=1;
        for(auto id:{FOLDERID_LocalAppDataLow,FOLDERID_RoamingAppData,FOLDERID_LocalAppData}){
            PWSTR out=nullptr;
            auto hr=SHGetKnownFolderPath(id,flags,nullptr,&out);
            if(SUCCEEDED(hr)&&out){
                auto prefix=pack.wstring()+L"\\";
                if(_wcsnicmp(out,prefix.c_str(),prefix.size())) problems|=bit;
                CoTaskMemFree(out);
            } else problems|=bit<<4;
            bit*=2;
        }
        return problems;
    }
    auto bin=fs::current_path();
#ifdef WELITE_VALIDATION_ONLY
    if(test==L"local-profile")return localProfile();
    if(test==L"word-check" || test==L"word-learn" || test==L"sample-pages" || test==L"sample-commit")
        return private_link::run(bin,test);
    if(test==L"private-config"){
        PWSTR path=nullptr;
        if(FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData,0x24000,nullptr,&path))||!path)return 358;
        const auto dest=fs::path(path);
        CoTaskMemFree(path);
        const auto root=bin.parent_path().parent_path().parent_path().parent_path();
        const auto prefix=root.wstring()+L"\\";
        if(!dest.is_absolute() || dest.lexically_normal()!=dest ||
           _wcsnicmp(dest.c_str(),prefix.c_str(),prefix.size()))return 359;
        auto base=root;
        for(const auto& part:fs::path(dest.wstring().substr(prefix.size()))){
            if(part.has_root_path() || part==L".." || part==L".")return 361;
            base/=part;
            if(!CreateDirectoryW(base.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS)
                return 0x20000+GetLastError();
            const auto attr=GetFileAttributesW(base.c_str());
            if(attr==INVALID_FILE_ATTRIBUTES || (attr&FILE_ATTRIBUTE_REPARSE_POINT))return 362;
        }
        const auto cfg=dest/L"welite_config.ini";
        if(!CopyFileW((bin/L"welite_config.ini").c_str(),cfg.c_str(),TRUE))return 0x10000+GetLastError();
        wchar_t value[32]={};
        return GetPrivateProfileStringW(L"General",L"Version",L"",value,32,cfg.c_str()) &&
            !wcscmp(value,L"3.0.3.11")?0:360;
    }
    if(test.rfind(L"fixture-",0)==0){
        const auto file=bin/L"libwxhld.dll";
        HMODULE module=LoadLibraryExW(file.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|
                           LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!module)return 0x10000+GetLastError();
        return synthetic::run(module,bin,false,test);
    }
#endif
    if(test==L"link" || test==L"native" || test==L"first" || test==L"second")
        return private_link::run(bin,test);
    bool isCore=test==L"core";
    bool isTip=(test==L"tip-new"||test==L"tip-stock"||test==L"tip-instance");
    auto dll=isCore?bin.parent_path()/L"WeliteCore_3.0.3.11/x64/welite_tip_core.dll":
        bin/(isTip?L"welite_tip_x64.dll":L"libwxhld.dll");
    HMODULE h=LoadLibraryExW(dll.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|
                           LOAD_LIBRARY_SEARCH_APPLICATION_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!h) return 0x10000+GetLastError();
    if(isCore) return GetProcAddress(h,"CreateTipTextService")?0:106;
    if(isTip){
        using getclass=HRESULT (WINAPI*)(REFCLSID,REFIID,void**);
        auto factory=reinterpret_cast<getclass>(GetProcAddress(h,"DllGetClassObject"));
        if(!factory) return 107;
        CLSID cls{};
        const bool stock=test==L"tip-stock";
        if(FAILED(CLSIDFromString(stock?L"{86598fb9-66a2-463e-b9c2-aeb906d477ad}":
                                        L"{445c3c7a-fd1f-51df-9935-55872fa0fba0}",&cls))) return 108;
        IClassFactory* f=nullptr;
        HRESULT hr=factory(cls,IID_IClassFactory,reinterpret_cast<void**>(&f));
        bool match=stock?(hr==CLASS_E_CLASSNOTAVAILABLE && !f):(hr==S_OK && f);
        if(match && test==L"tip-instance"){
            // Ask for ITfTextInputProcessor, but do not activate or register it.
            IID itf{};
            CLSIDFromString(L"{aa80e7f7-2021-11d2-93e0-0060b067b86e}",&itf);
            IUnknown* tip=nullptr;
            hr=f->CreateInstance(nullptr,itf,reinterpret_cast<void**>(&tip));
            match=SUCCEEDED(hr) && tip;
            if(tip) tip->Release();
        }
        if(f) f->Release();
        return match?0: (hr?DWORD(hr):109);
    }
    if(test==L"engine" || test==L"nihao" || test==L"editor"){
        using ver=const char* (*)();
        using valid=bool (*)(int,int);
        auto version=reinterpret_cast<ver>(GetProcAddress(h,"wxime_get_version"));
        auto sizes=reinterpret_cast<valid>(GetProcAddress(h,"wxime_size_check"));
        if(!version || !sizes) return 110;
        const char* v=version();
        if(!v || strcmp(v,"0.45.0.weekly_release/2026.11.17.69e3f24")) return 111;
        if(!sizes(0xd0,0x138)) return 112;
        return test!=L"engine"?synthetic::run(h,bin,test==L"editor"):0;
    }
    return 113;
}
// Check only our own child PIDs. Never read window titles, messages, or text.
struct Sample {
    DWORD pid;
    unsigned windows=0, replies=0,known=0,engine=0;
};
static BOOL CALLBACK ping(HWND w,LPARAM p){
    auto& sample=*reinterpret_cast<Sample*>(p);
    DWORD pid=0;
    if(!GetWindowThreadProcessId(w,&pid)||pid!=sample.pid)return TRUE;
    wchar_t cls[160]{};
    if(!GetClassNameW(w,cls,160))return TRUE;
#ifdef WELITE_VALIDATION_ONLY
    if(!_wcsicmp(cls,L"welite.flutter.setting")){
        RECT r{};
        GetClientRect(w,&r);
        printf("settings ui visible=%d enabled=%d size=%ldx%ld\n",
               IsWindowVisible(w),IsWindowEnabled(w),r.right,r.bottom);
    }
#endif
    ++sample.windows;
    DWORD_PTR ignore=0;
    if(!SendMessageTimeoutW(w,WM_NULL,0,0,SMTO_ABORTIFHUNG|SMTO_BLOCK,200,&ignore))return TRUE;
    ++sample.replies;
    unsigned bit=1;
    for(auto name:{L"welite.update.util.window",L"welite.server.window",L"welite.renderer.window",
                   L"WeLite Candidate Window",L"WeLite Task Message Window",L"welite.statusbar.window",
                   L"WeLite.NativeCandidate.Direct2D.v2",L"WeLite.NativeCandidate.Decoration.v2",
                   L"WeLite.NativeLargeEmoji.Direct2D.v1",L"WeLite.NativeCandidateMenu.Direct2D.v1",
                   L"WeLite.NativeVMode.Direct2D",L"welite.flutter.setting"}){
        if(!_wcsicmp(name,cls)) sample.known|=bit;
        bit<<=1;
    }
    return TRUE;
}
static void observe(const wchar_t* name,HANDLE process,DWORD pid){
    Sample sample{pid};
    EnumWindows(&ping,reinterpret_cast<LPARAM>(&sample));
    HWND w=nullptr;
    for(unsigned n=0;n<8192 && (w=FindWindowExW(HWND_MESSAGE,w,nullptr,nullptr));++n)
        ping(w,reinterpret_cast<LPARAM>(&sample));
    HMODULE modules[1024]{};
    DWORD used=0;
    if(K32EnumProcessModules(process,modules,sizeof(modules),&used) && used<=sizeof(modules)){
        for(unsigned n=0;n<used/sizeof(HMODULE);++n){
            wchar_t base[MAX_PATH]{};
            if(K32GetModuleBaseNameW(process,modules[n],base,MAX_PATH)&&!_wcsicmp(base,L"libwxhld.dll"))sample.engine=1;
        }
    }
    printf("worker %ls windows=%u replies=%u known=%u engine=%u\n",name,sample.windows,sample.replies,sample.known,sample.engine);
}
struct Endpoint{
    std::atomic<DWORD> pid{0};
    HANDLE finish{};
#ifdef WELITE_SWITCH_PAD
    HANDLE request{},reply{};
#endif
#ifdef WELITE_VALIDATION_ONLY
    bool internet=false;
    HANDLE group=nullptr;
#endif
    bool shown=false;
    unsigned shows=0,hides=0;
    LONG width=0,height=0;
    void sample(){
        HWND w=nullptr;
        while((w=FindWindowExW(nullptr,w,L"WeLite.NativeCandidate.Direct2D.v2",nullptr))){
            DWORD owner=0;
            if(!GetWindowThreadProcessId(w,&owner)||owner!=pid.load())continue;
            RECT rect{};
            if(IsWindowVisible(w) && GetWindowRect(w,&rect) && rect.right>rect.left && rect.bottom>rect.top){
                if(!shown)++shows;
                shown=true;
                width=rect.right-rect.left;height=rect.bottom-rect.top;
            }else if(shown){++hides;shown=false;}
        }
    }
};
static void createJob(Handle& job,DWORD count){
    job.value=CreateJobObjectW(nullptr,nullptr);
    check(job.value,"job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.ActiveProcessLimit=count;
    lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(SetInformationJobObject(job.value,JobObjectExtendedLimitInformation,&lim,sizeof(lim)),"job limits");
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    ui.UIRestrictionsClass=JOB_OBJECT_UILIMIT_READCLIPBOARD|JOB_OBJECT_UILIMIT_WRITECLIPBOARD|
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS|JOB_OBJECT_UILIMIT_EXITWINDOWS|JOB_OBJECT_UILIMIT_DISPLAYSETTINGS|
        JOB_OBJECT_UILIMIT_HANDLES|JOB_OBJECT_UILIMIT_DESKTOP;
    check(SetInformationJobObject(job.value,JobObjectBasicUIRestrictions,&ui,sizeof(ui)),"UI limits");
}
static DWORD launch(Disposable& profile,const fs::path& dir, const wchar_t* test,bool testMode=false,DWORD waitMs=4000,Endpoint* endpoint=nullptr){
    SECURITY_CAPABILITIES sec{};
    sec.AppContainerSid=profile.sid;
#ifdef WELITE_VALIDATION_ONLY
    // Only the two workers of an explicitly requested phone test receive
    // Internet client access. All other tests still require zero capabilities.
    alignas(DWORD) BYTE sidBuffer[SECURITY_MAX_SID_SIZE]{};
    SID_AND_ATTRIBUTES internet{sidBuffer,SE_GROUP_ENABLED};
    if(endpoint && endpoint->internet){
        if(wcscmp(test,L"settings") && wcscmp(test,L"welite_server.exe"))return 355;
        DWORD length=sizeof(sidBuffer);
        check(CreateWellKnownSid(WinCapabilityInternetClientSid,nullptr,sidBuffer,&length),"internet client");
        sec.CapabilityCount=1;
        sec.Capabilities=&internet;
    }
#endif
    DWORD attributeCount=1;
#ifdef WELITE_SWITCH_PAD
    const bool padWorker=!wcscmp(test,L"pad-worker");
    HANDLE exchange[2]{};
    if(padWorker){
        if(!endpoint||!endpoint->request||!endpoint->reply)return 411;
        exchange[0]=endpoint->request;exchange[1]=endpoint->reply;
        ++attributeCount;
    }
#endif
#ifdef WELITE_VALIDATION_ONLY
    const bool shared=endpoint && endpoint->group;
#endif
    SIZE_T length=0;
    InitializeProcThreadAttributeList(nullptr,attributeCount,0,&length);
    std::vector<BYTE> storage(length);
    STARTUPINFOEXW si{}; si.StartupInfo.cb=sizeof(si);
    // The startup show state overrides the child's first ShowWindow call.
    const bool editor=!wcscmp(test,L"editor") || !wcscmp(test,L"native");
    si.StartupInfo.dwFlags=STARTF_USESHOWWINDOW;
    si.StartupInfo.wShowWindow=editor?SW_SHOWNORMAL:SW_HIDE;
    si.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    check(InitializeProcThreadAttributeList(si.lpAttributeList,attributeCount,0,&length),"attributes");
    check(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &sec,sizeof(sec),nullptr,nullptr),"container security");
    BOOL inherit=FALSE;
#ifdef WELITE_SWITCH_PAD
    if(padWorker){
        check(UpdateProcThreadAttribute(si.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            exchange,sizeof(exchange),nullptr,nullptr),"pad handles");
        si.StartupInfo.dwFlags|=STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput=exchange[0];
        si.StartupInfo.hStdOutput=exchange[1];
        si.StartupInfo.hStdError=exchange[1];
        inherit=TRUE;
    }
#endif
    Handle own;
    HANDLE group=nullptr;
#ifdef WELITE_VALIDATION_ONLY
    if(shared)group=endpoint->group;
#endif
    if(!group){createJob(own,1);group=own.value;}
    bool worker=!wcscmp(test,L"welite_renderer.exe")||!wcscmp(test,L"welite_server.exe")||
        !wcscmp(test,L"welite_update.exe");
    const bool tip32=!wcscmp(test,L"tip-x86");
    auto exe=dir/(worker?test:tip32?L"PrivateTip32.exe":L"WeLiteProbe.exe");
    std::wstring cmd=L"\""+exe.wstring()+L"\"";
    if(!worker && !tip32) cmd+=std::wstring(L" --private ")+test;
#ifdef WELITE_VALIDATION_ONLY
    if(!wcscmp(test,L"settings")){
        worker=true;
        exe=dir/L"welite_update.exe";
        cmd=L"\""+exe.wstring()+L"\" -showsetting";
        if(endpoint && endpoint->internet)si.StartupInfo.wShowWindow=SW_SHOWNORMAL;
    }
    if(!wcsncmp(test,L"pair32",6)||!wcsncmp(test,L"pair64",6)){
        exe=dir/(!wcsncmp(test,L"pair32",6)?L"Pair32.exe":L"Pair64.exe");
        cmd=L"\""+exe.wstring()+L"\"";
        if(!wcscmp(test+6,L"-reverse"))cmd+=L" reverse";
    }
#endif
    if(testMode && !wcscmp(test,L"welite_server.exe")) cmd+=L" --test-mode";
    std::wstring root=variable(L"SystemRoot");
    auto data=dir.parent_path().parent_path().parent_path().wstring();
    std::wstring env;
    for (auto v: {L"ALLUSERSPROFILE="+data+L"\\ProgramData", L"APPDATA="+data, L"LOCALAPPDATA="+data, L"PATH="+root+L"\\System32",
        L"ProgramData="+data+L"\\ProgramData",
        L"ProgramFiles="+data, L"ProgramW6432="+data,
        L"SystemDrive="+root.substr(0,2), L"SystemRoot="+root, L"TEMP="+data+L"\\Temp", L"TMP="+data+L"\\Temp",
        L"USERPROFILE="+data,L"windir="+root}) {env+=v;env+=L'\0';}
    env+=L'\0';
    PROCESS_INFORMATION pi{};
    BOOL made=CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,inherit,CREATE_UNICODE_ENVIRONMENT|
        EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW,env.data(),dir.c_str(),&si.StartupInfo,&pi);
    DWORD code=GetLastError();
    DeleteProcThreadAttributeList(si.lpAttributeList);
    if(!made) return 0x20000+code;
    Handle process{pi.hProcess},thread{pi.hThread};
    if(!AssignProcessToJobObject(group,process.value)){
        code=GetLastError(); TerminateProcess(process.value,114); WaitForSingleObject(process.value,5000);
        return 0x30000+code;
    }
    // Both capability isolation and job containment must hold before running code.
    Handle restricted;
    DWORD isApp=0,size=0; BYTE caps[4096]{};
    if(!OpenProcessToken(process.value,TOKEN_QUERY,&restricted.value)||
       !GetTokenInformation(restricted.value,TokenIsAppContainer,&isApp,sizeof(isApp),&size)||!isApp||
       !GetTokenInformation(restricted.value,TokenCapabilities,caps,sizeof(caps),&size)||
       reinterpret_cast<TOKEN_GROUPS*>(caps)->GroupCount!=sec.CapabilityCount) return 116;
#ifdef WELITE_VALIDATION_ONLY
    if(sec.CapabilityCount && !EqualSid(reinterpret_cast<TOKEN_GROUPS*>(caps)->Groups[0].Sid,sidBuffer))return 356;
#endif
    check(ResumeThread(thread.value)!=DWORD(-1),"resume");
#ifdef WELITE_SWITCH_PAD
    if(padWorker){
        endpoint->pid=pi.dwProcessId;
        const HANDLE waits[]={process.value,endpoint->finish};
        auto state=WaitForMultipleObjects(2,waits,FALSE,INFINITE);
        if(state==WAIT_OBJECT_0+1 && WaitForSingleObject(process.value,1600)!=WAIT_OBJECT_0){
            TerminateJobObject(group,117); WaitForSingleObject(process.value,3000); return 412;
        }
        return GetExitCodeProcess(process.value,&code)?code:413;
    }
#endif
#ifdef WELITE_VALIDATION_ONLY
    if(endpoint && !worker)endpoint->pid=pi.dwProcessId;
#endif
    if(worker){
        if(endpoint)endpoint->pid=pi.dwProcessId;
        const HANDLE waits[]={process.value,endpoint?endpoint->finish:nullptr};
        const bool watch=endpoint && waitMs!=INFINITE && !wcscmp(test,L"welite_renderer.exe");
        auto until=GetTickCount64()+waitMs;
        DWORD state;
        do {
            state=WaitForMultipleObjects(endpoint?2:1,waits,FALSE,watch?20:waitMs);
            if(watch && state==WAIT_TIMEOUT)endpoint->sample();
        } while(watch && state==WAIT_TIMEOUT && GetTickCount64()<until);
        if(state==WAIT_TIMEOUT || state==WAIT_OBJECT_0+1){
            observe(test,process.value,pi.dwProcessId);
            if(WaitForSingleObject(process.value,0)!=WAIT_TIMEOUT)return 118;
#ifdef WELITE_VALIDATION_ONLY
            if(shared)TerminateProcess(process.value,117);
            else
#endif
            TerminateJobObject(group,117);
            WaitForSingleObject(process.value,5000);
            return endpoint && state==WAIT_TIMEOUT?169:0;
        }
        check(GetExitCodeProcess(process.value,&code),"worker status");
        return code?code:118;
    }
    DWORD limit=editor?INFINITE:18000;
#ifdef WELITE_VALIDATION_ONLY
    if(!wcsncmp(test,L"sample-",7) || !wcsncmp(test,L"word-",5))limit=45000;
#endif
    if(WaitForSingleObject(process.value,limit)!=WAIT_OBJECT_0){
        TerminateJobObject(group,115); WaitForSingleObject(process.value,5000); return 115;
    }
    check(GetExitCodeProcess(process.value,&code),"result");
    return code;
}
static DWORD twoEditors(Disposable& scope,const fs::path& dir){
    DWORD first=119,second=119;
    std::thread a([&]{
        try{first=launch(scope,dir,L"first");}catch(...){first=119;}
    });
    try {
        for(unsigned n=0;n<320 && !fs::exists(dir/L"first.ready");++n)Sleep(15);
        if(fs::exists(dir/L"first.ready"))second=launch(scope,dir,L"second");
        std::ofstream(dir/L"second.done")<<1;
    }catch(...){second=119;}
    a.join();
    printf("two editors first=%lu second=%lu\n",first,second);
    return first?first:second;
}
static int linked(Disposable& scope,const fs::path& dir,bool manual,bool two){
    Handle finish{CreateEventW(nullptr,TRUE,FALSE,nullptr)};
    check(finish.value,"stop signal");
    Endpoint s,r;
    s.finish=r.finish=finish.value;
    DWORD sc=119,rc=119,client=119;
    auto spawn=[&](const wchar_t* exe,Endpoint& e,DWORD& result){
        try{result=launch(scope,dir,exe,false,manual?INFINITE:26000,&e);}
        catch(...){result=119;}
    };
    std::thread a(spawn,L"welite_server.exe",std::ref(s),std::ref(sc));
    Sleep(750);
    std::thread b(spawn,L"welite_renderer.exe",std::ref(r),std::ref(rc));
    try{
        for(int i=0;i<60 && (!s.pid||!r.pid);++i)Sleep(50);
        if(s.pid && r.pid){
            Sleep(1500);
            std::ofstream(dir/L"peers.txt")<<s.pid.load()<<" "<<r.pid.load()<<"\n";
            client=two?twoEditors(scope,dir):launch(scope,dir,manual?L"native":L"link");
        }
    }catch(...){client=119;}
    SetEvent(finish.value);
    a.join();b.join();
    std::ifstream records(dir/L"link.txt");
    unsigned n=0,x=0,y=0,z=0;
    while(records>>n>>x>>y>>z)printf("link %u %u %u %u\n",n,x,y,z);
    if(!manual)printf("native candidate shows=%u hides=%u size=%ldx%ld\n",r.shows,r.hides,r.width,r.height);
    printf("link status server=%lu renderer=%lu client=%lu\n",sc,rc,client);
    const unsigned minCycles=two?4:5;
    return sc||rc||client||(!manual && (r.shows<minCycles||r.hides<minCycles))?1:0;
}
static void report_cases(const fs::path& dir){
    unsigned step=0;
    std::ifstream(dir/L"phase.txt")>>step;
    printf("engine phase %u\n",step);
    unsigned pages=0,events=0,words=0,commits=0;
    if(std::ifstream(dir/L"stats.txt")>>pages>>events>>words>>commits)
        printf("pages=%u events=%u words=%u commits=%u\n",pages,events,words,commits);
    std::ifstream records(dir/L"cases.txt");
    std::string line;
    while(std::getline(records,line))if(line.size()<120&&line.find_first_not_of(" 0123456789")==line.npos)printf("case %s\n",line.c_str());
}
#ifdef WELITE_SWITCH_PAD
#include "pad_host.hpp"
#elif defined(WELITE_VALIDATION_ONLY)
#include "lab_validation.hpp"
#else
int wmain(int argc,wchar_t**argv){
    try{
        if(argc==3 && !wcscmp(argv[1],L"--private")) return int(check_inside(argv[2]));
        const bool control=argc>=2 && !wcscmp(argv[1],L"--control");
        const bool editor=argc>1 && !wcscmp(argv[argc-1],L"--editor");
        const bool native=argc==3 && !wcscmp(argv[1],L"--private-setup") && !wcscmp(argv[2],L"--native");
        const bool two=argc==3 && !wcscmp(argv[1],L"--private-setup") && !wcscmp(argv[2],L"--two-editors");
        const bool link=native || two || (argc==3 && !wcscmp(argv[1],L"--private-setup") && !wcscmp(argv[2],L"--link"));
        const bool nohost=argc>1 && !wcscmp(argv[argc-1],L"--pair");
        const bool serverMode=argc>1 && !wcscmp(argv[argc-1],L"--server-test");
        const bool group=nohost || (argc>1 && !wcscmp(argv[argc-1],L"--group"));
        const bool engine=argc>1 && !wcscmp(argv[argc-1],L"--engine");
        const bool identity=argc>1 && !wcscmp(argv[argc-1],L"--identity");
        const bool workers=argc>1 && !wcscmp(argv[argc-1],L"--workers");
        const int trailing=int(link)+int(editor)+int(serverMode)+int(group)+int(engine)+int(identity)+int(workers);
        const bool alt=argc>1+trailing && !wcscmp(argv[argc-1-trailing],L"--private-setup");
        const bool local=argc>1+trailing && (alt||!wcscmp(argv[argc-1-trailing],L"--local-pipes"));
        if(argc!=1+int(control)+int(local)+trailing) return 1;
        wchar_t self[32768]; check(GetModuleFileNameW(nullptr,self,32768)!=0,"self");
        fs::path src=fs::path(self).parent_path()/(control?L"WeLite-3.0.3.11-control":L"WeLite-3.0.3.11-side2");
        if(local) src+=L"-local";
        if(alt) src+=L"-trial";
        puts(control?"control":"preview");
        if(local) puts("AppContainer-local pipes");
        Disposable scope;
        auto container=scope.directory()/L"AC";
        fs::create_directories(container/L"Temp");
        fs::create_directories(container.parent_path()/L"LocalState");
        fs::create_directories(container.parent_path()/L"RoamingState");
        fs::create_directories(container.parent_path()/L"LocalCache/Local");
        fs::create_directories(container.parent_path()/L"LocalCache/Roaming");
        auto stage=container/L"Tencent/WeLite";
        fs::create_directories(container/L"ProgramData/Tencent/WeLite");
        check(fs::is_directory(container) && fs::create_directories(stage),"private staging");
        auto dir=stage/L"3.0.3.11";
        fs::copy(src/L"3.0.3.11",dir,fs::copy_options::recursive);
        fs::copy_file(self,dir/L"WeLiteProbe.exe");
        fs::copy_file(fs::path(self).parent_path()/L"PrivateTip32.exe",dir/L"PrivateTip32.exe");
        std::wstring ini=L"[General]\r\nInstallDir="+stage.wstring()+L"\r\nInstallPath="+dir.wstring()+L"\r\nVersion=3.0.3.11\r\n";
        std::ofstream cfg(dir/L"welite_config.ini",std::ios::binary);
        cfg.write("\xff\xfe",2);
        cfg.write(reinterpret_cast<const char*>(ini.data()),ini.size()*sizeof(wchar_t));
        cfg.close();
        fs::create_directories(stage/L"WeliteCore_3.0.3.11/x64");
        auto core=L"WeliteCore_3.0.3.11/x64/welite_tip_core.dll";
        fs::copy_file(src/core,stage/core);
        fs::create_directories(stage/L"WeliteCore_3.0.3.11/x86");
        auto core32=L"WeliteCore_3.0.3.11/x86/welite_tip_core.dll";
        fs::copy_file(src/core32,stage/core32);
        int failed=0;
        for(auto test:{L"isolated",L"paths-original",L"paths-private",L"paths-common",L"paths-defaults",L"tip-new",L"tip-stock",L"core",L"engine",L"tip-instance",L"tip-x86",L"nihao",
                       L"welite_renderer.exe",L"welite_server.exe",L"welite_update.exe"}){
            if(!workers && !wcscmp(test,L"welite_renderer.exe")) break;
            if(!engine && !wcscmp(test,L"nihao")) continue;
            auto code=launch(scope,dir,test);
            if(!wcscmp(test,L"nihao"))report_cases(dir);
            if(!wcsncmp(test,L"paths-",6)){
                printf("%ls folder mask outside package 0x%lx\n",test,(unsigned long)code);
                if(code && !wcscmp(test,L"paths-private")) {++failed; break;}
                if(code && alt && !wcscmp(test,L"paths-defaults")) {++failed; break;}
                continue;
            }
            printf("%ls %s 0x%08lx\n",test,code?"FAILED":"passed",(unsigned long)code);
            fflush(stdout);
            if(code) {++failed; if(!wcscmp(test,L"isolated")) break;}
        }
        if(link && !failed)return linked(scope,dir,native,two);
        if(editor && failed==0){
            if(!alt)return 1;
            auto result=launch(scope,dir,L"editor");
            if(result)fprintf(stderr,"Editor startup or session failed (0x%08lx).\n",(unsigned long)result);
            return result?1:0;
        }
        if(group && failed==0){
            auto worker=[&](const wchar_t* name,DWORD ms,bool mode,DWORD& result){
                try {result=launch(scope,dir,name,mode,ms);}
                catch(...){result=119;}
            };
            DWORD up=119,serve=119,render=119;
            std::thread a;
            if(nohost)up=0;
            else a=std::thread(worker,L"welite_update.exe",10500,false,std::ref(up));
            Sleep(900);
            std::thread b(worker,L"welite_server.exe",8500,false,std::ref(serve));
            Sleep(900);
            std::thread c(worker,L"welite_renderer.exe",6600,false,std::ref(render));
            Sleep(1300);
            DWORD typing=119;
            worker(L"nihao",0,false,typing);
            report_cases(dir);
            printf("typing %s 0x%08lx\n",typing?"FAILED":"passed",(unsigned long)typing);
            if(typing)++failed;
            if(a.joinable())a.join();
            b.join(); c.join();
            if(nohost)printf("pair server/renderer (zero=alive at deadline) %08lx %08lx\n",
                              (unsigned long)serve,(unsigned long)render);
            else printf("group update/server/renderer (zero=alive at deadline) %08lx %08lx %08lx\n",
                        (unsigned long)up,(unsigned long)serve,(unsigned long)render);
            if(serve || up || render) ++failed;
        }
        if(serverMode && !failed){
            auto mode=launch(scope,dir,L"welite_server.exe",true);
            if(mode)++failed;
            printf("server --test-mode 4s probe=%08lx%s\n",(unsigned long)mode,
                    mode==118?" (exited early with process status 0)":"");
        }
        return failed?1:0;
    } catch(const std::exception& e){fprintf(stderr,"%s\n",e.what());return 2;}
}
#endif
