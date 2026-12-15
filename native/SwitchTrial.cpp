// Temporary Windows text-service metadata. No InprocServer32 value, vendor
// binary or change of the user's default. The parent always owns rollback.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include "switch_ids.hpp"
using namespace swtest;
namespace {
// GUID_TFCAT_TIPCAP_SYSTRAYSUPPORT. Desktop switching only.
constexpr wchar_t trayName[]=L"{25504FB4-7BAB-4BC1-9C69-CF81890F0EF5}";
constexpr wchar_t keyboardName[]=L"{34745C63-B2F0-4784-8B67-5E12C8701A31}";
void trim(HKEY hive,const std::wstring& sub){
    HKEY k{};
    if(RegOpenKeyExW(hive,sub.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&k))return;
    DWORD children{},values{};
    LSTATUS result=RegQueryInfoKeyW(k,nullptr,nullptr,nullptr,&children,nullptr,nullptr,&values,nullptr,nullptr,nullptr,nullptr);
    RegCloseKey(k);
    if(!result && !children && !values)RegDeleteKeyExW(hive,sub.c_str(),KEY_WOW64_64KEY,0);
}
void trimEmpty(HKEY hive){
    const auto base=std::wstring(path);
    const auto langRoot=base+L"\\LanguageProfile";
    trim(hive,langRoot+L"\\0x00000804\\"+profileName);
    trim(hive,langRoot+L"\\0x00000804");
    trim(hive,langRoot);
    const auto cat=base+L"\\Category";
    for(auto key:{trayName,keyboardName})for(bool reverse:{true,false}){
        auto branch=cat+(reverse?L"\\Item":L"\\Category");
        auto row=branch+L"\\"+(reverse?className:key);
        trim(hive,row+L"\\"+(reverse?key:className));
        trim(hive,row);trim(hive,branch);
    }
    trim(hive,cat);trim(hive,base);
}
// InstallLayoutOrTip(ILOT_UNINSTALL) can leave a disabled test profile.
// The guard requires the entire class to be absent in both hives before
// registration. Remove only an isolated Enable=0 belonging to that profile.
void trimDisabledTrial(){
    auto key=std::wstring(path)+L"\\LanguageProfile\\0x00000804\\"+profileName;
    HKEY k{};
    if(!RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ|KEY_SET_VALUE|KEY_WOW64_64KEY,&k)){
        DWORD children=0,values=0,enabled=1,size=sizeof(enabled);
        if(!RegQueryInfoKeyW(k,nullptr,nullptr,nullptr,&children,nullptr,nullptr,&values,nullptr,nullptr,nullptr,nullptr)
           && !children && values==1
           && !RegGetValueW(k,nullptr,L"Enable",RRF_RT_REG_DWORD,nullptr,&enabled,&size) && !enabled)
            RegDeleteValueW(k,L"Enable");
        RegCloseKey(k);
    }
    trimEmpty(HKEY_CURRENT_USER);
}
int machine(TSF& tsf){
    Handle done(OpenEventW(SYNCHRONIZE,FALSE,doneName)),
        ready(OpenEventW(EVENT_MODIFY_STATE,FALSE,readyName)),
        listed(OpenEventW(SYNCHRONIZE,FALSE,enabledName));
    if(!done.v||!ready.v||!listed.v||!clean()||WaitForSingleObject(done.v,0)!=WAIT_TIMEOUT)return 20;
    ITfCategoryMgr* cat=nullptr;
    auto factory=guid(L"{A4B544A1-438D-4B41-9325-869523E2D6C7}");
    if(FAILED(CoCreateInstance(factory,nullptr,CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&cat))))return 21;
    auto rc=cat->RegisterCategory(cls,keyboard,cls);
    bool added=false;
    int status=22;
    if(rc==S_OK){
        const auto tray=guid(trayName);
        const bool trayAdded=cat->RegisterCategory(cls,tray,cls)==S_OK;
        const auto hr=trayAdded?tsf.add(false):E_FAIL;
        added=hr==S_OK;
        status=added?0:23;
        if(added && SetEvent(ready.v)){
            auto stop=WaitForSingleObject(done.v,180000);
            if(stop!=WAIT_OBJECT_0)status=24;
            if(WaitForSingleObject(listed.v,0)==WAIT_OBJECT_0 && !setListed(false))status=27;
        }
        if(added && FAILED(tsf.mgr->UnregisterProfile(cls,lang,profile,0)))status=25;
        if(trayAdded)cat->UnregisterCategory(cls,tray,cls);
        cat->UnregisterCategory(cls,keyboard,cls);
        // Unregister removes the service's remaining category entries. The fixed
        // class was absent before this run, and has no other language profiles.
        if(!missing(HKEY_LOCAL_MACHINE,path))tsf.table->Unregister(cls);
        trimEmpty(HKEY_LOCAL_MACHINE);
        if(added)trimDisabledTrial();
    }
    cat->Release();
    return clean()?status:26;
}
int inspect(TSF& tsf,bool onlyLocal){
    if(onlyLocal&&(!clean()||tsf.add(true)!=S_OK))return 30;
    auto before=GetKeyboardLayout(0);
    ITfThreadMgr* tm=nullptr;
    auto make=reinterpret_cast<HRESULT(WINAPI*)(ITfThreadMgr**)>(GetProcAddress(tsf.mod,"TF_CreateThreadMgr"));
    ITfThreadMgrEx* ex=nullptr;
    TfClientId cid{};
    bool on=make&&SUCCEEDED(make(&tm))&&tm && SUCCEEDED(tm->QueryInterface(IID_PPV_ARGS(&ex))) &&
        SUCCEEDED(ex->ActivateEx(&cid,TF_TMAE_NOACTIVATETIP|TF_TMAE_NOACTIVATEKEYBOARDLAYOUT));
    const bool category=tsf.inspect("initial",false);
    if(on && LOWORD(ULONG_PTR(before))!=lang){
        HKL entries[64]{};
        int count=GetKeyboardLayoutList(64,entries);
        for(int i=0;i<count;i++)if(LOWORD(ULONG_PTR(entries[i]))==lang){
            SetLastError(0);
            auto result=ActivateKeyboardLayout(entries[i],0);
            auto code=GetLastError();
            printf("thread locale set=%d error=%lu\n",result!=nullptr,code);
            pump(80);break;
        }
    }
    bool good=false;
    if(on&&(onlyLocal||category)){
        auto active=tsf.mgr->ActivateProfile(1,lang,cls,profile,nullptr,perProcess);
        pump(200);
        tsf.inspect("activated",true);
        TF_INPUTPROCESSORPROFILE p{};
        auto hr=tsf.mgr->GetActiveProfile(keyboard,&p);
        LANGID actual{};GUID id{};
        auto legacy=tsf.table->GetActiveLanguageProfile(cls,&actual,&id);
        good=active==S_OK && hr==S_OK && own(p) && (p.dwFlags&1) && p.catid==keyboard;
        printf("activation hr=%08lx by_class=%d by_keyboard=%d\n",DWORD(active),
               legacy==S_OK&&actual==lang&&id==profile,good);
        if(active==S_OK)tsf.mgr->DeactivateProfile(1,lang,cls,profile,nullptr,perProcess);
    }
    if(ex){if(on)ex->Deactivate();ex->Release();}
    if(tm)tm->Release();
    if(before && before!=GetKeyboardLayout(0))ActivateKeyboardLayout(before,0);
    if(onlyLocal && tsf.mgr->UnregisterProfile(cls,lang,profile,local)!=S_OK)return 33;
    printf("thread restored=%d\n",before==GetKeyboardLayout(0));
    return good&&before==GetKeyboardLayout(0)?0:32;
}
bool verifyMetadata(){
    auto key=std::wstring(path)+L"\\LanguageProfile\\0x00000804\\"+profileName;
    auto cat=std::wstring(path)+L"\\Category\\Category\\";
    auto com=std::wstring(L"SOFTWARE\\Classes\\CLSID\\")+className;
    auto present=[](const std::wstring& sub){
        HKEY k{};
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,sub.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&k))return false;
        RegCloseKey(k);return true;
    };
    bool profileOK=present(key),categoryOK=present(cat+keyboardName+L"\\"+className);
    bool trayOK=present(cat+trayName+L"\\"+className);
    wchar_t text[128]{};DWORD len=sizeof(text);
    bool ours=!RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),L"Description",RRF_RT_REG_SZ,nullptr,text,&len)
        && !wcscmp(text,title);
    bool noMachineCom=missing(HKEY_LOCAL_MACHINE,com.c_str());
    bool noUserCom=missing(HKEY_CURRENT_USER,com.c_str());
    bool editorCom=false;
    if(!noUserCom){
        Handle bound(OpenEventW(SYNCHRONIZE,FALSE,L"Local\\WeLite.Switch.445C3C7A.Bound"));
        wchar_t expected[32768]{},actual[32768]{};
        DWORD length=GetModuleFileNameW(nullptr,expected,32768),size=sizeof(actual);
        auto server=com+L"\\InprocServer32";
        if(bound.v && WaitForSingleObject(bound.v,0)==WAIT_OBJECT_0 && length && length<32768 &&
           !RegGetValueW(HKEY_CURRENT_USER,server.c_str(),nullptr,RRF_RT_REG_SZ,nullptr,actual,&size)){
            auto file=std::wstring(expected);
            file.resize(file.find_last_of(L'\\')+1);
            editorCom=!_wcsicmp((file+L"WeLiteTrialTip.dll").c_str(),actual);
        }
    }
    printf("machine profile=%d title=%d category=%d tray=%d machine_com=%d editor_com=%d\n",
           profileOK,ours,categoryOK,trayOK,!noMachineCom,editorCom);
    return profileOK && ours && categoryOK && trayOK && noMachineCom && (noUserCom||editorCom);
}
int run(PCWSTR mode){
    TSF tsf;
    if(!tsf.mgr)return 10;
    if(!wcscmp(mode,L"--guard"))return machine(tsf);
    if(!wcscmp(mode,L"--local"))return inspect(tsf,true);
    if(!wcscmp(mode,L"--check"))return inspect(tsf,false);
    if(!wcscmp(mode,L"--read")){tsf.inspect("snapshot",false);verifyMetadata();return 0;}
    bool add=!wcscmp(mode,L"--enable");
    if(!add&&wcscmp(mode,L"--remove"))return 11;
    Handle enabled(OpenEventW(SYNCHRONIZE|EVENT_MODIFY_STATE,FALSE,enabledName)),
           ready(OpenEventW(SYNCHRONIZE,FALSE,readyName));
    if(!enabled.v||!ready.v||WaitForSingleObject(ready.v,0)!=WAIT_OBJECT_0)return 12;
    if(add){
        // A disabled profile may be missing from the calling user's TSF
        // enumeration. Check the exact machine registration before enabling.
        tsf.inspect("registered",false);
        if(!verifyMetadata()||!SetEvent(enabled.v))return 13;
    }else if(WaitForSingleObject(enabled.v,0)!=WAIT_OBJECT_0)return 14;
    if(!setListed(add))return 15;
    if(!add)ResetEvent(enabled.v);
    pump(350);
    tsf.inspect(add?"after-enable":"after-remove",false);
    return 0;
}
}
int wmain(int argc,wchar_t**argv){
    if(argc!=2 || !SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 1;
    if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 2;
    const auto result=run(argv[1]);
    CoUninitialize();return result;
}
