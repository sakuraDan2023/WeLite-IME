#pragma once
#include <windows.h>
#include <msctf.h>
#include <string>
#include <cstdio>

namespace swtest {
constexpr wchar_t className[]=L"{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}";
constexpr wchar_t profileName[]=L"{EBE9B42B-1356-5CB4-8700-5E75E8F80CA4}";
constexpr wchar_t title[]=L"WeLite 临时试打";
constexpr LANGID lang=0x0804;
constexpr DWORD local=4, perProcess=0x10000000;
constexpr wchar_t doneName[]=L"Local\\WeLite.Switch.445C3C7A.Finish";
constexpr wchar_t readyName[]=L"Local\\WeLite.Switch.445C3C7A.Ready";
constexpr wchar_t enabledName[]=L"Local\\WeLite.Switch.445C3C7A.Enabled";
constexpr wchar_t path[]=L"SOFTWARE\\Microsoft\\CTF\\TIP\\{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}";
inline GUID guid(PCWSTR s){GUID g{};CLSIDFromString(s,&g);return g;}
inline const GUID cls=guid(className),profile=guid(profileName);
inline const GUID keyboard=guid(L"{34745C63-B2F0-4784-8B67-5E12C8701A31}");
inline const GUID original=guid(L"{86598FB9-66A2-463E-B9C2-AEB906D477AD}");
inline const GUID stock=guid(L"{607FDF85-FCC8-4DBD-A365-41296F980C9C}");
struct Handle{
    HANDLE v;
    explicit Handle(HANDLE value):v(value){}
    ~Handle(){if(v && v!=INVALID_HANDLE_VALUE)CloseHandle(v);}
    Handle(const Handle&)=delete;
};
inline bool missing(HKEY hive,PCWSTR sub,REGSAM bits=KEY_WOW64_64KEY){
    HKEY k=nullptr;LSTATUS e=RegOpenKeyExW(hive,sub,0,KEY_READ|bits,&k);
    if(k)RegCloseKey(k);
    return e==ERROR_FILE_NOT_FOUND||e==ERROR_PATH_NOT_FOUND;
}
inline bool clean(){
    const auto key=std::wstring(L"SOFTWARE\\Classes\\CLSID\\")+className;
    for(auto hive:{HKEY_LOCAL_MACHINE,HKEY_CURRENT_USER})
        for(auto bits:{KEY_WOW64_64KEY,KEY_WOW64_32KEY})
            if(!missing(hive,key.c_str(),bits)||!missing(hive,path,bits))return false;
    return true;
}
inline bool own(const TF_INPUTPROCESSORPROFILE& p){
    return p.dwProfileType==TF_PROFILETYPE_INPUTPROCESSOR && p.langid==lang &&
        p.clsid==cls && p.guidProfile==profile;
}
struct TSF{
    ITfInputProcessorProfiles* table{};
    ITfInputProcessorProfileMgr* mgr{};
    HMODULE mod{};
    HRESULT hr=E_FAIL;
    TSF(){
        mod=LoadLibraryExW(L"msctf.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!mod)return;
        auto create=reinterpret_cast<HRESULT(WINAPI*)(ITfInputProcessorProfiles**)>(
                GetProcAddress(mod,"TF_CreateInputProcessorProfiles"));
        if(!create)return;
        hr=create(&table);
        if(SUCCEEDED(hr)&&table)hr=table->QueryInterface(IID_PPV_ARGS(&mgr));
    }
    ~TSF(){
        if(mgr)mgr->Release();
        if(table)table->Release();
        if(mod)FreeLibrary(mod);
    }
    bool inspect(const char* stage,bool requireEnabled){
        TF_INPUTPROCESSORPROFILE p{},a{};
        HRESULT result=mgr->GetProfile(1,lang,cls,profile,nullptr,&p);
        HRESULT active=mgr->GetActiveProfile(keyboard,&a);
        IEnumTfInputProcessorProfiles* list=nullptr;
        int found=0;
        if(SUCCEEDED(mgr->EnumProfiles(lang,&list))&&list){
            TF_INPUTPROCESSORPROFILE entry{};ULONG n;
            while(list->Next(1,&entry,&n)==S_OK && n==1){
                if(entry.clsid==original && entry.guidProfile==stock)found|=1;
                if(own(entry))found|=2;
            }
            list->Release();
        }
        printf("%s get=%08lx enum=%d keyboard=%d enabled=%d selected=%d chinese=%d\n",stage,
            DWORD(result),found,int(p.catid==keyboard),int((p.dwFlags&2)!=0),
            int(active==S_OK&&own(a)),int(LOWORD(ULONG_PTR(GetKeyboardLayout(0)))==lang));
        fflush(stdout);
        return result==S_OK && own(p) && p.catid==keyboard && found==3 && (!requireEnabled || (p.dwFlags&2));
    }
    HRESULT add(bool onlyLocal){
        return mgr->RegisterProfile(cls,lang,profile,title,ULONG(wcslen(title)),L"",0,0,
                                    nullptr,0,onlyLocal?TRUE:FALSE,onlyLocal?local:0);
    }
};
inline BOOL setListed(bool add){
    auto h=LoadLibraryExW(L"input.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!h)return FALSE;
    auto fn=reinterpret_cast<BOOL(WINAPI*)(PCWSTR,DWORD)>(GetProcAddress(h,"InstallLayoutOrTip"));
    auto id=std::wstring(L"0x0804:")+className+profileName;
    const auto ok=fn && fn(id.c_str(),add?0:1); // ILOT_UNINSTALL, never a default option
    FreeLibrary(h);
    return ok;
}
inline void pump(unsigned ms){
    const auto end=GetTickCount64()+ms; MSG msg{};
    do{
        for(int i=0;i<32 && PeekMessageW(&msg,nullptr,0,0,PM_REMOVE);i++){
            TranslateMessage(&msg);DispatchMessageW(&msg);
        }
        Sleep(10);
    }while(GetTickCount64()<end);
}
}
