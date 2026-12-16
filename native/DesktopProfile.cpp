// Metadata operations for the WeLite Windows Installer package.
// COM paths and runtime files belong to MSI. No vendor DLL is registered
// using DllRegisterServer. Never set the user's default input method.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include "switch_ids.hpp"
#include <shlobj.h>
#include <vector>
#include <cstring>

namespace desktop {
using namespace swtest;
constexpr wchar_t label[]=L"WeLite 精简版";
constexpr wchar_t vendor[]=L"SOFTWARE\\Tencent\\WeLite";
constexpr wchar_t release[]=L"3.0.3.11";
constexpr wchar_t marker[]=L"IndependentDesktopIME-v1";
constexpr const wchar_t* categories[]={
    L"{046B8C80-1647-40F7-9B21-B93B81AABC1B}",
    L"{364215D9-75BC-11D7-A6EF-00065B84435C}",
    L"{CCF05DD7-4A87-11D7-A6E2-00065B84435C}",
    L"{49D2F9CF-1F5E-11D7-A6D3-00065B84435C}",
    L"{34745C63-B2F0-4784-8B67-5E12C8701A31}",
    L"{13A016DF-560B-46CD-947A-4C3AF1E0E35D}",
    L"{25504FB4-7BAB-4BC1-9C69-CF81890F0EF5}"
};
std::wstring home(){
    PWSTR s=nullptr;
    if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64,0,nullptr,&s)))return {};
    std::wstring dir=s;CoTaskMemFree(s);
    return dir+L"\\WeLite";
}
std::wstring read(const std::wstring& key,PCWSTR value,REGSAM bits){
    HKEY k{};
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,key.c_str(),0,KEY_QUERY_VALUE|bits,&k))return {};
    wchar_t text[1024]{};DWORD len=sizeof(text);
    auto result=RegGetValueW(k,nullptr,value,RRF_RT_REG_SZ,nullptr,text,&len);
    RegCloseKey(k);
    return result?std::wstring():std::wstring(text);
}
std::wstring comKey(){
    return std::wstring(L"SOFTWARE\\Classes\\CLSID\\")+className;
}
bool belongs(const std::wstring& dir){
    if(dir.empty())return false;
    for(REGSAM bits:{KEY_WOW64_64KEY,KEY_WOW64_32KEY}){
        auto icon=dir+L"\\"+release+(bits==KEY_WOW64_64KEY?L"\\welite_tip_x64.dll":L"\\welite_tip_x86.dll");
        if(read(vendor,L"DesktopPackage",bits)!=marker ||
           _wcsicmp(read(vendor,L"InstallDir",bits).c_str(),dir.c_str())||
           _wcsicmp(read(comKey()+L"\\InprocServer32",nullptr,bits).c_str(),icon.c_str()))return false;
    }
    return true;
}
bool elevated(){
    HANDLE token=nullptr;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return true;
    TOKEN_ELEVATION elevation{};
    DWORD n=0;
    bool ok=GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&n)!=FALSE;
    CloseHandle(token);
    return !ok||elevation.TokenIsElevated;
}
// Windows keeps per-user enable flags after the machine profile goes away.
// Only the matching profile's Enable DWORD (and empty parent keys) may
// survive. Never treat an existing COM class or a machine TIP as disposable.
bool oldPreference(REGSAM bits){
    std::wstring key=path;
    for(auto next:{L"LanguageProfile", L"0x00000804", profileName, L""}){
        HKEY k=nullptr;
        auto rc=RegOpenKeyExW(HKEY_CURRENT_USER,key.c_str(),0,KEY_READ|bits,&k);
        if(rc==ERROR_FILE_NOT_FOUND||rc==ERROR_PATH_NOT_FOUND)return true;
        if(rc!=ERROR_SUCCESS)return false;
        DWORD children=0,values=0;
        bool ok=RegQueryInfoKeyW(k,nullptr,nullptr,nullptr,&children,nullptr,nullptr,
                                &values,nullptr,nullptr,nullptr,nullptr)==ERROR_SUCCESS;
        if(ok && *next){
            wchar_t name[64]{};DWORD len=64;
            ok=values==0 && (children==0 || (children==1 &&
               RegEnumKeyExW(k,0,name,&len,nullptr,nullptr,nullptr,nullptr)==ERROR_SUCCESS &&
               !_wcsicmp(name,next)));
        }else if(ok){
            DWORD value=0,len=sizeof(value);
            ok=children==0 && (values==0 || (values==1 &&
               RegGetValueW(k,nullptr,L"Enable",RRF_RT_REG_DWORD,nullptr,&value,&len)==ERROR_SUCCESS &&
               value<=1));
        }
        RegCloseKey(k);
        if(!ok||children==0)return ok;
        key+=L"\\";
        key+=next;
    }
    return false;
}
int preflight(){
    if(home().empty())return 10;
    for(REGSAM bits:{KEY_WOW64_64KEY,KEY_WOW64_32KEY}){
        const int arch=bits==KEY_WOW64_64KEY?60:70;
        if(!missing(HKEY_LOCAL_MACHINE,comKey().c_str(),bits))return arch+1;
        if(!missing(HKEY_CURRENT_USER,comKey().c_str(),bits))return arch+2;
        if(!missing(HKEY_LOCAL_MACHINE,path,bits))return arch+3;
        if(!oldPreference(bits))return arch+4;
        for(HKEY hive:{HKEY_LOCAL_MACHINE,HKEY_CURRENT_USER})
            if(!missing(hive,vendor,bits))return 12;
    }
    if(GetFileAttributesW(home().c_str())!=INVALID_FILE_ATTRIBUTES)return 13;
    return GetLastError()==ERROR_FILE_NOT_FOUND||GetLastError()==ERROR_PATH_NOT_FOUND?0:14;
}
int machine(TSF& tsf,bool add){
    auto dir=home();
    if(!elevated() || !belongs(dir))return 20;
    auto icon=dir+L"\\"+release+L"\\welite_tip_x64.dll";
    ITfCategoryMgr* cat=nullptr;
    if(FAILED(CoCreateInstance(guid(L"{A4B544A1-438D-4B41-9325-869523E2D6C7}"),nullptr,
        CLSCTX_INPROC_SERVER,IID_PPV_ARGS(&cat))))return 21;
    int result=0;
    if(add){
        // Metadata mirrors the seven categories of the two WeLite TIPs,
        // whose executable sections remain identical to their stock versions.
        if(GetFileAttributesW(icon.c_str())==INVALID_FILE_ATTRIBUTES)result=22;
        if(!result && FAILED(tsf.table->Register(cls)))result=23;
        if(!result && FAILED(tsf.table->AddLanguageProfile(cls,lang,profile,label,
                ULONG(wcslen(label)),icon.c_str(),ULONG(icon.size()),0)))result=24;
        if(!result)for(auto value:categories){
            if(FAILED(cat->RegisterCategory(cls,guid(value),cls))){result=25;break;}
        }
        if(!result && FAILED(tsf.table->EnableLanguageProfileByDefault(cls,lang,profile,TRUE)))result=26;
    }else{
        for(auto value:categories)cat->UnregisterCategory(cls,guid(value),cls);
        tsf.table->RemoveLanguageProfile(cls,lang,profile);
        tsf.table->Unregister(cls);
        if(!missing(HKEY_LOCAL_MACHINE,path))result=27;
    }
    cat->Release();
    return result;
}
int user(TSF& tsf,bool add){
    if(elevated()||!belongs(home()))return 30;
    if(!setListed(add))return 31;
    if(add){
        pump(450);
        auto hr=tsf.table->EnableLanguageProfile(cls,lang,profile,TRUE);
        if(FAILED(hr))return 32;
    }
    pump(200);
    return 0;
}
int inspect(TSF& tsf){
    TF_INPUTPROCESSORPROFILE p{};
    auto hr=tsf.mgr->GetProfile(1,lang,cls,profile,nullptr,&p);
    auto present=hr==S_OK&&own(p);
    printf("installed=%d metadata=%d keyboard=%d enabled=%d capability=%08lx\n",
        belongs(home()),present,p.catid==keyboard,!!(p.dwFlags&2),p.dwCaps);
    tsf.inspect("coexistence",false);
    return present && p.catid==keyboard && (p.dwFlags&2) && belongs(home())?0:41;
}
int run(PCWSTR option){
    if(!wcscmp(option,L"--preflight"))return preflight();
    TSF tsf;
    if(!tsf.mgr)return 2;
    if(!wcscmp(option,L"--register"))return machine(tsf,true);
    if(!wcscmp(option,L"--unregister"))return machine(tsf,false);
    if(!wcscmp(option,L"--enable"))return user(tsf,true);
    if(!wcscmp(option,L"--disable"))return user(tsf,false);
    if(!wcscmp(option,L"--check"))return inspect(tsf);
    return 3;
}
}
int wmain(int argc,wchar_t**argv){
    if(argc!=2||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 1;
    if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 4;
    int r=desktop::run(argv[1]);
    CoUninitialize();return r;
}
