// Temporary metadata only. No COM server path, user profile, machine-wide
// default, scheduled task or DLL registration. Always reverse our own association.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <msctf.h>
#include <cstdio>
#include <string>
namespace {
constexpr wchar_t keyName[]=L"SOFTWARE\\Microsoft\\CTF\\TIP\\{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}";
constexpr wchar_t category[]=L"{34745C63-B2F0-4784-8B67-5E12C8701A31}";
constexpr wchar_t item[]=L"{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}";
bool absent(){
    HKEY key=nullptr;
    auto rc=RegOpenKeyExW(HKEY_LOCAL_MACHINE,keyName,0,KEY_READ|KEY_WOW64_64KEY,&key);
    if(key)RegCloseKey(key);
    return rc==ERROR_FILE_NOT_FOUND || rc==ERROR_PATH_NOT_FOUND;
}
void removeEmpty(const std::wstring& name){
    HKEY key=nullptr;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,name.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&key)!=ERROR_SUCCESS)return;
    DWORD children=0,values=0;
    auto status=RegQueryInfoKeyW(key,nullptr,nullptr,nullptr,&children,nullptr,nullptr,&values,nullptr,nullptr,nullptr,nullptr);
    RegCloseKey(key);
    if(status==ERROR_SUCCESS && !children && !values)
        RegDeleteKeyExW(HKEY_LOCAL_MACHINE,name.c_str(),KEY_WOW64_64KEY,0);
}
void trimEmptyPaths(){
    auto root=std::wstring(keyName)+L"\\Category";
    for(bool reverse:{false,true}){
        auto branch=root+(reverse?L"\\Item":L"\\Category");
        auto owner=branch+L"\\"+(reverse?item:category);
        removeEmpty(owner+L"\\"+(reverse?category:item));
        removeEmpty(owner);
        removeEmpty(branch);
    }
    removeEmpty(root);
    removeEmpty(keyName);
}
}
int wmain(int argc,wchar_t**argv){
    if(argc!=2)return 2;
    const bool undo=!wcscmp(argv[1],L"--undo");
    if(!undo && wcscmp(argv[1],L"--test"))return 2;
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 3;
    if(!undo && !absent())return 4;
    if(undo && absent())return 0;
    HANDLE done=undo?nullptr:OpenEventW(SYNCHRONIZE,FALSE,L"Local\\WeLite.TempCategory.445c3c7a.Exit");
    if(!undo && !done)return 5;
    GUID cls{},cat{},api{};
    CLSIDFromString(item,&cls);CLSIDFromString(category,&cat);
    CLSIDFromString(L"{A4B544A1-438D-4B41-9325-869523E2D6C7}",&api);
    if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 6;
    ITfCategoryMgr* m=nullptr;
    HRESULT hr=CoCreateInstance(api,nullptr,CLSCTX_INPROC_SERVER,__uuidof(ITfCategoryMgr),reinterpret_cast<void**>(&m));
    if(FAILED(hr)||!m)return 7;
    bool added=false;
    if(!undo){
        hr=m->RegisterCategory(cls,cat,cls);
        added=hr==S_OK;
        if(added)WaitForSingleObject(done,45000);
        CloseHandle(done);
    }
    if(added||undo)hr=m->UnregisterCategory(cls,cat,cls);
    m->Release();
    CoUninitialize();
    if(added||undo)trimEmptyPaths();
    if(!absent())return 8;
    if(FAILED(hr))return int(hr);
    return added||undo?0:9;
}
