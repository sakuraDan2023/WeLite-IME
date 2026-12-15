// Optional desktop check. This program has no keyboard, renderer or account
// access. It only compares fixed test candidates returned to its own session.
#define _WIN32_WINNT 0x0a00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <filesystem>
#include <cstdio>
#include <string>
#include <vector>
#include <stdexcept>
namespace fs=std::filesystem;
struct Handle {
    HANDLE value{};
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
#define WELITE_DESKTOP_SAMPLES
#include "local_link.hpp"
using namespace private_link;

static fs::path directory(REFKNOWNFOLDERID id){
    wchar_t* name=nullptr;
    if(FAILED(SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&name)))
        throw std::runtime_error("folder");
    fs::path out(name);
    CoTaskMemFree(name);
    return out;
}

static bool exactServer(HANDLE process){
    wchar_t path[32768];
    DWORD size=32768;
    if(!QueryFullProcessImageNameW(process,0,path,&size))return false;
    auto installed=directory(FOLDERID_ProgramFilesX64)/L"WeLite/3.0.3.11/welite_server.exe";
    return !_wcsicmp(installed.make_preferred().c_str(),path);
}

struct SampleSession {
    Channel service{false};
    bool opened=false;
    ~SampleSession(){
        if(opened)try{service.send(DestroySession);}catch(...){}
    }
    bool page(View expected,DWORD timeout,bool required,unsigned& rank){
        bool updated=false;
        auto until=GetTickCount64()+timeout;
        for(unsigned n=0;n<48 && GetTickCount64()<until;++n){
            Bytes frame;
            if(!service.receive(frame,updated?25:timeout))break;
            Fields response(frame);
            if(response.get(1)!=1)return false;
            Fields body(response.part(2));
            if(body.get(1)!=GetCurrentProcessId())continue;
            for(auto& row:body.rows)if(row.id==2){
                Fields detail(row.value);
                if(detail.get(1)==1 && !detail.part(4).empty())return false;
                if(detail.get(1)!=2)continue;
                Fields list(detail.part(2));
                unsigned index=0;
                for(auto& candidate:list.rows)if(candidate.id==1){
                    ++index;
                    if(!expected.empty() && Fields(candidate.value).part(1)==expected)
                        rank=index;
                }
                updated|=index>0;
            }
        }
        return !required || updated;
    }
    bool compare(const fs::path& data,DWORD pid,View spelling,View sample,unsigned& rank){
        if(!service.connect(data,pid))return false;
        opened=service.send(CreateSession);
        if(!opened || !page({},350,false,rank))return false;
        for(size_t i=0;i<spelling.size();++i){
            if(!service.send(SendKey,str(2,num(1,unsigned(spelling[i])))))return false;
            if(!page(i+1==spelling.size()?sample:View{},650,true,rank))return false;
        }
        return page(sample,650,false,rank);
    }
};

int wmain(int argc,wchar_t**){
    if(argc!=1 || !SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 1;
    try{
        HWND candidate=FindWindowW(L"WeLite.NativeCandidate.Direct2D.v2",nullptr);
        if(candidate && IsWindowVisible(candidate))return 2;
        DWORD pid=0;
        HWND owner=FindWindowW(L"welite.server.window",nullptr);
        if(!owner || !GetWindowThreadProcessId(owner,&pid))return 3;
        Handle process{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid)};
        if(!process.value || !exactServer(process.value))return 4;
        auto data=directory(FOLDERID_LocalAppDataLow)/L"Tencent/WeLite";
        if(fs::canonical(data)!=data)return 5;
        unsigned rank=0;
        SampleSession session;
        if(!session.compare(data,pid,"lanzhuxinghe",u8"岚竹星禾",rank))return 6;
        if(WaitForSingleObject(process.value,0)!=WAIT_TIMEOUT)return 7;
        printf("desktop sample exact match=%d rank=%u\n",rank!=0,rank);
        return rank?0:8;
    }catch(...){return 9;}
}
