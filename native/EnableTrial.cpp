#define WIN32_LEAN_AND_MEAN
#include "switch_ids.hpp"
using namespace swtest;
static int enable(){
    Handle enabled(OpenEventW(SYNCHRONIZE,FALSE,enabledName)),
           ready(OpenEventW(SYNCHRONIZE,FALSE,readyName)),
           bound(OpenEventW(SYNCHRONIZE,FALSE,L"Local\\WeLite.Switch.445C3C7A.Bound"));
    for(auto h:{enabled.v,ready.v,bound.v})if(!h||WaitForSingleObject(h,0)!=WAIT_OBJECT_0)return 1;
    TSF tsf;
    if(!tsf.mgr||!tsf.inspect("before-user-enable",false))return 2;
    auto hr=tsf.table->EnableLanguageProfile(cls,lang,profile,TRUE);
    printf("EnableLanguageProfile hr=%08lx\n",DWORD(hr));
    pump(550);
    tsf.inspect("after-user-enable",true);
    if(hr==S_OK&&LOWORD(ULONG_PTR(GetKeyboardLayout(0)))==lang){
        auto rc=tsf.mgr->ActivateProfile(1,lang,cls,profile,nullptr,perProcess);
        pump(200);
        printf("process-only activation hr=%08lx\n",DWORD(rc));
        tsf.inspect("active",true);
        if(rc==S_OK)tsf.mgr->DeactivateProfile(1,lang,cls,profile,nullptr,perProcess);
    }
    return hr==S_OK?0:3;
}
int main(){
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 4;
    int status=enable();
    CoUninitialize();return status;
}
