// Local-process TSF profile check. Default input method and per-user settings stay untouched.
static DWORD localProfile(){
    auto module=LoadLibraryExW(L"msctf.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!module)return 320;
    auto create=reinterpret_cast<HRESULT(WINAPI*)(ITfInputProcessorProfiles**)>(
        GetProcAddress(module,"TF_CreateInputProcessorProfiles"));
    if(!create || FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return 321;
    const auto manifest=(fs::current_path()/L"Pair64.manifest").wstring();
    ACTCTXW context{};context.cbSize=sizeof(context);context.lpSource=manifest.c_str();
    HANDLE handle=CreateActCtxW(&context);
    ULONG_PTR cookie=0;
    if(handle==INVALID_HANDLE_VALUE||!ActivateActCtx(handle,&cookie))return 322;
    ITfInputProcessorProfiles* table=nullptr;
    HRESULT hr=create(&table);
    if(FAILED(hr) || !table)return FAILED(hr)?DWORD(hr):323;
    ITfInputProcessorProfileMgr* mgr=nullptr;
    hr=table->QueryInterface(__uuidof(ITfInputProcessorProfileMgr),reinterpret_cast<void**>(&mgr));
    if(FAILED(hr)||!mgr)return FAILED(hr)?DWORD(hr):324;
    GUID cls{},guid{},keyboard{},stock{},original{};
    CLSIDFromString(L"{445c3c7a-fd1f-51df-9935-55872fa0fba0}",&cls);
    CLSIDFromString(L"{ebe9b42b-1356-5cb4-8700-5e75e8f80ca4}",&guid);
    CLSIDFromString(L"{34745c63-b2f0-4784-8b67-5e12c8701a31}",&keyboard);
    CLSIDFromString(L"{86598fb9-66a2-463e-b9c2-aeb906d477ad}",&stock);
    CLSIDFromString(L"{607fdf85-fcc8-4dbd-a365-41296f980c9c}",&original);
    constexpr LANGID lang=0x804;
    constexpr DWORD localProcess=4,forProcess=0x10000000;
    auto mask=[&]()->int{
        IEnumTfInputProcessorProfiles* list=nullptr;
        if(FAILED(mgr->EnumProfiles(lang,&list))||!list)return -1;
        int found=0;
        TF_INPUTPROCESSORPROFILE entry{};
        ULONG count=0;
        while(list->Next(1,&entry,&count)==S_OK && count==1){
            if(entry.clsid==stock && entry.guidProfile==original)found|=1;
            if(entry.clsid==cls && entry.guidProfile==guid)found|=2;
        }
        list->Release();
        return found;
    };
    const wchar_t label[]=L"WeLite local validation";
    auto icon=(fs::current_path()/L"welite_tip_x64.dll").wstring();
    int before=mask();
    if(before<0 || before&2)return 325;
    std::ofstream out("profiles.txt",std::ios::trunc);
    // Select only an already loaded Chinese layout on this hidden worker thread.
    // No KLF_REORDER, KLF_SETFORPROCESS or persistent user setting.
    const HKL priorLayout=GetKeyboardLayout(0);
    auto selectLanguage=[&](){
        if(LOWORD(ULONG_PTR(GetKeyboardLayout(0)))==lang)return;
        HKL available[64]{};
        const int count=GetKeyboardLayoutList(64,available);
        out<<14<<" "<<count<<std::endl;
        for(int i=0;i<count;i++)if(LOWORD(ULONG_PTR(available[i]))==lang){
            SetLastError(0);
            auto prev=ActivateKeyboardLayout(available[i],0);
            auto error=GetLastError();
            out<<15<<" "<<int(prev!=nullptr)<<" "<<error<<" "<<int(GetKeyboardLayout(0)==available[i])<<std::endl;
            break;
        }
    };
    auto makeThread=reinterpret_cast<HRESULT(WINAPI*)(ITfThreadMgr**)>(
        GetProcAddress(module,"TF_CreateThreadMgr"));
    ITfThreadMgr* thread=nullptr;
    ITfThreadMgrEx* manager=nullptr;
    TfClientId id=0;
    HRESULT started=makeThread?makeThread(&thread):E_NOTIMPL;
    if(SUCCEEDED(started) && thread){
        started=thread->QueryInterface(__uuidof(ITfThreadMgrEx),reinterpret_cast<void**>(&manager));
        if(SUCCEEDED(started) && manager)
            started=manager->ActivateEx(&id,TF_TMAE_NOACTIVATETIP|TF_TMAE_NOACTIVATEKEYBOARDLAYOUT);
    }
    selectLanguage();
    LANGID activeLang=0;
    table->GetCurrentLanguage(&activeLang);
    out<<10<<" "<<DWORD(started)<<" "<<int(activeLang==lang)<<" "<<int(LOWORD(ULONG_PTR(GetKeyboardLayout(0)))==lang)<<std::endl;
    GUID api{},category{};
    CLSIDFromString(L"{A4B544A1-438D-4B41-9325-869523E2D6C7}",&api);
    ITfCategoryMgr* cats=nullptr;
    auto query=CoCreateInstance(api,nullptr,CLSCTX_INPROC_SERVER,__uuidof(ITfCategoryMgr),reinterpret_cast<void**>(&cats));
    if(SUCCEEDED(query)&&cats){
        const GUID* categories[]={&keyboard};
        query=cats->FindClosestCategory(cls,&category,categories,1);
        cats->Release();
    }
    out<<12<<" "<<DWORD(query)<<" "<<int(category==keyboard)<<std::endl;
    hr=mgr->RegisterProfile(cls,lang,guid,label,UINT(wcslen(label)),icon.c_str(),UINT(icon.size()),0,nullptr,0,TRUE,localProcess);
    out<<before<<" "<<DWORD(hr)<<std::endl;
    int during=mask();
    TF_INPUTPROCESSORPROFILE p{};
    HRESULT hrGet=mgr->GetProfile(1,lang,cls,guid,nullptr,&p);
    out<<during<<" "<<DWORD(hrGet)<<" "<<p.dwFlags<<" "<<int(p.catid==keyboard)<<" "<<int(p.catid==GUID_NULL)<<std::endl;
    HRESULT activate=S_FALSE,active=S_FALSE,revert=S_FALSE,cleanup=S_FALSE;
    bool matched=false;
    if(hr==S_OK){
        if(hrGet==S_OK && p.clsid==cls && p.guidProfile==guid){
            activate=mgr->ActivateProfile(1,lang,cls,guid,nullptr,forProcess);
            MSG msg;
            for(unsigned n=0;n<10;++n){
                for(int j=0;j<20 && PeekMessageW(&msg,nullptr,0,0,PM_REMOVE);++j)DispatchMessageW(&msg);
                Sleep(30);
            }
            LANGID actual=0;
            GUID profile{};
            auto read=table->GetActiveLanguageProfile(cls,&actual,&profile);
            out<<11<<" "<<DWORD(read)<<" "<<int(actual==lang && profile==guid)<<std::endl;
            TF_INPUTPROCESSORPROFILE status{};
            HRESULT selected=mgr->GetProfile(1,lang,cls,guid,nullptr,&status);
            out<<DWORD(selected)<<" "<<status.dwFlags<<" "<<int(status.catid==keyboard)<<std::endl;
            active=mgr->GetActiveProfile(keyboard,&p);
            matched=active==S_OK && p.clsid==cls && p.guidProfile==guid;
            if(activate==S_OK)revert=mgr->DeactivateProfile(1,lang,cls,guid,nullptr,forProcess);
        }
        cleanup=mgr->UnregisterProfile(cls,lang,guid,localProcess);
    }
    const int after=mask();
    out<<DWORD(activate)<<" "<<DWORD(active)<<" "<<matched<<" "<<DWORD(revert)<<" "<<DWORD(cleanup)<<" "<<after<<std::endl;
    if(manager){
        if(SUCCEEDED(started))manager->Deactivate();
        manager->Release();
    }
    if(thread)thread->Release();
    if(priorLayout && GetKeyboardLayout(0)!=priorLayout)ActivateKeyboardLayout(priorLayout,0);
    out<<13<<" "<<int(GetKeyboardLayout(0)==priorLayout)<<std::endl;
    mgr->Release();table->Release();
    DeactivateActCtx(0,cookie);ReleaseActCtx(handle);
    CoUninitialize();FreeLibrary(module);
    return hr==S_OK && cleanup==S_OK && during==3 && after==before && matched?0:326;
}
