// Non-elevated trial window. Only our own registration-free TIP is resolved
// by this executable's manifest. The vendor workers stay in the AppContainer.
#include "switch_ids.hpp"
namespace swpad {
struct Session {
    Disposable scope;
    fs::path dir;
    Handle stop{CreateEventW(nullptr,TRUE,FALSE,nullptr)};
    Handle read,write,childRead,childWrite;
    Endpoint service,render,worker;
    std::thread a,b,c;
    std::atomic<DWORD> sc{STILL_ACTIVE},rc{STILL_ACTIVE},wc{STILL_ACTIVE};
    bool finished=false;
    void start(std::thread& t,Endpoint& e,std::atomic<DWORD>& result,const wchar_t* name){
        e.finish=stop.value;
        t=std::thread([this,&e,&result,name]{
            try{result=launch(scope,dir,name,false,INFINITE,&e);}catch(...){result=499;}
        });
    }
    void prepare(const fs::path& self){
        check(stop.value,"stop event");
        const auto src=self.parent_path()/L"WeLite-3.0.3.11-side2-local-trial/3.0.3.11";
        const auto root=scope.directory();
        for(auto f:{L"LocalState",L"RoamingState",L"LocalCache/Local",L"LocalCache/Roaming",L"AC/Temp"})
            fs::create_directories(root/f);
        fs::create_directories(root/L"AC/ProgramData/Tencent/WeLite");
        dir=root/L"AC"/L"Tencent/WeLite"/L"3.0.3.11";
        check(fs::create_directories(dir),"private application folder");
        for(const auto& item:fs::directory_iterator(src)){
            fs::copy(item.path(),dir/item.path().filename(),fs::copy_options::recursive);
        }
        fs::copy_file(self,dir/L"WeLiteProbe.exe");
        fs::copy(src.parent_path()/L"WeliteCore_3.0.3.11",dir.parent_path()/L"WeliteCore_3.0.3.11",fs::copy_options::recursive);
        std::wstring ini=L"[General]\r\nInstallDir="+dir.parent_path().wstring()+L"\r\nInstallPath="+dir.wstring()+L"\r\nVersion=3.0.3.11\r\n";
        std::ofstream cfg(dir/L"welite_config.ini",std::ios::binary);
        cfg.write("\xff\xfe",2);
        cfg.write(reinterpret_cast<const char*>(ini.data()),ini.size()*sizeof(wchar_t));
        cfg.close();
        check(launch(scope,dir,L"isolated")==0 && launch(scope,dir,L"paths-private")==0,"container checks");
        check(launch(scope,dir,L"tip-instance")==0,"tip discovery");
        SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
        check(CreatePipe(&childRead.value,&write.value,&sa,4096) &&
              CreatePipe(&read.value,&childWrite.value,&sa,4096) &&
              SetHandleInformation(read.value,HANDLE_FLAG_INHERIT,0) &&
              SetHandleInformation(write.value,HANDLE_FLAG_INHERIT,0),"private pipes");
        start(a,service,sc,L"welite_server.exe");
        Sleep(650);
        start(b,render,rc,L"welite_renderer.exe");
        Sleep(1750);
        check(service.pid&&render.pid&&sc==STILL_ACTIVE&&rc==STILL_ACTIVE,"offline workers");
        std::ofstream(dir/L"peers.txt")<<service.pid.load()<<" "<<render.pid.load()<<"\n";
        worker.request=childRead.value;
        worker.reply=childWrite.value;
        start(c,worker,wc,L"pad-worker");
        for(unsigned n=0;n<200 && !worker.pid && wc==STILL_ACTIVE;n++)Sleep(20);
        check(worker.pid!=0,"worker launch");
        CloseHandle(childRead.value);childRead.value=nullptr;
        CloseHandle(childWrite.value);childWrite.value=nullptr;
        Reply r{};
        check(exchange(1,{},r),"offline handshake");
    }
    bool exchange(UINT k,POINT pos,Reply& response){
        if(wc!=STILL_ACTIVE||sc!=STILL_ACTIVE||rc!=STILL_ACTIVE)return false;
        Request req{k,pos};DWORD n{};
        if(!WriteFile(write.value,&req,sizeof(req),&n,nullptr)||n!=sizeof(req))return false;
        auto until=GetTickCount64()+4000;
        while(GetTickCount64()<until){
            if(wc!=STILL_ACTIVE || !PeekNamedPipe(read.value,nullptr,0,nullptr,&n,nullptr))return false;
            if(n>=sizeof(response)){
                return ReadFile(read.value,&response,sizeof(response),&n,nullptr) && n==sizeof(response) &&
                    response.magic==marker && !response.code && !response.commit[95] && !response.pending[95];
            }
            Sleep(4);
        }
        return false;
    }
    bool close(){
        if(!finished){
            finished=true;
            if(write.value){CloseHandle(write.value);write.value=nullptr;}
            if(c.joinable()){
                for(int i=0;i<80&&wc==STILL_ACTIVE;i++)Sleep(10);
            }
            if(stop.value)SetEvent(stop.value);
            if(c.joinable())c.join();
            if(b.joinable())b.join();
            if(a.joinable())a.join();
            printf("pad workers service=%lu renderer=%lu client=%lu\n",sc.load(),rc.load(),wc.load());
        }
        return sc==0&&rc==0&&wc==0;
    }
    ~Session(){close();}
};
static HWND frame{},edit{},pending{},note{};
static Session* session=nullptr;
static unsigned events=0,commits=0;
static bool composing=false,failure=false;
// This fixture only accepts the current synthetic test key during its
// synchronous call. It never routes desktop keyboard messages.
static UINT expectedKey{};
static BOOL WINAPI filter(UINT vk,BOOL preview){
    if(!expectedKey || vk!=expectedKey)return FALSE;
    if(!session || failure || !supported(vk) || (!composing && !(vk>='A'&&vk<='Z')))return FALSE;
    if(preview)return TRUE;
    POINT pos{24,184};
    ClientToScreen(frame,&pos);
    Reply r{};
    if(!session->exchange(vk,pos,r)){
        failure=true;SetWindowTextW(note,L"输入服务连接中断，请关闭本窗口。");return FALSE;
    }
    ++events;
    composing=r.pending[0]!=0;
    SetWindowTextW(pending,r.pending);
    if(r.commit[0]){
        ++commits;
        SendMessageW(edit,EM_REPLACESEL,TRUE,LPARAM(r.commit));
    }
    return TRUE;
}
static LRESULT CALLBACK window(HWND h,UINT msg,WPARAM wp,LPARAM lp){
    if(msg==WM_SETFOCUS && edit){SetFocus(edit);return 0;}
    if(msg==WM_CLOSE){ShowWindow(h,SW_HIDE);return 0;}
    return DefWindowProcW(h,msg,wp,lp);
}
struct Pad {
    HFONT font{};
    swtest::TSF tsf;
    ITfThreadMgr* tm{};ITfKeystrokeMgr* km{};
    ITfMessagePump* pump{};
    ITfDocumentMgr* doc{};
    ITfContext* context{};
    bool on=false,localAdded=false,activated=false,sinkOnly=false;
    HKL prior=GetKeyboardLayout(0);
    HMODULE library{};
    using Attach=BOOL(WINAPI*)(HWND,decltype(&filter));
    using Current=ITfKeyEventSink*(WINAPI*)();
    Current current{};
    using Count=unsigned(WINAPI*)();
    Attach attach{};Count count{},visits{};
    void setup(const fs::path& home){
        auto app=GetModuleHandleW(nullptr);
        WNDCLASSW cls{};cls.hInstance=app;cls.lpszClassName=L"WeLite.Trial.Pad";
        cls.lpfnWndProc=window;cls.hbrBackground=HBRUSH(COLOR_WINDOW+1);cls.hCursor=LoadCursorW(nullptr,IDC_ARROW);
        check(RegisterClassW(&cls)!=0,"pad class");
        frame=CreateWindowExW(0,cls.lpszClassName,L"WeLite · Windows 输入法验证",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,
            CW_USEDEFAULT,CW_USEDEFAULT,680,355,nullptr,nullptr,app,nullptr);
        check(frame!=nullptr,"pad");
        font=CreateFontW(-19,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Microsoft YaHei UI");
        auto add=[&](PCWSTR name,PCWSTR label,DWORD style,int y,int h){
            HWND child=CreateWindowExW(0,name,label,WS_CHILD|WS_VISIBLE|style,20,y,625,h,frame,nullptr,app,nullptr);
            check(child!=nullptr,"control");
            SendMessageW(child,WM_SETFONT,WPARAM(font),0);return child;
        };
        note=add(L"STATIC",L"正在检查 Windows 输入法状态…",0,16,30);
        edit=add(L"EDIT",L"",WS_BORDER|ES_MULTILINE|ES_AUTOVSCROLL|WS_TABSTOP,55,80);
        pending=add(L"STATIC",L"",0,146,34);
        add(L"STATIC",L"自动试打 nihao 和 shi，仅限此窗口。无需输入任何个人信息。",0,267,36);
        check(tsf.mgr!=nullptr,"TSF");
        library=LoadLibraryExW((home/L"WeLiteTrialTip.dll").c_str(),nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        check(library!=nullptr,"pad text service");
        attach=reinterpret_cast<Attach>(GetProcAddress(library,"PadEditor"));
        count=reinterpret_cast<Count>(GetProcAddress(library,"PadActivations"));
        visits=reinterpret_cast<Count>(GetProcAddress(library,"PadVisits"));
        current=reinterpret_cast<Current>(GetProcAddress(library,"PadSink"));
        check(attach&&count&&visits&&current&&attach(edit,filter),"bind pad");
        auto make=reinterpret_cast<HRESULT(WINAPI*)(ITfThreadMgr**)>(GetProcAddress(tsf.mod,"TF_CreateThreadMgr"));
        check(make&&SUCCEEDED(make(&tm))&&tm,"thread manager");
        check(SUCCEEDED(tm->QueryInterface(IID_PPV_ARGS(&km))),"TSF input manager");
        check(SUCCEEDED(tm->QueryInterface(IID_PPV_ARGS(&pump))),"TSF message pump");
    }
    void show(){
        ShowWindow(frame,SW_SHOWNORMAL);
        SetForegroundWindow(frame);SetFocus(edit);
        UpdateWindow(frame);swtest::pump(240);
    }
    void chooseChinese(){
        if(LOWORD(ULONG_PTR(GetKeyboardLayout(0)))!=swtest::lang){
            HKL layouts[64]{};
            int n=GetKeyboardLayoutList(64,layouts);
            for(int i=0;i<n;++i)if(LOWORD(ULONG_PTR(layouts[i]))==swtest::lang){
                ActivateKeyboardLayout(layouts[i],0);break;
            }
        }
    }
    void activate(bool useSink,bool observe){
        sinkOnly=useSink;
        if(!observe)chooseChinese();
        if(!observe){
            check(swtest::clean() && tsf.add(true)==S_OK,"local trial profile");
            localAdded=true;
        }
        TfClientId cid{};
        on=SUCCEEDED(tm->Activate(&cid));
        check(on,"start TSF");
        show();
        TfEditCookie ec{};
        check(SUCCEEDED(tm->CreateDocumentMgr(&doc)) &&
              SUCCEEDED(doc->CreateContext(cid,0,nullptr,&context,&ec)) &&
              SUCCEEDED(doc->Push(context)) && SUCCEEDED(tm->SetFocus(doc)),"TSF document");
        tsf.inspect("pad-initial",false);
        if(!observe){
            auto hr=tsf.mgr->ActivateProfile(1,swtest::lang,swtest::cls,swtest::profile,nullptr,swtest::perProcess);
            activated=hr==S_OK;
            printf("pad profile hr=%08lx\n",DWORD(hr));
        }
        swtest::pump(350);
        tsf.inspect("pad-active",true);
    }
    bool selected(){
        TF_INPUTPROCESSORPROFILE p{};
        return tsf.mgr->GetActiveProfile(swtest::keyboard,&p)==S_OK && swtest::own(p)
            && p.catid==swtest::keyboard && (p.dwFlags&1);
    }
    bool ready(bool system){
        CLSID active{};
        bool ownTip=km->GetForeground(&active)==S_OK && active==swtest::cls;
        bool keyboard=selected();
        printf("pad service=%u sink=%d keyboard=%d focus=%d\n",count(),ownTip,keyboard,GetFocus()==edit);
        fflush(stdout);
        return count()==1 && ownTip && GetFocus()==edit && (!system||keyboard);
    }
    bool route(UINT k){
        BOOL test=FALSE,eat=FALSE;
        LPARAM data=1|(MapVirtualKeyW(k,MAPVK_VK_TO_VSC)<<16);
        if(sinkOnly){
            auto sink=current();
            if(!sink)return false;
            auto h=sink->OnTestKeyDown(context,k,data,&test);
            if(h==S_OK&&test)h=sink->OnKeyDown(context,k,data,&eat);
            sink->Release();
            return h==S_OK&&eat;
        }
        MSG msg{};
        BOOL got=FALSE;
        if(!PostMessageW(edit,WM_KEYDOWN,k,data) ||
           pump->PeekMessageW(&msg,edit,WM_KEYDOWN,WM_KEYDOWN,PM_REMOVE,&got)!=S_OK ||
           !got || msg.hwnd!=edit || msg.wParam!=k || msg.lParam!=data){
            printf("pad pump got=%d visits=%u\n",got,visits());
            return false;
        }
        auto h=km->TestKeyDown(msg.wParam,msg.lParam,&test);
        if(h==S_OK&&test)h=km->KeyDown(k,data,&eat);
        if(h!=S_OK||!eat){
            ITfDocumentMgr* d=nullptr;
            tm->GetFocus(&d);
            BOOL tf{};
            tm->IsThreadFocus(&tf);
            printf("pad route=%08lx test=%d eat=%d visits=%u doc=%d active=%d threadFocus=%d\n",DWORD(h),test,eat,visits(),doc==d,GetActiveWindow()==frame,tf);
            if(d)d->Release();
        }
        return h==S_OK&&eat;
    }
    bool focus(bool system){
        // The layout can change on WM_ACTIVATE even after the initial
        // profile activation. Always check after obtaining thread focus.
        SetWindowTextW(note,system?L"点击编辑框，按 Win + 空格选择「WeLite 临时试打」。":
                                   L"请点击编辑框激活窗口，随后自动试打。");
        auto end=GetTickCount64()+90000;
        bool different=!selected();
        while(GetTickCount64()<end && IsWindowVisible(frame)){
            swtest::pump(65);
            if(GetForegroundWindow()!=frame)continue;
            if(!system)break;
            if(!selected()){different=true;continue;}
            if(different && count()==1 && !(GetKeyState(VK_LWIN)&0x8000) &&
                !(GetKeyState(VK_RWIN)&0x8000) && !(GetKeyState(VK_SPACE)&0x8000))break;
        }
        if(GetTickCount64()>=end||!IsWindowVisible(frame)||GetForegroundWindow()!=frame){
            printf("pad foreground or selection timeout or closed\n");return false;
        }
        SetFocus(edit);
        swtest::pump(120);
        tsf.inspect("pad-refocus",true);
        // System test observes an external selection. Never select the test
        // service or change the language programmatically in this branch.
        if(!system){
            chooseChinese();
            swtest::pump(150);
            if(!count()){
                auto hr=tsf.mgr->ActivateProfile(1,swtest::lang,swtest::cls,swtest::profile,nullptr,swtest::perProcess);
                activated=activated||hr==S_OK;
                printf("pad refocus profile hr=%08lx\n",DWORD(hr));
                swtest::pump(250);
            }
        }
        if(FAILED(tm->SetFocus(doc)))return false;
        tsf.inspect("pad-focused",true);
        BOOL tf{};
        if(tm->IsThreadFocus(&tf)!=S_OK || !tf || !ready(system))return false;
        printf("pad foreground confirmed external_selection=%d\n",system);
        return true;
    }
    bool exercise(bool direct,bool system){
        bool throughManager=!direct&&!sinkOnly;
        if(throughManager && !focus(system))return false;
        SetWindowTextW(note,L"正在验证固定拼音、原生候选和编辑框读回…");
        printf("pad start foreground=%d focus=%d\n",GetForegroundWindow()==frame,GetFocus()==edit);
        for(char key:std::string("NIHAO SHI2")){
            if(GetFocus()!=edit||!IsWindowVisible(frame))return false;
            if(throughManager && (GetForegroundWindow()!=frame || (system && !selected())))return false;
            expectedKey=key;
            const auto ok=direct?filter(key,FALSE):route(key);
            expectedKey=0;
            if(!ok){printf("pad rejected events=%u failure=%d client=%lu\n",events,failure,session->wc.load());return false;}
            swtest::pump(25);
        }
        wchar_t value[24]{};
        bool valid=GetWindowTextW(edit,value,24)==3 && !wcscmp(value,L"你好时");
        printf("pad fixed sequence events=%u commits=%u readback=%d\n",events,commits,valid);
        swtest::pump(350);
        printf("pad sink visits=%u\n",visits());
        return valid && events==10 && commits==2 && (direct || visits()>=20) && (!system||selected());
    }
    ~Pad(){
        if(attach)attach(nullptr,nullptr);
        if(doc){tm->SetFocus(nullptr);doc->Pop(TF_POPF_ALL);}
        if(context)context->Release();
        if(doc)doc->Release();
        if(activated)tsf.mgr->DeactivateProfile(1,swtest::lang,swtest::cls,swtest::profile,nullptr,swtest::perProcess);
        if(localAdded)tsf.mgr->UnregisterProfile(swtest::cls,swtest::lang,swtest::profile,swtest::local);
        if(km)km->Release();
        if(pump)pump->Release();
        if(tm){if(on)tm->Deactivate();tm->Release();}
        if(frame)DestroyWindow(frame);
        if(font)DeleteObject(font);
        if(prior && prior!=GetKeyboardLayout(0))ActivateKeyboardLayout(prior,0);
        if(library)FreeLibrary(library);
    }
};
static int trial(const std::wstring& mode,fs::path self){
    bool direct=mode==L"--transport",sink=mode==L"--sink",local=mode==L"--focus";
    bool system=mode==L"--switch";
    if(!direct&&!sink&&!local&&!system)return 2;
    if(system){
        swtest::Handle enabled(OpenEventW(SYNCHRONIZE,FALSE,swtest::enabledName));
        if(!enabled.v||WaitForSingleObject(enabled.v,0)!=WAIT_OBJECT_0)return 9;
    }
    Session s;
    s.prepare(self);session=&s;
    const auto layout=GetKeyboardLayout(0);
    int result=1;
    {
        Pad pad;
        pad.setup(self.parent_path());
        if(direct)pad.show();else pad.activate(sink,system);
        if(!sink||pad.ready(false))result=pad.exercise(direct,system)?0:4;
        else result=5;
    }
    session=nullptr;
    auto stopped=s.close();
    printf("pad restored layout=%d\n",GetKeyboardLayout(0)==layout);
    if(GetKeyboardLayout(0)!=layout||(!system&&!swtest::clean()))return 8;
    return stopped?result:6;
}
}
int wmain(int argc,wchar_t**argv){
    try{
        if(argc==3&&!wcscmp(argv[1],L"--private")){
            if(wcscmp(argv[2],L"pad-worker") && wcscmp(argv[2],L"isolated") && wcscmp(argv[2],L"paths-private") && wcscmp(argv[2],L"tip-instance"))return 3;
            return int(check_inside(argv[2]));
        }
        if(argc!=2||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))return 2;
        wchar_t self[32768];check(GetModuleFileNameW(nullptr,self,32768)!=0,"host");
        ACTCTXW context{sizeof(context)};
        context.dwFlags=ACTCTX_FLAG_RESOURCE_NAME_VALID|ACTCTX_FLAG_HMODULE_VALID;
        context.hModule=GetModuleHandleW(nullptr);context.lpSource=self;
        context.lpResourceName=MAKEINTRESOURCEW(2);
        auto handle=CreateActCtxW(&context);
        ULONG_PTR cookie{};
        check(handle!=INVALID_HANDLE_VALUE && ActivateActCtx(handle,&cookie),"text service manifest");
        check(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)),"COM");
        auto result=swpad::trial(argv[1],self);
        CoUninitialize();DeactivateActCtx(0,cookie);ReleaseActCtx(handle);return result;
    }catch(const std::exception& e){fprintf(stderr,"Trial: %s\n",e.what());return 7;}
}
