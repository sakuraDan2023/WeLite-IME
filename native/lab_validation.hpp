// Read-only TSF enumeration on the host. All vendor code stays in the test jobs.
static void profiles(){
    auto module=LoadLibraryExW(L"msctf.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    check(module!=nullptr,"msctf");
    auto create=reinterpret_cast<HRESULT(WINAPI*)(ITfInputProcessorProfiles**)>(
        GetProcAddress(module,"TF_CreateInputProcessorProfiles"));
    check(create!=nullptr,"profiles export");
    check(SUCCEEDED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)),"COM");
    ITfInputProcessorProfiles* table=nullptr;
    check(SUCCEEDED(create(&table))&&table,"TSF table");
    IEnumTfLanguageProfiles* items=nullptr;
    check(SUCCEEDED(table->EnumLanguageProfiles(0x804,&items))&&items,"language profiles");
    const wchar_t* classes[]={L"{86598fb9-66a2-463e-b9c2-aeb906d477ad}",L"{445c3c7a-fd1f-51df-9935-55872fa0fba0}"};
    const wchar_t* profiles[]={L"{607fdf85-fcc8-4dbd-a365-41296f980c9c}",L"{ebe9b42b-1356-5cb4-8700-5e75e8f80ca4}"};
    unsigned present=0,enabled=0;
    TF_LANGUAGEPROFILE p{};
    ULONG n=0;
    HRESULT hr;
    while((hr=items->Next(1,&p,&n))==S_OK && n==1){
        for(int i=0;i<2;++i){
            GUID c{},g{};
            CLSIDFromString(classes[i],&c);CLSIDFromString(profiles[i],&g);
            if(p.clsid==c && p.guidProfile==g){
                present|=1u<<i;
                BOOL yes=FALSE;
                if(SUCCEEDED(table->IsEnabledLanguageProfile(c,0x804,g,&yes)) && yes)enabled|=1u<<i;
            }
        }
    }
    items->Release();table->Release();CoUninitialize();FreeLibrary(module);
    check(SUCCEEDED(hr),"TSF enumeration");
    printf("profiles registered=%u enabled=%u\n",present,enabled);
}
static fs::path prepareLab(Disposable& scope,const fs::path& home,bool pair,bool settings=false){
    const auto src=home/(settings?L"WeLite-3.0.3.11-side2-local-trial-config/3.0.3.11":
                                   L"WeLite-3.0.3.11-side2-local-trial/3.0.3.11");
    const auto root=scope.directory(),dir=root/L"AC/Tencent/WeLite/3.0.3.11";
    for(auto leaf:{L"LocalState",L"RoamingState",L"LocalCache/Local",L"LocalCache/Roaming",L"AC/Temp"})
        fs::create_directories(root/leaf);
    check(fs::create_directories(dir),"new lab directory");
    if(settings){
        for(const auto& item:fs::directory_iterator(src))
            fs::copy(item.path(),dir/item.path().filename(),fs::copy_options::recursive);
        std::wstring ini=L"[General]\r\nInstallDir="+dir.parent_path().wstring()+L"\r\nInstallPath="+dir.wstring()+L"\r\nVersion=3.0.3.11\r\n";
        std::ofstream cfg(dir/L"welite_config.ini",std::ios::binary);
        cfg.write("\xff\xfe",2);
        cfg.write(reinterpret_cast<const char*>(ini.data()),ini.size()*sizeof(wchar_t));
    }else if(pair){
        fs::copy(src.parent_path()/L"WeliteCore_3.0.3.11",dir.parent_path()/L"WeliteCore_3.0.3.11",
                 fs::copy_options::recursive);
        for(auto bits:{32,64}){
            const auto stub=std::string("Pair")+std::to_string(bits);
            const auto arch=bits==32?"x86":"amd64";
            const auto suffix=bits==32?"_tip_x86.dll":"_tip_x64.dll";
            const auto original=std::string("wetype")+suffix;
            const auto slim=std::string("welite")+suffix;
            fs::copy_file(src/slim,dir/slim);
            fs::copy_file(home/L"slim-source/3.0.3.11"/original,dir/original);
            fs::copy_file(home/(stub+".exe"),dir/(stub+".exe"));
            std::ofstream out(dir/(stub+".manifest"),std::ios::binary);
            out<<R"xml(<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<assemblyIdentity type="win32" name="WeLite.Validation.Pair" version="1.0.0.0" processorArchitecture=")xml"
                <<arch<<"\"/>\n"
                <<"<file name=\""<<original<<"\"><comClass clsid=\"{86598FB9-66A2-463E-B9C2-AEB906D477AD}\" threadingModel=\"Apartment\"/></file>\n"
                <<"<file name=\""<<slim<<"\"><comClass clsid=\"{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}\" threadingModel=\"Apartment\"/></file>\n"
                <<"</assembly>\n";
        }
    }else{
        fs::copy(src/L"BuildIn",dir/L"BuildIn",fs::copy_options::recursive);
        for(auto& f:fs::directory_iterator(src)){
            if(f.is_regular_file() && f.path().extension()==L".dll")fs::copy_file(f.path(),dir/f.path().filename());
        }
    }
    fs::copy_file(home/L"WeLiteValidation.exe",dir/L"WeLiteProbe.exe");
    check(launch(scope,dir,L"isolated")==0 && launch(scope,dir,L"paths-private")==0,"container checks");
    if(settings){
        const auto status=launch(scope,dir,L"private-config");
        if(status)throw std::runtime_error("private version file "+std::to_string(status));
    }
    return dir;
}
static int checkPairs(const fs::path& home){
    profiles();
    int errors=0;
    {
        Disposable scope;
        auto dir=prepareLab(scope,home,true);
        for(auto test:{L"pair32",L"pair32-reverse",L"pair64",L"pair64-reverse"}){
            auto code=launch(scope,dir,test);
            printf("com %ls %08lx\n",test,code);
            if(code)++errors;
        }
    }
    profiles();
    return errors?1:0;
}
static void handoff(const fs::path& origin,const fs::path& target){
    auto src=origin/L"outgoing.bin",dst=target/L"incoming.bin";
    check(fs::is_regular_file(src) && !fs::is_symlink(src) && fs::hard_link_count(src)==1 &&
          fs::canonical(src)==src && fs::canonical(target)==target && !fs::exists(dst),"transfer paths");
    auto n=fs::file_size(src);
    check(n>0 && n<=16777216,"fixture size");
    fs::copy_file(src,dst);
    printf("temporary handoff bytes=%llu\n",(unsigned long long)n);
}
static int checkTransfers(const fs::path& home){
    Disposable left,right;
    const auto a=prepareLab(left,home,false),b=prepareLab(right,home,false);
    check(!fs::equivalent(a,b),"separate roots");
    auto step=[](Disposable& box,const fs::path& dir,const wchar_t* label){
        std::ofstream(dir/L"numeric.txt",std::ios::trunc).close();
        std::ofstream(dir/L"phase.txt",std::ios::trunc)<<0;
        DWORD code=launch(box,dir,label);
        int phase=0;
        std::ifstream(dir/L"phase.txt")>>phase;
        printf("transfer %ls phase=%d status=%08lx\n",label,phase,code);
        std::ifstream data(dir/L"numeric.txt");
        int kind=0,x=0,y=0;
        while(data>>kind>>x>>y)printf("metrics %ls %d %d %d\n",label,kind,x,y);
        fflush(stdout);
        return code==0;
    };
    if(!step(left,a,L"fixture-a"))return 1;
    handoff(a,b);
    if(!step(right,b,L"fixture-b"))return 1;
    handoff(b,a);
    if(!step(left,a,L"fixture-back"))return 1;
    const bool merged=step(left,a,L"fixture-merge");
    const bool restartedB=step(right,b,L"fixture-restart");
    const bool restartedA=step(left,a,L"fixture-restart");
    return merged && restartedA && restartedB?0:1;
}
static HWND localWindow(DWORD pid,const wchar_t* name){
    if(!pid)return nullptr;
    HWND w=nullptr;
    while((w=FindWindowExW(nullptr,w,name,nullptr))){
        DWORD owner=0;
        if(GetWindowThreadProcessId(w,&owner) && owner==pid)return w;
    }
    return nullptr;
}
static constexpr wchar_t stopName[]=L"Local\\WeLite.ManualPhoneTrial.445c3c7a.Exit";
static constexpr wchar_t peekName[]=L"Local\\WeLite.ManualPhoneTrial.445c3c7a.Lookup";
static constexpr wchar_t learnName[]=L"Local\\WeLite.ManualPhoneTrial.445c3c7a.Learn";
static constexpr wchar_t pagesName[]=L"Local\\WeLite.ManualPhoneTrial.445c3c7a.Pages";
static constexpr wchar_t commitName[]=L"Local\\WeLite.ManualPhoneTrial.445c3c7a.Commit";
static DWORD testWords(Disposable& scope,const fs::path& dir,unsigned action){
    const wchar_t* tests[]={L"word-check",L"word-learn",L"sample-pages",L"sample-commit"};
    if(action>=4)return 221;
    std::ofstream(dir/L"link.txt",std::ios::trunc).close();
    auto code=launch(scope,dir,tests[action]);
    unsigned n,x,y,z;
    std::ifstream in(dir/L"link.txt");
    while(in>>n>>x>>y>>z){
        if(n>=60 && n<=63 && x<4 && y<128 && z==0)printf("sample %u %u %u\n",n,x,y);
        if(n>=70 && n<=79 && x<4 && y<=512 && z<=512)printf("page %u %u %u %u\n",n,x,y,z);
    }
    printf("test words action=%u result=%lu\n",action,code);
    fflush(stdout);
    return code;
}
static int phoneTrial(const fs::path& home,bool offline=false){
    Handle done{CreateEventW(nullptr,TRUE,FALSE,stopName)};
    if(!done.value||GetLastError()==ERROR_ALREADY_EXISTS)return 3;
    Handle lookup{CreateEventW(nullptr,FALSE,FALSE,peekName)};
    if(!lookup.value||GetLastError()==ERROR_ALREADY_EXISTS)return 3;
    Handle learn{CreateEventW(nullptr,FALSE,FALSE,learnName)};
    if(!learn.value||GetLastError()==ERROR_ALREADY_EXISTS)return 3;
    Handle pages{CreateEventW(nullptr,FALSE,FALSE,pagesName)};
    if(!pages.value||GetLastError()==ERROR_ALREADY_EXISTS)return 3;
    Handle commit{CreateEventW(nullptr,FALSE,FALSE,commitName)};
    if(!commit.value||GetLastError()==ERROR_ALREADY_EXISTS)return 3;
    Disposable scope;
    auto dir=prepareLab(scope,home,false,true);
    check(!fs::exists(dir.parent_path()/L"SyntheticOnly"),"clean start");
    Handle settingsJob,serverJob;
    createJob(settingsJob,1);
    createJob(serverJob,1);
    Endpoint up,s,r;
    up.group=settingsJob.value;
    s.group=serverJob.value;
    up.finish=s.finish=r.finish=done.value;
    up.internet=s.internet=!offline;
    std::atomic<DWORD> uc{STILL_ACTIVE},sc{STILL_ACTIVE},rc{STILL_ACTIVE};
    auto run=[&](const wchar_t* name,Endpoint& e,std::atomic<DWORD>& result){
        try{result=launch(scope,dir,name,false,INFINITE,&e);}
        catch(...){result=119;}
    };
    std::thread t1(run,L"settings",std::ref(up),std::ref(uc));
    auto permit=[](Endpoint& from,HANDLE target,const wchar_t* name){
        HWND w=nullptr;
        for(unsigned n=0;n<75 && !(w=localWindow(from.pid,name));++n)Sleep(50);
        const BOOL ok=w && UserHandleGrantAccess(w,target,TRUE);
        printf("peer %ls found=%d permitted=%d error=%lu\n",name,w!=nullptr,int(ok),w&&!ok?GetLastError():0);
        fflush(stdout);
    };
    permit(up,serverJob.value,L"welite.update.util.window");
    std::thread t2(run,L"welite_server.exe",std::ref(s),std::ref(sc));
    permit(s,settingsJob.value,L"welite.server.window");
    std::thread t3(run,L"welite_renderer.exe",std::ref(r),std::ref(rc));
    bool ready=false;
    DWORD result=1;
    for(unsigned i=0;i<140 && WaitForSingleObject(done.value,100)==WAIT_TIMEOUT;++i){
        auto w=localWindow(up.pid,L"welite.flutter.setting");
        if(uc!=STILL_ACTIVE || sc!=STILL_ACTIVE || rc!=STILL_ACTIVE)break;
        if(w && (offline || (IsWindowVisible(w) && IsWindowEnabled(w))) && s.pid && r.pid){
            Sleep(1350);
            std::ofstream(dir/L"peers.txt")<<s.pid.load()<<" "<<r.pid.load()<<"\n";
            ready=true;
            break;
        }
    }
    if(ready){
        auto checkSample=[&](unsigned action){
            try{return testWords(scope,dir,action);}catch(...){return DWORD(119);}
        };
        result=checkSample(offline?1:0);
        if(offline && !result){
            result=checkSample(2);
            // An empty receiving dictionary must reject a different first candidate.
            if(!result && checkSample(3)!=219)result=222;
        }
        if(!offline){
            puts("Phone trial ready. After 45 minutes the temporary files expire. Unlink only the temporary PC.");
            fflush(stdout);
            HANDLE actions[]={done.value,lookup.value,learn.value,pages.value,commit.value};
            const auto deadline=GetTickCount64()+45*60*1000;
            // The input test is disposable. A disconnected editor must not
            // terminate the settings window before the user can unlink.
            while(uc==STILL_ACTIVE && GetTickCount64()<deadline){
                DWORD state=WaitForMultipleObjects(5,actions,FALSE,500);
                if(state==WAIT_OBJECT_0 || state==WAIT_FAILED)break;
                if(state>=WAIT_OBJECT_0+1 && state<=WAIT_OBJECT_0+4)
                    result=checkSample(state-WAIT_OBJECT_0-1);
            }
        }
    }
    SetEvent(done.value);
    t3.join();t2.join();t1.join();
    printf("phone session closed %lu %lu %lu %lu\n",uc.load(),sc.load(),rc.load(),result);
    return (uc||sc||rc||result)?1:0;
}
int wmain(int argc,wchar_t**argv){
    try{
        if(argc==3 && !wcscmp(argv[1],L"--private"))return int(check_inside(argv[2]));
        wchar_t self[32768];check(GetModuleFileNameW(nullptr,self,32768)!=0,"self");
        auto home=fs::path(self).parent_path();
        if(argc==2 && !wcscmp(argv[1],L"--phone"))return phoneTrial(home);
        if(argc==2 && !wcscmp(argv[1],L"--sample-dry"))return phoneTrial(home,true);
        const wchar_t* flags[]={L"--end-phone",L"--lookup",L"--learn-pc-sample",L"--pages",L"--commit-phone-sample"};
        const wchar_t* events[]={stopName,peekName,learnName,pagesName,commitName};
        for(unsigned i=0;argc==2 && i<5;++i)if(!wcscmp(argv[1],flags[i])){
            Handle event{OpenEventW(EVENT_MODIFY_STATE,FALSE,events[i])};
            return event.value && SetEvent(event.value)?0:1;
        }
        if(argc==2 && !wcscmp(argv[1],L"--profiles")){profiles();return 0;}
        if(argc==2 && !wcscmp(argv[1],L"--temporary")){
            profiles();
            Disposable scope;
            auto dir=prepareLab(scope,home,true);
            auto code=launch(scope,dir,L"local-profile");
            std::ifstream input(dir/L"profiles.txt");
            std::string line;
            while(std::getline(input,line))if(line.size()<120&&line.find_first_not_of(" 0123456789-")==line.npos)printf("TSF %s\n",line.c_str());
            printf("profile check %08lx\n",code);
            profiles();
            return code?1:0;
        }
        if(argc==2 && !wcscmp(argv[1],L"--settings-dry")){
            Disposable scope;
            auto dir=prepareLab(scope,home,false,true);
            auto code=launch(scope,dir,L"settings",false,6000);
            printf("settings check %08lx\n",code);
            return code?1:0;
        }
        if(argc==2 && !wcscmp(argv[1],L"--pairs"))return checkPairs(home);
        if(argc==2 && !wcscmp(argv[1],L"--transfer"))return checkTransfers(home);
        return 2;
    } catch(const std::exception& e){fprintf(stderr,"validation failed: %s\n",e.what());return 2;}
}
