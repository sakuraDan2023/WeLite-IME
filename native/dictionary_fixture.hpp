// Called only by the validation build, after staging a new empty user directory.
// The transfer envelope never leaves these two disposable AppContainers.
static DWORD dictFixture(HMODULE h,const fs::path& dir,const std::wstring& mode,void* options,
                        Id (*create)(void*),void (*add)(Id,Listen,void*),Enter enter,void (*destroy)(Id)){
    struct Transfer{Text file; Text testKey; uint64_t padding[8];};
    using TransferFn=bool(*)(const Transfer*);
    auto save=reinterpret_cast<TransferFn>(GetProcAddress(h,"wxime_export_user_data"));
    auto load=reinterpret_cast<TransferFn>(GetProcAddress(h,"wxime_import_user_data"));
    auto learn=reinterpret_cast<bool(*)(const char*,unsigned)>(GetProcAddress(h,"wxime_add_user_history"));
    if(!save || !load || !learn)return 301;
    std::ofstream out(dir/L"numeric.txt",std::ios::trunc);
    const bool a=mode==L"fixture-a",b=mode==L"fixture-b",back=mode==L"fixture-back";
    const bool merge=mode==L"fixture-merge",restart=mode==L"fixture-restart";
    if(!a && !b && !back && !merge && !restart)return 302;
    const char* phrases[]={u8"兰杏云洲",u8"紫风月乔"};
    const char* spelling[]={"lanxingyunzhou","zifengyueqiao"};
    auto rank=[&](int i)->int{
        {
            std::lock_guard<std::mutex> guard(lock);
            rows.clear();submissions.clear();
        }
        Id session=create(options);
        if(session==0 || session==~Id(0))return -1;
        add(session,onSession,&events);
        Id stamp[2]={0,GetTickCount64()};
        int pos=0;
        for(char key:std::string(spelling[i])){
            auto prior=pages.load();
            stamp[1]=GetTickCount64();
            if(!enter(session,&key,1,stamp,sizeof(stamp)) || !advanced(pages,prior)){pos=-2;break;}
            Sleep(18);
        }
        Sleep(75);
        {
            std::lock_guard<std::mutex> guard(lock);
            if(!pos && rows.empty())pos=-3;
            if(!pos)for(unsigned j=0;j<rows.size();++j)if(rows[j].value==phrases[i]){
                if(pos){pos=-4;break;}
                pos=int(j)+1;
            }
        }
        destroy(session);Sleep(45);
        return pos;
    };
    auto test=[&](unsigned phase){
        stage(phase);
        int x=rank(0),y=rank(1);
        out<<phase<<" "<<x<<" "<<y<<std::endl;
        return std::pair<int,int>(x,y);
    };
    auto transfer=[&](bool writing){
        auto path=(dir/(writing?L"outgoing.bin":L"incoming.bin")).u8string();
        static constexpr char key[]="FixtureOnly_2026";
        Transfer param{{path.data(),unsigned(path.size()),0},{key,sizeof(key)-1,0},{}};
        const bool ok=writing?save(&param):load(&param);
        out<<(writing?18:12)<<" "<<int(ok)<<" 0"<<std::endl;
        Sleep(180);
        return ok;
    };
    auto start=test(10);
    if(restart)return (start.first==1 && start.second==1)?0:309;
    if(start.first!=(merge?1:0) || start.second)return 303;
    if(!a){
        stage(12);
        if(!transfer(false))return 304;
        auto found=test(13);
        if(found.first!=1 || found.second!=(b?0:1))return 305;
        if(back)return 0;
        if(merge){
            stage(14);
            if(!transfer(false))return 310;
            auto repeated=test(17);
            return (repeated.first==1 && repeated.second==1)?0:311;
        }
    }
    const auto sample=phrases[a?0:1];
    stage(15);
    const auto ok=learn(sample,unsigned(std::strlen(sample)));
    out<<"15 "<<int(ok)<<" 0"<<std::endl;
    if(!ok)return 306;
    Sleep(200);
    auto end=test(16);
    stage(18);
    if(!transfer(true))return 307;
    if(end.first!=1 || end.second!=(a?0:1))return 308;
    return 0;
}
