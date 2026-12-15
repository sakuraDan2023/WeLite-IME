// Automated cases use only constant pinyin. A manual editor is explicitly opt-in.
// No keyboard hooks, clipboard or calls to the desktop IME.
#include <cstdint>
#include <atomic>
#include <regex>
#include <mutex>
namespace synthetic {
using Id=std::uint64_t;
struct Text {const char* p; unsigned length; unsigned reserved;};
using Emit=bool (*)(const Text*,void*);
using Visit=bool (*)(void*,Emit,void*);
using Listen=void (*)(Id,const unsigned*,void* const*,unsigned,void*);
static Visit visit{};
static void (*releaseInfo)(void*){};
static void (*releaseIterator)(void*){};
static void (*releasePending)(void*){};
struct Row{std::string value,id;};
static std::mutex lock;
static std::vector<Row> rows;
static std::vector<std::string> submissions;
static std::atomic_uint pages{0}, commits{0}, events{0}, words{0};
static void stage(unsigned n){std::ofstream("phase.txt")<<n;}
static void quiet(int,const char*){}
static bool sessionCallback(){return true;}
static void notice(const char*,unsigned){}
static std::string capture(const Text& t){
    return t.p && t.length && t.length<=4096 ? std::string(t.p,t.length) : "";
}
static bool see(const Text* word,void* data){
    if(!word || !data)return false;
    auto& out=*static_cast<std::vector<Row>*>(data);
    // Server 1B6BE0 converts the visitor's text and identifier at +0 and +0x20.
    out.push_back({capture(word[0]),capture(word[2])});
    ++words;
    auto info=*reinterpret_cast<void* const*>(reinterpret_cast<const unsigned char*>(word)+0x30);
    if(info) releaseInfo(info);
    return out.size()<12;
}
static void onSession(Id,const unsigned* types,void* const* args,unsigned count,void*){
    if(!types||!args||count>256) return;
    events+=count;
    for(unsigned i=0;i<count;++i){
        if(!args[i])continue;
        if(types[i]==5) releasePending(args[i]);
        if(types[i]==2){
            auto text=capture(*static_cast<const Text*>(args[i]));
            std::lock_guard<std::mutex> guard(lock);
            submissions.push_back(text);
            ++commits;
        }
        if(types[i]==0 || types[i]==6){
            auto it=*static_cast<void* const*>(args[i]);
            std::vector<Row> next;
            if(it){visit(it,see,&next); releaseIterator(it);}
            std::lock_guard<std::mutex> guard(lock);
            rows.swap(next);
            ++pages;
        }
    }
}
static std::wstring wide(const std::string& s){
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),nullptr,0);
    if(n<=0)return {};
    std::wstring w(n,L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),w.data(),n)!=n)return {};
    return w;
}
#include "typing_window.hpp"
struct Example{const char* keys; const wchar_t* expected; unsigned index;};
static constexpr Example examples[]={
    {"nihao",L"\u4f60\u597d",0},{"shijie",L"\u4e16\u754c",0},
    {"zhongguo",L"\u4e2d\u56fd",0},{"nihap<o",L"\u4f60\u597d",0},
    {"zhongwen",L"\u4e2d\u6587",0},{"shurufa",L"\u8f93\u5165\u6cd5",0},
    {"shi",L"时",1}
};
template<size_t N,typename T> void put(unsigned char (&obj)[N],size_t at,T v){
    if (at+sizeof(v)>N) throw std::runtime_error("layout");
    std::memcpy(obj+at,&v,sizeof(v));
}
#ifdef WELITE_VALIDATION_ONLY
#include "dictionary_fixture.hpp"
#endif
static DWORD run(HMODULE h,const fs::path& dir,bool manual,const std::wstring& fixture=L""){
    using Init=void (*)(void*);
    using Alive=bool (*)();
    using Create=Id (*)(void*);
    using Add=void (*)(Id,Listen,void*);
    using Destroy=void (*)(Id);
    using Finalize=void (*)();
    auto choose=reinterpret_cast<Choose>(GetProcAddress(h,"wxime_select_default_candidate"));
    releasePending=reinterpret_cast<void (*)(void*)>(GetProcAddress(h,"wxime_free_pending_input"));
    auto drop=reinterpret_cast<Drop>(GetProcAddress(h,"wxime_drop_last"));
    auto chooseAt=reinterpret_cast<ChooseAt>(GetProcAddress(h,"wxime_select_candidate"));
    if(!choose||!chooseAt||!drop||!releasePending)return 133;
    struct Definition {void* fd; const char* file; unsigned type; unsigned flags;};
    struct Resources {Definition* items; unsigned count; unsigned padding; const char* extra; std::uint64_t unused;};
    static_assert(sizeof(Definition)==24 && offsetof(Resources,extra)==16);
    auto config=reinterpret_cast<bool (*)(Resources*)>(GetProcAddress(h,"wxime_config_dict"));
    auto init=reinterpret_cast<Init>(GetProcAddress(h,"wxime_initialize"));
    auto alive=reinterpret_cast<Alive>(GetProcAddress(h,"wxime_is_alive"));
    auto create=reinterpret_cast<Create>(GetProcAddress(h,"wxime_create_session"));
    auto add=reinterpret_cast<Add>(GetProcAddress(h,"wxime_add_session_listener"));
    auto enter=reinterpret_cast<Enter>(GetProcAddress(h,"wxime_process_input"));
    auto destroy=reinterpret_cast<Destroy>(GetProcAddress(h,"wxime_destroy_session"));
    auto finish=reinterpret_cast<Finalize>(GetProcAddress(h,"wxime_finalize"));
    visit=reinterpret_cast<Visit>(GetProcAddress(h,"wxime_get_candidates"));
    releaseInfo=reinterpret_cast<void (*)(void*)>(GetProcAddress(h,"wxime_free_candidate_info"));
    releaseIterator=reinterpret_cast<void (*)(void*)>(GetProcAddress(h,"wxime_delete_candidate_iterator"));
    if(!releaseInfo||!releaseIterator)return 132;
    if(!config||!init||!alive||!create||!add||!enter||!visit||!destroy||!finish) return 120;
    auto user=dir.parent_path()/L"SyntheticOnly";
    bool reopening=false;
#ifdef WELITE_VALIDATION_ONLY
    if(fixture==L"fixture-back")user=dir.parent_path()/L"SyntheticReturn";
    reopening=fixture==L"fixture-merge" || fixture==L"fixture-restart";
#endif
    auto build=dir/L"BuildIn";
    auto safeDirectory=[&](const fs::path& path){
        if(!reopening)return fs::create_directory(path);
        const auto attrs=GetFileAttributesW(path.c_str());
        return attrs!=INVALID_FILE_ATTRIBUTES && (attrs&FILE_ATTRIBUTE_DIRECTORY) &&
               !(attrs&FILE_ATTRIBUTE_REPARSE_POINT);
    };
    if(!fs::is_regular_file(build/L"index.json")||!safeDirectory(user)) return 121;
    auto path=user.u8string();
    std::ifstream index(build/L"index.json");
    const std::string info((std::istreambuf_iterator<char>(index)),{});
    const std::regex item(R"entry("name":"([a-z0-9._]+)"[^}]*?"type":([0-9]+)[^}]*?"dict_type":([0-9]+))entry");
    std::vector<std::string> paths;
    std::vector<Definition> dictionaries;
    paths.reserve(32);
    for(std::sregex_iterator it(info.begin(),info.end(),item),end;it!=end;++it){
        const auto& row=*it;
        if(row[3].str()=="1" || row[3].str()=="3") continue;
        auto file=build/row[1].str();
        if(!fs::is_regular_file(file)||paths.size()>=32) return 127;
        paths.push_back(file.u8string());
        dictionaries.push_back({nullptr,paths.back().c_str(),unsigned(std::stoul(row[2].str())),0});
    }
    if(paths.size()!=26) return 128;
    auto privateDict=user/L"TestDict";
    if(!safeDirectory(privateDict)) return 131;
    auto dictPath=privateDict.u8string();
    Resources resources{dictionaries.data(),unsigned(dictionaries.size()),0,dictPath.c_str(),0};
    auto text=[](const std::string& s){return Text{s.data(),static_cast<unsigned>(s.size()),0};};
    const std::string dummy="welite-synthetic",platform="Windows",version="3.0.3.11",host="WeLiteProbe.exe";
    alignas(16) unsigned char app[0xd0]{},options[0x138]{};
    put(app,0,&quiet);
    put(app,0x18,path.c_str());
    put(app,0x38,-5);
    app[0x3c]=1; // Synthetic session, following the server's test-mode setting.
    put(app,0x40,text(dummy));
    put(app,0x50,6);
    put(app,0x58,text(version));
    put(app,0x68,text(platform));
    put(app,0x78,text(platform));
    put(app,0x88,&notice);
    put(app,0xc0,3);
    stage(1); init(app);
    for(int n=0;n<40 && !alive();++n) Sleep(50);
    if(!alive()) return 122;
    stage(2); if(!config(&resources)) return 129;
    stage(3);
    options[0x125]=options[0x127]=options[0x128]=1;
    options[0]=1; // asynchronous session, delivers events to the listener
    options[1]=1; // SearchCandidatesInstantly in the server's usual input path
    put(options,0xc0,host.c_str());
    put(options,0xdc,static_cast<int>(host.size()));
    put(options,0xe8,&sessionCallback);
#ifdef WELITE_VALIDATION_ONLY
    if(!fixture.empty()){
        DWORD status=dictFixture(h,dir,fixture,options,create,add,enter,destroy);
        stage(2000+status);
        finish();
        stage(3000+status);
        return status;
    }
#endif
    const auto id=create(options);
    stage(4);
    if(id==0||id==~Id(0)) return 123;
    add(id,onSession,&events);
    stage(5);
    auto exercise=[&]()->DWORD{
        TypingWindow ui{id,enter,drop,choose,chooseAt,manual};
        if(!ui.open())return 136;
        if(manual)return ui.interactive();
        std::wstring expected;
        unsigned completed=0;
        std::ofstream out("cases.txt");
        for(auto& sample:examples){
            unsigned i=0;
            for(char letter:std::string(sample.keys)){
                stage(100+completed*100+(++i));
                if(auto err=ui.send(letter=='<'?VK_BACK:letter-'a'+'A'))return err;
            }
            stage(150+completed*100);
            if(ui.current.size()<=sample.index)return 138;
            auto actual=wide(ui.current[sample.index].value);
            if(actual.empty() || actual.size()>12 || (sample.expected && actual!=sample.expected))return 140;
            stage(160+completed*100);
            if(auto err=ui.send(sample.index?('1'+sample.index):VK_SPACE))return err;
            expected+=actual;
            if(wide(ui.received)!=actual || !ui.checkText(expected) || ui.selected!=sample.index+1)return 142;
            ++completed;
            out<<completed<<' '<<ui.steps<<' '<<ui.available<<' '<<ui.selected<<' '<<expected.size();
            for(auto ch:actual)out<<' '<<unsigned(ch);
            out<<std::endl;
        }
        stage(820);
        if(ui.send(VK_OEM_COMMA)||ui.send(VK_OEM_PERIOD)||ui.send(VK_RETURN)||
           !ui.checkText(expected+L"，。\r\n")) return 146;
        if(ui.send(VK_BACK)||ui.send(VK_BACK)||ui.send(VK_BACK)||!ui.checkText(expected))return 147;
        stage(830);
        if(ui.send('M')||ui.send('A')||ui.send(VK_ESCAPE)||!ui.composing.empty()||!ui.checkText(expected))return 148;
        stage(840);
        // The last case also exercises the manual editor's normal message queue.
        for(char key:std::string("NIHAO1"))
            if(!PostMessageW(ui.panel,WM_KEYDOWN,key,1))return 149;
        if(!PostMessageW(ui.panel,WM_APP+1,0,0)||ui.interactive()||!ui.checkText(expected+L"你好")||
           ui.received!=u8"你好" || ui.selected!=1)return 149;
        out<<completed+1<<' '<<ui.steps<<' '<<ui.available<<' '<<ui.selected<<' '<<expected.size()+2;
        for(auto ch:wide(ui.received))out<<' '<<unsigned(ch);
        out<<std::endl;
        return commits==completed+1?0:143;
    };
    DWORD result=exercise();
    if(!manual)std::ofstream("stats.txt")<<pages<<" "<<events<<" "<<words<<" "<<commits;
    stage(1000+result);
    destroy(id);
    stage(2000+result);
    finish();
    stage(3000+result);
    return result;
}
}
