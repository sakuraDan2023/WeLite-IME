// Private two-handle channel between the trial window and its offline child.
// No file, shared endpoint, process-wide keyboard hook or text history.
namespace swpad {
struct Request { DWORD key; POINT at; };
struct Reply {
    DWORD magic,code,count;
    wchar_t pending[96],commit[96];
};
constexpr DWORD marker=0x57534c50;
inline bool supported(DWORD k){
    return (k>='A'&&k<='Z')||(k>='1'&&k<='9')||k==VK_SPACE||k==VK_BACK||k==VK_ESCAPE;
}
inline DWORD worker(){
    const auto bin=fs::current_path();
    const auto ac=bin.parent_path().parent_path().parent_path();
    const auto pack=ac.parent_path().filename().wstring();
    DWORD service=0,renderer=0;
    if(_wcsnicmp(pack.c_str(),L"WeLite.Test.",12)||pack.size()!=48||_wcsicmp(ac.filename().c_str(),L"AC")||
       !(std::ifstream(bin/L"peers.txt")>>service>>renderer)||!service||!renderer||service==renderer)return 414;
    const auto data=ac/L"AppData/Local/Packages"/pack/L"AC/Tencent/WeLite";
    const auto in=GetStdHandle(STD_INPUT_HANDLE),out=GetStdHandle(STD_OUTPUT_HANDLE);
    if(GetFileType(in)!=FILE_TYPE_PIPE || GetFileType(out)!=FILE_TYPE_PIPE)return 415;
    private_link::Bridge bridge;
    if(!bridge.service.connect(data,service)||!bridge.renderer.connect(data,renderer)||
       !bridge.service.send(private_link::CreateSession))return 416;
    bridge.readService(650);
    if(!bridge.open())return 417;
    for(;;){
        Request req{}; DWORD done{};
        if(!ReadFile(in,&req,sizeof(req),&done,nullptr)||done!=sizeof(req)||req.key==0)return 0;
        Reply r{marker,0,0,{},{}};
        if(req.key!=1 && !supported(req.key))return 418;
        const auto prior=bridge.submissions;
        bridge.padAnchor=req.at;
        if(req.key!=1)r.code=bridge.process(req.key);
        if(!r.code){
            const auto pre=synthetic::wide(bridge.preedit.empty()?bridge.composing:bridge.preedit);
            if(pre.size()>=96)return 419;
            std::copy(pre.begin(),pre.end(),r.pending);
            if(prior!=bridge.submissions){
                const auto committed=synthetic::wide(bridge.committed);
                if(committed.empty()||committed.size()>=96 || prior+1!=bridge.submissions ||
                   !bridge.readback(committed))return 420;
                std::copy(committed.begin(),committed.end(),r.commit);
                SetWindowTextW(bridge.edit,L"");
            }
            r.count=bridge.choiceCount;
        }
        if(!WriteFile(out,&r,sizeof(r),&done,nullptr)||done!=sizeof(r))return 421;
        if(r.code)return r.code;
    }
}
}
