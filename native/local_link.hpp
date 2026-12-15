// The editor below is confined to the staged pair. The desktop regression
// test shares only the message codec and a separate, service-only channel.
#include <string_view>
namespace private_link {
using Bytes=std::string;
using View=std::string_view;
struct Reader {
    View data;
    size_t i=0;
    uint64_t number(){
        uint64_t v=0;
        for(int s=0;s<64 && i<data.size();s+=7){
            unsigned b=static_cast<unsigned char>(data[i++]);
            if(s==63 && b>1)break;
            v|=uint64_t(b&127)<<s;
            if(b<128)return v;
        }
        throw std::runtime_error("invalid varint");
    }
    View take(uint64_t n){
        if(n>data.size()-i) throw std::runtime_error("invalid field length");
        const auto v=data.substr(i,size_t(n)); i+=size_t(n);return v;
    }
};
struct Fields {
    struct Field {unsigned id; uint64_t num; View value;};
    std::vector<Field> rows;
    explicit Fields(View data){
        Reader r{data};
        while(r.i<data.size()){
            if(rows.size()>=8192)throw std::runtime_error("field count");
            auto tag=r.number();
            if(tag<8 || tag>0xffffffffu)throw std::runtime_error("field tag");
            Field it{unsigned(tag>>3),0,{}};
            switch(tag&7){
            case 0:it.num=r.number();break;
            case 1:r.take(8);break;
            case 2:it.value=r.take(r.number());break;
            case 5:r.take(4);break;
            default:throw std::runtime_error("wire");
            }
            rows.push_back(it);
        }
    }
    uint64_t get(unsigned id)const{for(auto& it:rows)if(it.id==id)return it.num;return 0;}
    View part(unsigned id)const{for(auto& it:rows)if(it.id==id)return it.value;return {};}
};
static Bytes vi(uint64_t n){
    Bytes out;
    while(n>=128){out.push_back(char((n&127)|128));n>>=7;}
    out.push_back(char(n));return out;
}
static Bytes num(unsigned id,uint64_t value){return vi(id*8)+vi(value);}
static Bytes str(unsigned id,View v){return vi(id*8+2)+vi(v.size())+Bytes(v);}
static void mark(unsigned stage,unsigned a=0,unsigned b=0,unsigned c=0){
#ifdef WELITE_DESKTOP_SAMPLES
    // No files or endpoint details in the desktop test.
    (void)stage;(void)a;(void)b;(void)c;
#else
    std::ofstream("link.txt",std::ios::app)<<stage<<" "<<a<<" "<<b<<" "<<c<<"\n";
#endif
}
struct Channel{
    Handle pipe;
    bool renderer;
    explicit Channel(bool r):renderer(r){}
    bool connected()const{
        DWORD bytes=0;
        return PeekNamedPipe(pipe.value,nullptr,0,nullptr,&bytes,nullptr)!=FALSE;
    }
    void disconnect(){
        if(pipe.value && pipe.value!=INVALID_HANDLE_VALUE)CloseHandle(pipe.value);
        pipe.value=nullptr;
    }
    bool connect(const fs::path& data,DWORD peer){
        const unsigned base=renderer?20:10;
        const std::wstring role=renderer?L"renderer_for_tip":L"session_v2";
        // IPCPathInfo is the ephemeral endpoint advertisement of the expected
        // worker. Do not retain or print its per-run pipe suffix.
#ifdef WELITE_DESKTOP_SAMPLES
        if(renderer)return false;
#endif
        auto file=data/(role+L".ipc");
        Handle info{CreateFileW(file.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                               nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(info.value==INVALID_HANDLE_VALUE){mark(base,GetLastError());return false;}
        BY_HANDLE_FILE_INFORMATION meta{};
        if(!GetFileInformationByHandle(info.value,&meta) || meta.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT ||
           meta.nNumberOfLinks!=1)return false;
        char buf[512];DWORD read=0;
        if(!ReadFile(info.value,buf,sizeof(buf),&read,nullptr) || read==0 || read==sizeof(buf)){
            mark(base+1,read,GetLastError());return false;
        }
        Fields addr(View(buf,read));
        auto suffix=addr.part(1);
        bool valid=!suffix.empty() && suffix.size()<=80 &&
            suffix.find_first_not_of("0123456789abcdefABCDEF-")==View::npos;
        mark(base+2,read,addr.get(2)==peer,valid);
        if(!valid || addr.get(2)!=peer || !peer)return false;
#ifdef WELITE_DESKTOP_SAMPLES
        auto name=std::wstring(L"\\\\.\\pipe\\welite.")+std::wstring(suffix.begin(),suffix.end())+L"."+role;
#else
        auto name=std::wstring(L"\\\\.\\pipe\\LOCAL\\w")+std::wstring(suffix.begin(),suffix.end())+L"."+role;
#endif
        if(!WaitNamedPipeW(name.c_str(),1200)){mark(base+3,GetLastError());return false;}
        pipe.value=CreateFileW(name.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,0,nullptr);
        if(pipe.value==INVALID_HANDLE_VALUE){mark(base+4,GetLastError());return false;}
        ULONG pid=0;
        if(!GetNamedPipeServerProcessId(pipe.value,&pid) || pid!=peer){disconnect();mark(base+5);return false;}
        DWORD mode=PIPE_READMODE_MESSAGE;
        if(!SetNamedPipeHandleState(pipe.value,&mode,nullptr,nullptr)){
            auto error=GetLastError();disconnect();mark(base+6,error);return false;
        }
        mark(base+7);
        return true;
    }
    bool send(unsigned kind,View extra={}){
#ifdef WELITE_DESKTOP_SAMPLES
        if(renderer || (kind!=1 && kind!=3 && kind!=4))return false;
#endif
        const Bytes app=num(1,GetCurrentProcessId())+num(2,GetCurrentThreadId())+
                        str(4,"WeLiteProbe.exe")+num(5,1);
        const Bytes command=str(2,app)+str(renderer?3:1,num(1,kind)+Bytes(extra));
        const Bytes frame=num(1,1)+str(2,command);
        DWORD sent=0;
        if(!WriteFile(pipe.value,frame.data(),DWORD(frame.size()),&sent,nullptr) || sent!=frame.size()){
            mark(30,renderer,kind,GetLastError());return false;
        }
        return true;
    }
    bool receive(Bytes& frame,DWORD timeout){
        const auto end=GetTickCount64()+timeout;
        do{
            DWORD available=0;
            if(!PeekNamedPipe(pipe.value,nullptr,0,nullptr,&available,nullptr)){
                mark(31,renderer,GetLastError());return false;
            }
            if(available){
                frame.resize(1024*1024);
                DWORD n=0;
                if(!ReadFile(pipe.value,frame.data(),DWORD(frame.size()),&n,nullptr)||!n){
                    mark(32,renderer,GetLastError());return false;
                }
                frame.resize(n);
                return true;
            }
            if(!timeout)break;
            Sleep(6);
        }while(GetTickCount64()<end);
        return false;
    }
};
// CommandBase and RespBase version 1. Only typing and candidate commands
// are implemented. The client never invokes a plugin, updater or login API.
enum : unsigned { SendKey=1, Select=2, CreateSession=3, DestroySession=4 };
#ifndef WELITE_DESKTOP_SAMPLES
enum : unsigned { RenderUpdate=1, ChooseCurrent=3, RendererKey=6, Hide=7 };
struct Bridge {
    Channel service{false},renderer{true};
    HWND panel{},edit{},pending{};
    HFONT headingFont{},textFont{};
    bool manual=false;
    Bytes composing,choices,committed,lastChoice,preedit;
    POINT anchor{};
#ifdef WELITE_SWITCH_PAD
    POINT padAnchor{180,180};
#endif
    bool suspended=false;
    unsigned updates=0,submissions=0,selected=0,requests=0,answers=0,choiceCount=0;
    bool more=false,partial=false;
    static LRESULT CALLBACK window(HWND w,UINT msg,WPARAM key,LPARAM data){
        if(msg==WM_DESTROY){PostQuitMessage(0);return 0;}
        return DefWindowProcW(w,msg,key,data);
    }
    bool open(){
        HINSTANCE app=GetModuleHandleW(nullptr);
        WNDCLASSW cls{};
        cls.lpfnWndProc=&window;
        cls.hInstance=app;
        cls.lpszClassName=L"WeLite.Private.NativeTyping";
        cls.hCursor=LoadCursorW(nullptr,IDC_ARROW);
        cls.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_WINDOW+1);
        if(!RegisterClassW(&cls))return false;
        RECT rect{0,0,690,370};
        constexpr DWORD style=WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX;
        AdjustWindowRect(&rect,style,FALSE);
        panel=CreateWindowExW(0,cls.lpszClassName,L"WeLite  ·  原生候选试打",style,CW_USEDEFAULT,CW_USEDEFAULT,
                             rect.right-rect.left,rect.bottom-rect.top,nullptr,nullptr,app,nullptr);
        if(!panel)return false;
        auto font=[](int size){
            return CreateFontW(-size,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,
                               CLEARTYPE_QUALITY,0,L"Microsoft YaHei UI");
        };
        headingFont=font(23);textFont=font(17);
        auto make=[&](const wchar_t* name,const wchar_t* label,DWORD flags,int y,int h,HFONT face){
            HWND c=CreateWindowExW(0,name,label,flags|WS_CHILD|WS_VISIBLE,22,y,645,h,panel,nullptr,app,nullptr);
            if(c && face)SendMessageW(c,WM_SETFONT,WPARAM(face),0);
            return c;
        };
        HWND title=make(L"STATIC",L"拼音试打     /     微信输入法原生候选窗",0,16,34,headingFont);
        edit=make(L"EDIT",L"",WS_BORDER|ES_MULTILINE|ES_AUTOVSCROLL|ES_NOHIDESEL|ES_READONLY,62,107,headingFont);
        pending=make(L"STATIC",L"请用英文键盘输入拼音",0,180,32,headingFont);
        HWND note=make(L"STATIC",L"空格选首项，数字选词，退格纠错，Esc 取消，回车换行。\r\n仅在本窗口生效。关闭即清除，请勿输入个人信息。",0,298,64,textFont);
        if(!edit || !pending || !note || !title)return false;
        if(manual){
            ShowWindow(panel,SW_SHOWNORMAL);
            if(!IsWindowVisible(panel))return false;
            UpdateWindow(panel);SetFocus(panel);
        }
        return true;
    }
    ~Bridge(){
        if(renderer.pipe.value && renderer.pipe.value!=INVALID_HANDLE_VALUE){
            try{renderer.send(Hide);}catch(...){}
        }
        if(service.pipe.value && service.pipe.value!=INVALID_HANDLE_VALUE){
            try{service.send(DestroySession);}catch(...){}
        }
        if(panel && IsWindow(panel))DestroyWindow(panel);
        if(headingFont)DeleteObject(headingFont);
        if(textFont)DeleteObject(textFont);
    }
    bool readback(const std::wstring& expected){
        wchar_t text[512]{};
        return GetWindowTextW(edit,text,512)==int(expected.size()) && expected==text;
    }
    void append(const std::wstring& text,bool backspace=false){
        int end=GetWindowTextLengthW(edit),start=end;
        if(backspace && end){
            std::wstring prev(end+1,L'\0');
            GetWindowTextW(edit,prev.data(),end+1);
            --start;
            if(start && ((prev[start]==L'\n' && prev[start-1]==L'\r') ||
                         (prev[start]>=0xdc00 && prev[start]<=0xdfff && prev[start-1]>=0xd800 && prev[start-1]<=0xdbff)))--start;
        }
        SendMessageW(edit,EM_SETSEL,start,end);
        SendMessageW(edit,EM_REPLACESEL,0,LPARAM(text.c_str()));
        SendMessageW(edit,EM_SCROLLCARET,0,0);
    }
    bool show(){
        const Bytes& shown=preedit.empty()?composing:preedit;
        SetWindowTextW(pending,composing.empty()?L"请用英文键盘输入拼音":synthetic::wide(shown).c_str());
        if(composing.empty() || !choiceCount)return renderer.send(Hide);
        POINT pos{22,217};
        if(manual){
            if(!ClientToScreen(panel,&pos))return false;
        }else pos={180,180};
#ifdef WELITE_SWITCH_PAD
        if(!manual)pos=padAnchor;
#endif
        anchor=pos;
        Bytes point=num(1,uint32_t(pos.x))+num(2,uint32_t(pos.y));
        return renderer.send(RenderUpdate,str(2,choices)+str(3,point)+num(4,0)+num(5,more)+
                             num(6,GetDpiForWindow(panel))+num(7,16)+num(8,1)+num(9,1)+num(10,1)+str(38,shown));
    }
    void readService(DWORD timeout,bool needPage=false){
        const auto start=updates;
        auto end=GetTickCount64()+timeout;
        Bytes frame;
        for(int j=0;j<48 && GetTickCount64()<end;++j){
            DWORD wait=(!j || (needPage&&start==updates))?timeout:20;
            if(!service.receive(frame,wait))break;
            Fields resp(frame);
            Fields body(resp.part(2));
            if(resp.get(1)!=1)throw std::runtime_error("reply version");
            // Settings can broadcast changes. Do not treat them as input,
            // or inspect details addressed to any other process.
            if(body.get(1)!=GetCurrentProcessId())continue;
            for(auto& d:body.rows)if(d.id==2){
                Fields detail(d.value);
                if(detail.get(1)==3){
                    preedit.clear();
                    Fields input(detail.part(3));
                    for(auto& token:input.rows)if(token.id==1){
                        Fields tok(token.value);
                        if(tok.get(1)==7)continue;
                        preedit+=tok.part(7).empty()?tok.part(6):tok.part(7);
                        if(preedit.size()>1024)throw std::runtime_error("preedit size");
                    }
                }
                if(detail.get(1)==2){
                    choices=Bytes(detail.part(2));
                    Fields list(choices);
                    choiceCount=0;
                    for(auto& f:list.rows)if(f.id==1 && !f.value.empty())++choiceCount;
                    more=detail.get(5)!=0;
                    ++updates;
                }
                if(detail.get(1)==1 && !detail.part(4).empty()){
                    committed=Bytes(detail.part(4));
                    auto value=synthetic::wide(committed);
                    if(value.empty()||value.size()>512)throw std::runtime_error("bad commit");
                    append(value);
                    ++submissions;
                }
            }
        }
    }
    DWORD selectFromRenderer(DWORD wait){
        Bytes frame;
        for(int j=0;j<16 && renderer.receive(frame,wait);++j){
            Fields resp(frame);
            Fields body(resp.part(2));
            if(resp.get(1)!=1)return 170;
            if(body.get(1)!=GetCurrentProcessId())continue;
            for(auto& d:body.rows)if(d.id==3){
                Fields detail(d.value);
                if(detail.get(1)!=1)continue;
                if(detail.get(2)>=choiceCount)return 171;
                const unsigned idx=unsigned(detail.get(2));
                Fields list(choices);
                unsigned i=0;
                for(auto& f:list.rows)if(f.id==1 && i++==idx){
                    selected=idx+1;
                    lastChoice=Bytes(Fields(f.value).part(1));
                    if(lastChoice.empty())return 172;
                    ++answers;
                    const auto old=submissions,previousPage=updates;
                    if(!service.send(Select,str(5,f.value)))return 173;
                    readService(900);
                    // A partial selection can update the remaining syllables without a commit.
                    if(submissions==old){
                        if(updates==previousPage||!choiceCount||preedit.empty())return 174;
                        partial=true;
                    }else{
                        partial=false;
                        composing.clear();preedit.clear();choices.clear();choiceCount=0;
                    }
                    return show()?0:175;
                }
                return 176;
            }
        }
        return 0;
    }
    DWORD process(WPARAM key){
        if((key>='A'&&key<='Z') || (key==VK_BACK && !composing.empty())){
            const bool drop=key==VK_BACK;
            if(!drop && composing.size()>=30)return 0;
            const char letter=drop?0:char(key-'A'+'a');
            const Bytes event=drop?num(2,12):num(1,unsigned(letter));
            const auto prior=updates;
            if(!service.send(SendKey,str(2,event)))return 177;
            if(drop)composing.pop_back();else composing+=letter;
            readService(650,true);
            if(updates==prior && !composing.empty())return 178;
            return show()?0:179;
        }
        if(key==VK_ESCAPE && !composing.empty()){
            // Explicitly discard the uncommitted syllables on both sides.
            if(!renderer.send(Hide) || !service.send(DestroySession) || !service.send(CreateSession))return 180;
            readService(600);
            composing.clear();choices.clear();preedit.clear();choiceCount=0;partial=false;
            return show()?0:181;
        }
        if((key==VK_SPACE || (key>='1'&&key<='9')) && !composing.empty()){
            if(!choiceCount || (key!=VK_SPACE && key-'0'>choiceCount))return 0;
            const bool sent=key==VK_SPACE?renderer.send(ChooseCurrent):
                              renderer.send(RendererKey,str(11,num(1,unsigned(key))+num(2,1)));
            if(!sent)return 182;
            ++requests;
            const unsigned old=answers;
            if(auto err=selectFromRenderer(650))return err;
            if(answers==old && !manual)return 183;
            return 0;
        }
        if(key==VK_BACK)append(L"",true);
        else if(composing.empty()){
            if(key==VK_SPACE||(key>='0'&&key<='9'))append(std::wstring(1,wchar_t(key)));
            if(key==VK_RETURN)append(L"\r\n");
            if(key==VK_OEM_COMMA||key==VK_OEM_PERIOD)append(key==VK_OEM_COMMA?L"，":L"。");
        }
        return 0;
    }
#ifdef WELITE_VALIDATION_ONLY
    // Compare the known spellings only. Never return the candidate list or
    // select/learn the phone sample on the receiving device.
    DWORD inspectSample(bool commit=false){
        const char* forms[]={u8"紫风月乔",u8"紫峰越桥",u8"紫峰月桥",u8"紫枫越桥",u8"兰星云洲"};
        const char* spellings[]={"ZIFENGYUEQIAO","ZFYQ","ZIFENGYQ","LANXINGYUNZHOU"};
        for(unsigned i=0;i<4;i++){
            std::vector<size_t> seen;
            for(char c:Bytes(spellings[i]))if(auto error=process(c))return error;
            auto checkPage=[&](unsigned page){
                unsigned hits[5]{},index=0;
                Fields list(choices);
                for(auto& row:list.rows)if(row.id==1){
                    auto word=Fields(row.value).part(1);
                    auto key=std::hash<View>{}(word);
                    bool found=false;
                    for(auto old:seen)if(key==old){found=true;break;}
                    if(!found && !word.empty())seen.push_back(key);
                    ++index;
                    for(unsigned j=0;j<5;j++)if(word==forms[j])hits[j]=index;
                }
                mark(70,i,page,index);
                mark(71,i,page,more);
                for(unsigned j=0;j<5;j++)if(hits[j])mark(72+j,i,page,hits[j]);
            };
            if(!choiceCount || composing.size()!=std::strlen(spellings[i]))return 201;
            checkPage(0);
            for(unsigned n=0;n<3;n++)readService(500);
            checkPage(1);
            if(commit && i==0){
                Fields list(choices);
                const auto first=list.part(1);
                if(first.empty() || Fields(first).part(1)!=forms[0] || submissions ||
                    !readback(L""))return 219;
                if(auto e=process(VK_SPACE))return e;
                const bool ok=answers==1 && submissions==1 && selected==1 && lastChoice==forms[0] &&
                    committed==forms[0] && readback(L"紫风月乔");
                mark(79,answers,submissions,ok);
                return ok?0:220;
            }
            for(unsigned n=2;n<6 && more && i!=3;n++){
                auto prior=updates;
                if(!service.send(102,num(3,24*(n-1))))return 218;
                readService(900,true);
                if(prior==updates){mark(77,i,n,0);break;}
                checkPage(n);
            }
            mark(78,i,unsigned(seen.size()),0);
            if(submissions)return 202;
            if(auto e=process(VK_ESCAPE))return e;
        }
        return 0;
    }
    // Restrict output to matches of fixed synthetic phrases. Lookup never selects
    // candidates. The learn case selects only an exact prefix of the PC sample.
    DWORD knownWords(bool learn){
        const char* text[]={u8"紫风月乔",u8"兰星云洲",u8"竹轩湖畔817",u8"晴岛云霞295"};
        const char* keys[]={"ZIFENGYUEQIAO","LANXINGYUNZHOU","ZXH","QDY"};
        auto match=[&](View target,bool allowPartial){
            unsigned index=0,best=0;
            size_t length=0;
            Fields list(choices);
            for(auto& row:list.rows)if(row.id==1){
                ++index;
                auto word=Fields(row.value).part(1);
                if(!word.empty() && word.size()>length && word.size()<=target.size() &&
                   (allowPartial||word.size()==target.size()) && word==target.substr(0,word.size())){
                    best=index;length=word.size();
                }
            }
            return std::pair<unsigned,size_t>(best,length);
        };
        auto type=[&](unsigned i)->DWORD{
            for(char k:Bytes(keys[i]))if(auto e=process(k))return e;
            if(!choiceCount || composing.size()!=std::strlen(keys[i]) || choices.empty())return 201;
            return 0;
        };
        for(unsigned i=0;i<4;i++){
            if(auto e=type(i))return e;
            mark(60,i,match(text[i],false).first);
            if(submissions)return 202;
            if(auto e=process(VK_ESCAPE))return e;
        }
        if(!learn)return 0;
        for(unsigned n=0;n<3;n++){
            if(auto e=type(1))return e;
            View rest=text[1];
            for(unsigned j=0;j<4 && !rest.empty();j++){
                auto select=match(rest,true);
                if(!select.first || select.first>9){
                    mark(62,n,j);
                    process(VK_ESCAPE);
                    return 203;
                }
                if(auto e=process('0'+select.first))return e;
                if(lastChoice!=rest.substr(0,select.second))return 204;
                rest.remove_prefix(select.second);
                if(rest.empty()!=composing.empty())return 205;
            }
            if(!rest.empty() || committed!=text[1] || submissions!=n+1)return 206;
            mark(61,n,1);
            Sleep(180);
        }
        if(auto e=type(1))return e;
        auto rank=match(text[1],false).first;
        mark(63,1,rank);
        if(auto e=process(VK_ESCAPE))return e;
        return rank?0:207;
    }
#endif
    DWORD exercise(){
        const synthetic::Example cases[]={{"nihao",L"你好",0},{"shijie",L"世界",0},
              {"nihap<o",L"你好",0},{"shi",L"时",1},{"nihao",L"你好",0}};
        std::wstring expected;
        unsigned n=0;
        for(auto& sample:cases){
            ++n;
            if(n==5){
                for(auto k:{int('M'),int('A'),int(VK_ESCAPE)})if(auto err=process(k))return err;
                if(!composing.empty() || !readback(expected))return 184;
                Sleep(100);
            }
            for(char letter:Bytes(sample.keys)){
                if(letter=='<' && preedit.find('p')==Bytes::npos)return 189;
                if(auto err=process(letter=='<'?VK_BACK:letter-'a'+'A'))return err;
                if(letter=='<' && preedit.find('p')!=Bytes::npos)return 190;
            }
            Sleep(160);
            const auto count=choiceCount;
            if(auto err=process(n==5?'1':sample.index?'2':VK_SPACE))return err;
            expected+=sample.expected;
            if(synthetic::wide(lastChoice)!=sample.expected || committed!=lastChoice ||
                selected!=sample.index+1 || !readback(expected) || submissions!=n || answers!=n)return 185;
            mark(51,n,selected,count);
            mark(52,n,unsigned(expected.size()),answers);
            Sleep(110);
        }
        mark(53,requests,answers,submissions);
        return 0;
    }
    // The pair is pinned to the original two child PIDs. When a different
    // client takes over, only restore this window's unfinished plain pinyin.
    DWORD regain(const fs::path& data,DWORD server,DWORD renderPid){
        const bool lostService=!service.connected(),lostView=!renderer.connected();
        if(!manual)mark(55,lostService,lostView);
        if(lostView){
            renderer.disconnect();
            if(!renderer.connect(data,renderPid))return 195;
        }
        if(lostService){
            service.disconnect();
            if(!service.connect(data,server) || !service.send(CreateSession))return 196;
            readService(500);
            if(partial)return 197;
            auto unfinished=composing;
            composing.clear();choices.clear();preedit.clear();choiceCount=0;
            for(unsigned char letter:unfinished){
                if(letter<'a'||letter>'z')return 198;
                if(auto err=process(letter-'a'+'A'))return err;
            }
            if(!manual)mark(56,unsigned(unfinished.size()),submissions);
        }
        return 0;
    }
    // Two independent application processes share the staged service and
    // renderer. Keep an uncommitted syllable in A while B types and exits.
    DWORD twoEditors(bool first,const fs::path& data,DWORD server,DWORD renderPid){
        if(first){
            for(char k:Bytes("ZHONGWEN "))if(auto e=process(k))return e;
            if(!readback(L"中文")||submissions!=1||answers!=1)return 199;
            Sleep(130);
            for(char k:Bytes("NI"))if(auto e=process(k))return e;
            if(!choiceCount || submissions!=1 || !readback(L"中文"))return 191;
            Sleep(150);
            if(!renderer.send(Hide))return 192;
            Sleep(100);
            std::ofstream("first.ready")<<1;
            for(unsigned n=0;n<600 && !fs::exists("second.done");++n)Sleep(15);
            if(!fs::exists("second.done")||!readback(L"中文"))return 193;
            if(auto e=regain(data,server,renderPid))return e;
            for(char k:Bytes("HAO"))if(auto e=process(k))return e;
        }else{
            for(char k:Bytes("SHI"))if(auto e=process(k))return e;
        }
        Sleep(180);
        if(auto e=process(first?VK_SPACE:'2'))return e;
        auto expected=first?L"你好":L"时";
        const auto text=first?L"中文你好":L"时";
        if(submissions!=(first?2u:1u) || answers!=submissions || selected!=(first?1u:2u) ||
           lastChoice!=committed || synthetic::wide(committed)!=expected || !readback(text))return 194;
        mark(54,first?1:2,selected,unsigned(wcslen(text)));
        Sleep(120);
        return 0;
    }
    DWORD interactive(const fs::path& data,DWORD server,DWORD renderPid){
        if(!SetTimer(panel,1,50,nullptr))return 186;
        MSG msg{};
        BOOL got;
        while((got=GetMessageW(&msg,nullptr,0,0))>0){
            if(msg.message==WM_KEYDOWN && (msg.hwnd==panel || IsChild(panel,msg.hwnd))){
                if(auto err=regain(data,server,renderPid))return err;
                if(auto err=process(msg.wParam))return err;
                continue;
            }
            if(msg.message==WM_TIMER && msg.hwnd==panel){
                if(!composing.empty() && renderer.connected()){
                    if(auto err=selectFromRenderer(0))return err;
                    if(GetActiveWindow()!=panel || IsIconic(panel)){
                        if(!suspended)renderer.send(Hide);
                        suspended=true;
                    }else{
                        POINT pos{22,217};
                        if(ClientToScreen(panel,&pos)&&(suspended||pos.x!=anchor.x||pos.y!=anchor.y))
                            if(!show())return 188;
                        suspended=false;
                    }
                }
                continue;
            }
            DispatchMessageW(&msg);
        }
        return got==0?0:187;
    }
};
static DWORD run(const fs::path& dir,const std::wstring& mode){
    try{
        DWORD server=0,renderer=0;
        auto ac=dir.parent_path().parent_path().parent_path();
        auto package=ac.parent_path().filename().wstring();
        if(_wcsnicmp(package.c_str(),L"WeLite.Test.",12)!=0 || package.size()!=48 || _wcsicmp(ac.filename().c_str(),L"AC") ||
           !(std::ifstream(dir/L"peers.txt")>>server>>renderer) || server==renderer || !server || !renderer)return 161;
        auto data=ac/L"AppData/Local/Packages"/package/L"AC/Tencent/WeLite";
        Bridge host;
        host.manual=mode==L"native";
        if(!host.service.connect(data,server) || !host.renderer.connect(data,renderer))return 162;
        if(!host.service.send(CreateSession))return 163;
        host.readService(650);
        if(!host.open())return 164;
#ifdef WELITE_VALIDATION_ONLY
        if(mode==L"sample-pages" || mode==L"sample-commit")return host.inspectSample(mode==L"sample-commit");
        if(mode==L"word-check" || mode==L"word-learn")return host.knownWords(mode==L"word-learn");
#endif
        if(mode==L"first" || mode==L"second")return host.twoEditors(mode==L"first",data,server,renderer);
        return host.manual?host.interactive(data,server,renderer):host.exercise();
    }catch(const std::runtime_error& ex){
        const char* types[]={"reply version","preedit size","bad commit","invalid varint",
                             "invalid field length","field count","field tag","wire"};
        for(unsigned i=0;i<8;i++)if(!strcmp(ex.what(),types[i]))return 210+i;
        return 168;
    }catch(...){return 168;}
}
#endif
}
