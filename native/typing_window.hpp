// An application-local input target. Messages only go to windows created
// by this process. Automatic checks never display a window or set focus.
using Enter=bool (*)(Id,const char*,unsigned,const void*,unsigned);
using Drop=bool (*)(Id,bool,const void*,unsigned);
using Choose=void (*)(Id,const char*,unsigned,const void*,unsigned,const void*,unsigned);
using ChooseAt=void (*)(Id,const char*,unsigned,const char*,unsigned,const char*,unsigned,const void*,unsigned,const void*,unsigned,const void*);
static bool advanced(const std::atomic_uint& counter,unsigned was){
    for(int t=0;t<200 && counter==was;++t) Sleep(5);
    return counter>was;
}
struct TypingWindow{
    Id id;
    Enter enter;
    Drop drop;
    Choose choose;
    ChooseAt chooseAt;
    bool manual;
    HWND panel{},edit{},list{},pending{},heading{},note{};
    HFONT normal{},big{};
    Id stamp[2]{};
    unsigned steps=0, selected=0, available=0;
    std::wstring composing;
    std::vector<Row> current;
    std::string received;
    static LRESULT CALLBACK procedure(HWND w,UINT msg,WPARAM key,LPARAM data){
        if(msg==WM_NCCREATE){
            auto info=reinterpret_cast<CREATESTRUCTW*>(data);
            SetWindowLongPtrW(w,GWLP_USERDATA,LONG_PTR(info->lpCreateParams));
        }
        auto self=reinterpret_cast<TypingWindow*>(GetWindowLongPtrW(w,GWLP_USERDATA));
        if(self && msg==WM_KEYDOWN){
            auto status=self->process(key);
            if(status && self->manual){
                SetWindowTextW(self->note,L"本次输入未完成，请关闭后重试。");
                EnableWindow(self->panel,FALSE);
                PostMessageW(self->panel,WM_CLOSE,0,0);
            }
            return status;
        }
        if(msg==WM_DESTROY){
            if(self && self->manual)PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(w,msg,key,data);
    }
    bool open(){
        HINSTANCE instance=GetModuleHandleW(nullptr);
        WNDCLASSW cls{};
        cls.hInstance=instance;
        cls.lpszClassName=L"WeLite.Private.Typing";
        cls.lpfnWndProc=&procedure;
        cls.hCursor=LoadCursorW(nullptr,IDC_ARROW);
        cls.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);
        if(!RegisterClassW(&cls))return false;
        constexpr DWORD style=WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX;
        RECT rect{0,0,690,440};
        AdjustWindowRect(&rect,style,FALSE);
        panel=CreateWindowExW(0,cls.lpszClassName,L"WeLite  ·  离线试打",style,CW_USEDEFAULT,CW_USEDEFAULT,
                             rect.right-rect.left,rect.bottom-rect.top,nullptr,nullptr,instance,this);
        if(!panel)return false;
        auto font=[](int size){
            return CreateFontW(-size,0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,
                               CLEARTYPE_QUALITY,0,L"Microsoft YaHei UI");
        };
        normal=font(17); big=font(24);
        auto make=[&](const wchar_t* name,const wchar_t* label,DWORD flags,int x,int y,int width,int height,HFONT face){
            HWND c=CreateWindowExW(0,name,label,flags|WS_CHILD|WS_VISIBLE,x,y,width,height,panel,nullptr,instance,nullptr);
            if(c && face)SendMessageW(c,WM_SETFONT,WPARAM(face),0);
            return c;
        };
        heading=make(L"STATIC",L"拼音试打     /     仅在此窗口生效",0,22,18,645,33,big);
        edit=make(L"EDIT",L"",WS_BORDER|ES_MULTILINE|ES_AUTOVSCROLL|ES_NOHIDESEL|ES_READONLY,22,65,645,111,big);
        pending=make(L"STATIC",L"输入拼音开始试打",0,22,192,645,32,big);
        list=make(L"LISTBOX",L"",WS_BORDER|LBS_HASSTRINGS|LBS_NOINTEGRALHEIGHT|LBS_MULTICOLUMN,22,234,645,113,normal);
        note=make(L"STATIC",L"空格选首项，数字 1–9 选词，退格纠错，Esc 取消，回车换行。\r\n请用英文键盘试打。关闭即清除，请勿输入个人信息。",0,22,365,645,66,normal);
        if(!edit || !list || !pending || !heading || !note)return false;
        SendMessageW(list,LB_SETCOLUMNWIDTH,209,0);
        if(manual){
            ShowWindow(panel,SW_SHOWNORMAL);
            if(!IsWindowVisible(panel))return false;
            UpdateWindow(panel);
            SetFocus(panel);
        }
        return true;
    }
    ~TypingWindow(){
        if(panel && IsWindow(panel))DestroyWindow(panel);
        if(normal)DeleteObject(normal);
        if(big)DeleteObject(big);
    }
    DWORD display(){
        SendMessageW(list,LB_RESETCONTENT,0,0);
        unsigned i=0;
        for(auto& row:current){
            auto w=wide(row.value);
            if(w.empty() || w.size()>200)return 139;
            std::wstring item=std::to_wstring(i+1)+L"   "+w;
            if(SendMessageW(list,LB_ADDSTRING,0,LPARAM(item.c_str()))!=i++)return 139;
            if(i==9)break;
        }
        if(SendMessageW(list,LB_GETCOUNT,0,0)!=i)return 139;
        if(i)SendMessageW(list,LB_SETCURSEL,0,0);
        SetWindowTextW(pending,composing.empty()?L"输入拼音开始试打":composing.c_str());
        return 0;
    }
    void append(const std::wstring& actual,bool erase=false){
        auto end=GetWindowTextLengthW(edit);
        int start=end;
        if(erase && end>0){
            std::wstring text(end+1,L'\0');
            GetWindowTextW(edit,text.data(),end+1);
            --start;
            if(start && ((text[start]==L'\n' && text[start-1]==L'\r') ||
                         (text[start]>=0xdc00 && text[start]<=0xdfff && text[start-1]>=0xd800 && text[start-1]<=0xdbff)))--start;
        }
        SendMessageW(edit,EM_SETSEL,start,end);
        SendMessageW(edit,EM_REPLACESEL,0,LPARAM(actual.c_str()));
        SendMessageW(edit,EM_SCROLLCARET,0,0);
    }
    bool checkText(const std::wstring& expected){
        wchar_t result[512]{};
        return GetWindowTextW(edit,result,512)==int(expected.size()) && expected==result;
    }
    DWORD letter(char letter){
        const auto before=pages.load();
        stamp[1]=GetTickCount64();
        if(letter=='<'){
            if(!drop(id,true,stamp,sizeof(stamp)))return 145;
            composing.pop_back();
        }else{
            if(!enter(id,&letter,1,stamp,sizeof(stamp)))return 130;
            composing+=wchar_t(letter);
        }
        if(!advanced(pages,before))return 137;
        ++steps;
        Sleep(25);
        {
            std::lock_guard<std::mutex> guard(lock);
            current=rows;
        }
        if(composing.empty())current.clear();
        return display();
    }
    DWORD select(unsigned pos){
        if(pos>=current.size()||pos>=9)return manual?0:138;
        const auto& row=current[pos];
        if(pos && (row.id.empty() || row.value==current[0].value))return 141;
        wchar_t result[256]{};
        if(SendMessageW(list,LB_SETCURSEL,pos,0)!=pos ||
           SendMessageW(list,LB_GETTEXT,pos,LPARAM(result))<=0||
           result!=std::to_wstring(pos+1)+L"   "+wide(row.value))return 139;
        const auto prior=commits.load();
        stamp[1]=GetTickCount64();
        if(pos)chooseAt(id,row.value.data(),unsigned(row.value.size()),row.id.data(),unsigned(row.id.size()),
                        "",0,stamp,sizeof(stamp),nullptr,0,nullptr);
        else choose(id,"",0,stamp,sizeof(stamp),nullptr,0);
        if(!advanced(commits,prior))return 134;
        Sleep(35);
        {
            std::lock_guard<std::mutex> guard(lock);
            if(submissions.size()!=1 || submissions.back()!=row.value)return 135;
            received=std::move(submissions.back());
            submissions.clear();
        }
        selected=pos+1;
        available=unsigned(current.size());
        append(wide(received));
        composing.clear();
        current.clear();
        return display();
    }
    DWORD process(WPARAM key){
        if(key>='A' && key<='Z'){
            if(composing.size()>=30)return 0;
            return letter(char(key-'A'+'a'));
        }
        if(key==VK_BACK){
            if(!composing.empty())return letter('<');
            append(L"",true);
        }else if(key==VK_ESCAPE){
            while(!composing.empty())if(auto err=letter('<'))return err;
        }else if(key==VK_SPACE || (key>='1' && key<='9')){
            if(!composing.empty())return select(key==VK_SPACE?0:unsigned(key-'1'));
            append(std::wstring(1,wchar_t(key)));
        }else if(key==VK_RETURN || key==VK_OEM_COMMA || key==VK_OEM_PERIOD){
            if(!composing.empty())if(auto err=select(0))return err;
            append(key==VK_RETURN?L"\r\n":key==VK_OEM_COMMA?L"，":L"。");
        }
        return 0;
    }
    DWORD send(WPARAM k){return DWORD(SendMessageW(panel,WM_KEYDOWN,k,1));}
    DWORD interactive(){
        MSG msg{};
        BOOL got;
        while((got=GetMessageW(&msg,nullptr,0,0))>0){
            if(!manual && msg.hwnd==panel && msg.message==WM_APP+1)return 0;
            if(msg.message==WM_KEYDOWN && (msg.hwnd==panel || IsChild(panel,msg.hwnd)))msg.hwnd=panel;
            auto status=DispatchMessageW(&msg);
            if(!manual && msg.message==WM_KEYDOWN && status)return DWORD(status);
        }
        return got==0 && manual?0:150;
    }
};
