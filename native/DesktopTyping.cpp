// Exercise a normal Windows text box. No vendor calls, clipboard, keyboard
// hooks or synthetic text. Only compare this editor with a public fixture.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include "switch_ids.hpp"
#include <richedit.h>
using namespace swtest;

static HWND frame, edit, status;
static HFONT font;
static bool matched=false;
static bool wordTrial=false;
static LRESULT CALLBACK proc(HWND h,UINT m,WPARAM wp,LPARAM lp) {
    if(m==WM_DESTROY){PostQuitMessage(0);return 0;}
    return DefWindowProcW(h,m,wp,lp);
}
static HWND control(PCWSTR cls,PCWSTR value,int y,int height,DWORD style=0){
    auto h=CreateWindowExW(0,cls,value,WS_CHILD|WS_VISIBLE|style,22,y,590,height,
                           frame,nullptr,GetModuleHandleW(nullptr),nullptr);
    SendMessageW(h,WM_SETFONT,WPARAM(font),TRUE);
    return h;
}
static int run(){
    TSF tsf;
    if(!tsf.mgr)return 2;
    tsf.inspect("initial",true);
    TF_INPUTPROCESSORPROFILE installed{};
    if(tsf.mgr->GetProfile(1,lang,cls,profile,nullptr,&installed)!=S_OK ||
       !own(installed)||!(installed.dwFlags&2))return 2;
    WNDCLASSW c{};
    c.lpfnWndProc=proc;c.hInstance=GetModuleHandleW(nullptr);
    c.lpszClassName=L"WeLite.DesktopTypingTest";
    c.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    c.hbrBackground=HBRUSH(COLOR_WINDOW+1);
    if(!RegisterClassW(&c))return 3;
    auto rich=LoadLibraryExW(L"msftedit.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!rich)return 4;
    font=CreateFontW(-19,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,
                     CLEARTYPE_QUALITY,0,L"Microsoft YaHei UI");
    frame=CreateWindowW(c.lpszClassName,L"WeLite 精简版 · 系统切换与打字验收",
                        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU, CW_USEDEFAULT,CW_USEDEFAULT,
                        660,272,nullptr,nullptr,c.hInstance,nullptr);
    if(!frame)return 5;
    control(L"STATIC",wordTrial ? L"切换到 WeLite，在下方连续输入 lanzhuxinghe。\n有「岚竹星禾」才选择整词，否则按 Esc 取消并关窗。" :
            L"在下方点一下，按 Win + 空格选择「WeLite 精简版」。\n输入 nihao，按空格选「你好」。只需试打这两个字。",15,63);
    edit=control(MSFTEDIT_CLASS,L"",85,61,WS_TABSTOP|WS_BORDER|ES_MULTILINE);
    if(!edit)return 6;
    SendMessageW(edit,EM_EXLIMITTEXT,0,32);
    status=control(L"STATIC",L"等待切换",165,42);
    ShowWindow(frame,SW_SHOWNORMAL);
    if(!IsWindowVisible(frame))ShowWindow(frame,SW_SHOW);
    SetForegroundWindow(frame);SetFocus(edit);
    bool selected=false;
    const auto start=GetTickCount64();
    auto until=start+300000;
    const wchar_t* expected=wordTrial?L"岚竹星禾":L"你好";
    while(GetTickCount64()<until&&IsWindow(frame)){
        pump(50);
        if(!IsWindow(frame))break;
        TF_INPUTPROCESSORPROFILE p{};
        bool ownTip=tsf.mgr->GetActiveProfile(keyboard,&p)==S_OK&&own(p);
        if(ownTip!=selected){
            selected=ownTip;
            printf("own profile active=%d\n",selected);fflush(stdout);
            if(!matched)SetWindowTextW(status,selected?L"已切入 WeLite。请试打。":L"等待切换到 WeLite");
        }
        if(!ownTip)continue;
        if(!matched&&GetWindowTextLengthW(edit)==int(wcslen(expected))){
            wchar_t value[10]={};
            if(GetWindowTextW(edit,value,10)==int(wcslen(expected))&&!wcscmp(value,expected)){
                matched=true;
                SetWindowTextW(status,L"已收到预定样本，验证通过。");
                puts("sample match=1");fflush(stdout);
                until=GetTickCount64()+5500;
            }
        }
    }
    if(IsWindow(frame))DestroyWindow(frame);
    DeleteObject(font);
    return matched?0:7;
}
int wmain(int argc,wchar_t**argv){
    wordTrial=argc==2&&!wcscmp(argv[1],L"--word");
    if(argc>1&&!wordTrial)return 1;
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||FAILED(OleInitialize(nullptr)))return 1;
    auto result=run();
    OleUninitialize();
    return result;
}
