// A registration-free text service for one test window only. There is no
// DllRegisterServer. The test executable supplies its own focused editor and
// consumes the text synchronously. No system hooks, network, storage or logs.
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include "switch_ids.hpp"
#include <new>
namespace {
using Filter=BOOL(WINAPI*)(UINT,BOOL);
thread_local HWND editor{};
thread_local Filter key{};
thread_local unsigned starts=0,stops=0;
thread_local unsigned visits=0;
thread_local ITfKeyEventSink* current{};
LONG objects=0;
bool host(){
    wchar_t file[MAX_PATH]{};
    auto count=GetModuleFileNameW(nullptr,file,MAX_PATH);
    auto name=wcsrchr(file,L'\\');
    return count && count<MAX_PATH && name && !_wcsicmp(name+1,L"WeLitePad.exe");
}
bool focused(){
    if(!editor || !key || GetFocus()!=editor || !IsWindowVisible(editor))return false;
    auto top=GetAncestor(editor,GA_ROOT);
    wchar_t name[64]{};
    return top && GetClassNameW(top,name,64) &&
           !wcscmp(name,L"WeLite.Trial.Pad") && GetWindowThreadProcessId(editor,nullptr)==GetCurrentThreadId();
}
class Tip final : public ITfTextInputProcessor,public ITfKeyEventSink{
    LONG refs=1;
    ITfKeystrokeMgr* km=nullptr;
    TfClientId cid{};
public:
    Tip(){InterlockedIncrement(&objects);}
    ~Tip(){if(km)km->Release();InterlockedDecrement(&objects);}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id,void** out) override {
        if(!out)return E_POINTER;
        *out=nullptr;
        if(id==IID_IUnknown || id==__uuidof(ITfTextInputProcessor))*out=static_cast<ITfTextInputProcessor*>(this);
        else if(id==__uuidof(ITfKeyEventSink))*out=static_cast<ITfKeyEventSink*>(this);
        else return E_NOINTERFACE;
        AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override {return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release() override {auto n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE Activate(ITfThreadMgr* tm,TfClientId id) override {
        if(!tm || !host() || !editor || km || current)return E_UNEXPECTED;
        auto hr=tm->QueryInterface(IID_PPV_ARGS(&km));
        if(FAILED(hr))return hr;
        cid=id;
        hr=km->AdviseKeyEventSink(cid,this,TRUE);
        if(FAILED(hr)){km->Release();km=nullptr;return hr;}
        current=this;
        ++starts;return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Deactivate() override {
        if(km){
            current=nullptr;
            auto manager=km;km=nullptr;
            manager->UnadviseKeyEventSink(cid);
            manager->Release();++stops;
        }
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnSetFocus(BOOL)override{return S_OK;}
    HRESULT consume(WPARAM vk,BOOL* eaten,BOOL preview){
        ++visits;
        if(!eaten)return E_POINTER;
        *eaten=FALSE;
        if(km && focused() && vk<128 && !(GetKeyState(VK_CONTROL)&0x8000) &&
            !(GetKeyState(VK_MENU)&0x8000) && !(GetKeyState(VK_LWIN)&0x8000) &&
            !(GetKeyState(VK_RWIN)&0x8000))*eaten=key(UINT(vk),preview);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE OnTestKeyDown(ITfContext*,WPARAM vk,LPARAM,BOOL* e)override{return consume(vk,e,TRUE);}
    HRESULT STDMETHODCALLTYPE OnKeyDown(ITfContext*,WPARAM vk,LPARAM,BOOL* e)override{return consume(vk,e,FALSE);}
    HRESULT STDMETHODCALLTYPE OnTestKeyUp(ITfContext*,WPARAM,LPARAM,BOOL* e)override{*e=FALSE;return S_OK;}
    HRESULT STDMETHODCALLTYPE OnKeyUp(ITfContext*,WPARAM,LPARAM,BOOL* e)override{*e=FALSE;return S_OK;}
    HRESULT STDMETHODCALLTYPE OnPreservedKey(ITfContext*,REFGUID,BOOL* e)override{*e=FALSE;return S_OK;}
};
class Factory final:public IClassFactory{
    LONG refs=1;
public:
    Factory(){InterlockedIncrement(&objects);}
    ~Factory(){InterlockedDecrement(&objects);}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id,void** out)override{
        if(!out)return E_POINTER;
        *out=nullptr;
        if(id!=IID_IUnknown && id!=IID_IClassFactory)return E_NOINTERFACE;
        *out=static_cast<IClassFactory*>(this);AddRef();return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef()override{return InterlockedIncrement(&refs);}
    ULONG STDMETHODCALLTYPE Release()override{auto n=InterlockedDecrement(&refs);if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock)override{
        if(lock)InterlockedIncrement(&objects);else InterlockedDecrement(&objects);
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* external,REFIID id,void** out)override{
        if(external)return CLASS_E_NOAGGREGATION;
        auto tip=new(std::nothrow) Tip();
        if(!tip)return E_OUTOFMEMORY;
        auto hr=tip->QueryInterface(id,out);tip->Release();return hr;
    }
};
}
extern "C" __declspec(dllexport) BOOL WINAPI PadEditor(HWND target,Filter filter){
    if(!host() || (target && GetWindowThreadProcessId(target,nullptr)!=GetCurrentThreadId()))return FALSE;
    editor=target;key=filter;return TRUE;
}
extern "C" __declspec(dllexport) unsigned WINAPI PadActivations(){return starts-stops;}
extern "C" __declspec(dllexport) unsigned WINAPI PadVisits(){return visits;}
// Caller can exercise only the instance Windows activated in this thread.
extern "C" __declspec(dllexport) ITfKeyEventSink* WINAPI PadSink(){
    if(!current||!focused())return nullptr;
    current->AddRef();return current;
}
extern "C" __declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(){return objects?S_FALSE:S_OK;}
extern "C" __declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID c,REFIID id,void** out){
    if(c!=swtest::cls || !host())return CLASS_E_CLASSNOTAVAILABLE;
    auto f=new(std::nothrow) Factory();
    if(!f)return E_OUTOFMEMORY;
    auto hr=f->QueryInterface(id,out);f->Release();return hr;
}
