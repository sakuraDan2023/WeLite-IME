// Build as a standalone Windows console test. Redirect only this process's
// HKCU to a new volatile fixture before calling oldPreference. Never load a TIP.
#define wmain welite_profile_entry
#include "../native/DesktopProfile.cpp"
#undef wmain
#include <stdexcept>

namespace {
void require(bool ok) {
    if (!ok) throw std::runtime_error("profile preference fixture");
}
struct Fixture {
    HKEY root{};
    std::wstring name;
    bool redirected = false;
    Fixture() {
        GUID id{};
        wchar_t label[40]{};
        require(SUCCEEDED(CoCreateGuid(&id)) && StringFromGUID2(id,label,40));
        name = std::wstring(L"Software\\WeLiteFixture-") + label;
        DWORD state=0;
        require(!RegCreateKeyExW(HKEY_CURRENT_USER,name.c_str(),0,nullptr,REG_OPTION_VOLATILE,
                                KEY_ALL_ACCESS,nullptr,&root,&state));
        require(state==REG_CREATED_NEW_KEY);
    }
    void use() {
        require(!RegOverridePredefKey(HKEY_CURRENT_USER,root));
        redirected=true;
    }
    ~Fixture() {
        if (redirected) RegOverridePredefKey(HKEY_CURRENT_USER,nullptr);
        RegCloseKey(root);
        RegDeleteTreeW(HKEY_CURRENT_USER,name.c_str());
    }
    void make(const std::wstring& sub, const wchar_t* key=nullptr, DWORD value=0) {
        HKEY k{};
        require(!RegCreateKeyExW(root,sub.c_str(),0,nullptr,REG_OPTION_VOLATILE,
                                KEY_ALL_ACCESS,nullptr,&k,nullptr));
        auto err=key?RegSetValueExW(k,key,0,REG_DWORD,
                       reinterpret_cast<const BYTE*>(&value),sizeof(value)):ERROR_SUCCESS;
        RegCloseKey(k);
        require(err==ERROR_SUCCESS);
    }
};
void expect(bool allowed) {
    for (REGSAM bits:{KEY_WOW64_32KEY,KEY_WOW64_64KEY})
        require(desktop::oldPreference(bits)==allowed);
}
}
int main() {
    try {
        Fixture reg;
        reg.use();
        const std::wstring parent=std::wstring(swtest::path)+L"\\LanguageProfile\\0x00000804";
        const std::wstring leaf=parent+L"\\"+swtest::profileName;
        expect(true);
        reg.make(parent);
        expect(true);
        reg.make(leaf);
        expect(true);
        reg.make(leaf,L"Enable",0);
        expect(true);
        reg.make(leaf,L"Enable",1);
        expect(true);
        reg.make(leaf,L"Enable",2);
        expect(false);
        reg.make(leaf,L"Enable",1);
        reg.make(leaf,L"Other",1);
        expect(false);
        require(!RegDeleteTreeW(reg.root,leaf.c_str()));
        reg.make(parent+L"\\DifferentProfile");
        expect(false);
        puts("8 profile states verified in both registry views");
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr,"%s\n",e.what());
        return 1;
    }
}
