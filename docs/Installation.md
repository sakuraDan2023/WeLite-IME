# 微信输入法 3.0.3.11 的 Windows 安装与切换

在 Windows 11 x64 22631 上只读核对原版。**原版通过机器级的双架构入口、文本服务注册和用户启用流程接入系统。** 早期临时试验仅做到配置可枚举。后续[桌面安装版](Desktop.md)已用独立标识完成机器级安装，通过 Win + 空格切换并在普通编辑框提交文字。

有两个容易混淆的动作。Windows 需要能识别、加载并启用相应的键盘配置，安装程序可以完成这些工作。用户是否把它选为默认输入法，是另一项偏好。现有证据不能说明必须使用腾讯的安装程序，也不能说明改默认设置就能修复菜单。

## 证据范围

| 来源 | 直接确认 | 限制 |
|---|---|---|
| 本机 `WeTypeSetup_3.0.3.11_3.exe` | 腾讯 Authenticode 签名状态为 Valid。SHA-256 为 `7ec49332039ab4c049191b66558f4568d5e33c35d97439ac02a64f1d69ad8f3a`。读取 NSIS 的两个安装节、2,987 条指令和嵌入的 PE 文件。 | 只做静态分析，未执行安装程序。调用点能说明程序会尝试什么，不能说明每次安装都成功执行了它。 |
| 当前已安装的 3.0.3.11 | 19 项核对结果（本地生成）全部匹配，包括机器级 COM 映射、TSF 类别、资源、安装路径、启用值、系统核心清单和文件内容。 | 机器现状不保留每个步骤的时间与返回值。两个注册表视图可能共享部分 TSF 数据。 |
| 本机 2026 年 11 月 24 日安装记录 | 记录的目标是 **3.0.2.44**，`bNewInstall=1`。系统核心准备退出码 0，随后 x86 和 x64 注册退出码各为 0，再记录服务安装和启动、设置输入法开始和结束。 | 只作为较早版本的执行顺序对照。没有据此推定 3.0.3.11 的升级步骤或每个 API 的返回值。未把日志、账号状态或个人数据写入项目。 |
| [上轮临时试验](Switch.md) | 试验配置能出现在用户列表。用户两次确认实际菜单只有原版和英文。加入用户级 COM 后，观察窗口未收到有效切入。单独在同一进程内显式启用再激活可回读选中。 | 新进程仍回读 `dwFlags=0`，未完成跨应用验收。 |

## 从安装包到键盘

下表中的指令序号从 0 开始。插件地址是 `WeChatInstallDll.dll` 内的 RVA，入口 DLL 的地址另列。核对了 [NSIS 文件结构](https://github.com/kichik/nsis/blob/master/Source/exehead/fileform.h)和[执行器](https://github.com/kichik/nsis/blob/master/Source/exehead/exec.c)中的指令语义。此处的序号、布局和地址只适用于已校验的这个文件。

| 顺序 | 行为 | 可复核证据 |
|---|---|---|
| 1 | 安装器检查原安装路径和系统目录，处理正在使用的入口文件，并准备停止原服务。静默和界面分支都有安装入口。 | NSIS 1423、2130 指向路径检查。2734、2739 查询系统目录，2770、2776 为文件改名调用，2867 调用 `StopService`。不同体系结构走不同分支。 |
| 2 | 首个安装节释放版本目录和内核目录。`wetype_installer.exe` 是其中一个文件，另有选择 `WeTypeSetup_*.exe` 和下载更新的代码。 | 安装节始于 129。170 为安装助手，173 为管理服务，178、179 为两个入口，864、866 为 x64、x86 核心。安装助手 `0x6C10` 所在函数引用多个安装包名称和下载错误分支。 |
| 3 | 第二安装节先准备系统核心，通过后发布当前版本，写入安装路径和配置。 | 安装节始于 2920。2924 调用 `PrepareSystemCore`，插件 `0x5ADC7F` 传入 `prepare-system-core`，调用管理服务程序。2926 按返回值分支，失败路径有 `InstallFailed` 和中止，成功路径有 2958、2965、2971 的注册表与 INI 操作。 |
| 4 | 安装后处理分支按架构部署入口，先后通过系统注册工具调用 x86 和 x64 入口 DLL 的注册逻辑。 | 插件 `0x5A3C69` 调用 `0x59ED40`，该函数先检查系统核心准备结果。`0x5A208A` 调用 `0x5AC320`，其中 `0x5AC397` 引用 `regsvr32.exe`，`0x5AC5A2`、`0x5AC66E` 对应两个架构的注册调用。 |
| 5 | 插件安装并启动管理服务，检查结果并提交准备好的入口替换。 | `0x5A20FB` 调用 `0x5ADE30`。`0x5ADEB8` 对应已准备系统核心的安装分支，`0x5ADF5B` 对应启动。`0x5A210F` 是服务安装失败后停止后续动作的分支，`0x5A214D` 处理提交。 |
| 6 | 安装后处理成功，工作线程进入输入法启用与默认项设置。 | `0x5A3C75` 检查结果，失败路径提前返回。成功路径 `0x5A3D0E` 调用 `0x5AE230`。另有 `SetCurrentIME` 导出也调用这一函数，不能据此认定执行了两次。 |

插件 SHA-256 为 `ec586d0bfa80dbdbdc3e3c9c4ba63a349305588a7d66ad9233864154f3d82350`。它与 `wetype_update.exe` 及 `wetype_installer.exe` 是三个不同的程序模块。脚本还另行处理设置入口、快捷方式和防火墙选项。没有证据表明为了显示键盘，精简版必须照搬这些附加动作。

## 入口 DLL 注册了什么

在本机，`C:\Windows\System32\wetype_tip.dll` 对应包内 x64 入口，`C:\Windows\SysWOW64\wetype_tip.dll` 对应 x86 入口，两者签名有效且与包内文件逐字节一致。两个架构的机器级 COM 都采用 Apartment 线程模型，分别指向对应入口。原版的类标识是 `{86598FB9-66A2-463E-B9C2-AEB906D477AD}`，中文配置为 `{607FDF85-FCC8-4DBD-A365-41296F980C9C}`，语言为 `0x0804`。这些标识只用于核对原版。

| 操作 | x64 入口 | x86 入口 |
|---|---|---|
| `DllRegisterServer` | `0x6B40` | `0x6780` |
| 注册本架构 COM 类，写入入口路径和线程模型 | `0x6B92 → 0x1E400` | `0x67CD → 0x18D10` |
| 注册文本服务及语言配置 | `0x6BA4 → 0x1E940` | `0x67E3 → 0x19130` |
| 注册 TSF 类别 | `0x6BAF → 0x1E740` | `0x67F1 → 0x19050` |

在 x64 的配置函数中，`0x1E9BD` 调用 `Register`，`0x1EA7D` 调用 `AddLanguageProfile`，随后通过扩展接口设置显示名称资源，资源 ID 为 102。原版结果为 `Description=WeType`、图标索引 0，显示名称指向系统入口 DLL 中的本地化资源。详见[微软文本服务注册说明](https://learn.microsoft.com/en-us/windows/win32/tsf/text-service-registration)和[接口定义](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/msctf.h)。

x64 注册函数引用的七个类别与系统记录完全对应。它还通过取消注册接口处理安全模式类别，后者没有出现在本机七项中。[微软预定义类别说明](https://learn.microsoft.com/en-us/windows/win32/tsf/predefined-category-values)和[类别常量](https://github.com/microsoft/windows-rs/blob/master/crates/libs/windows/src/Windows/Win32/UI/TextServices/mod.rs)用于核对标识。

| 类别简写 | 原版声明 | 上轮试验 |
|---|---|---|
| KEYBOARD | 键盘输入服务 | 有 |
| SYSTRAYSUPPORT | 支持系统托盘 | 后两轮有 |
| DISPLAYATTRIBUTEPROVIDER | 提供显示属性 | 无 |
| COMLESS | 支持免 COM 模式 | 无 |
| INPUTMODECOMPARTMENT | 支持输入模式状态 | 无 |
| UIELEMENTENABLED | 支持 TSF 界面元素 | 无 |
| IMMERSIVESUPPORT | 支持相应 Windows 应用环境 | 无 |

类别是能力声明。不能根据两份清单的差异直接认定缺哪一项就会被菜单过滤。试验窗口的免注册 COM 清单也不能证明已实现 TSF 的 COMLESS 能力。

本机还存在 `System32\wetype_system_core_manifest.v1`，其中的版本化核心与安装包 x64 核心一致。两个系统目录中的 `wetype_config.ini` 均记录当前版本和两个安装路径。入口 DLL 的 `0x7310` 构造核心路径，`0x13180` 所在函数在 `0x1377B` 调用 `LoadLibraryExW`。管理服务 `WeType Management Service` 当前为自动启动、正在运行。它参与原厂安装流程，仅凭这一点无法断定每次切换都需要它常驻。

## 注册、启用和默认选择

安装插件 `0x596B50` 查询系统版本。版本查询成功且系统至少为 6.2 时，`0x5AE2A9` 调用 `0x5B1300`。在本机 Windows 11 对应的这条路径上，可定位到以下操作。表中描述程序尝试的动作，未在本轮执行。

| 插件 RVA | 原版请求 | 与临时试验的差异 |
|---|---|---|
| `0x5B1606` | [InstallLayoutOrTip](https://learn.microsoft.com/en-us/windows/win32/tsf/installlayoutortip) 加入用户输入列表 | 试验也做过，列表中能找到新项 |
| `0x5B1647` | [SetDefaultLayoutOrTip](https://learn.microsoft.com/en-us/windows/win32/tsf/setdefaultlayoutortip) 设置当前用户默认输入项 | 试验保留原偏好 |
| `0x5B1735` | [ActivateProfile](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofilemgr-activateprofile) 请求激活。立即数 `0x30000000` 包含进程和当前桌面会话两位 | 先前诊断仅用进程位 `0x10000000`，菜单验收窗口只观测用户切入 |
| `0x5AE2C8` | [EnableLanguageProfile](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofiles-enablelanguageprofile) 对当前用户启用 | 另开诊断进程验证过，进程内有效 |
| `0x5AE2E5` | [EnableLanguageProfileByDefault](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofiles-enablelanguageprofilebydefault) 对所有用户默认启用该配置 | 试验没有执行。原版机器配置 `Enable=1`，当时测试项 `Enable=0` |
| `0x5AE300` | [SetDefaultLanguageProfile](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofiles-setdefaultlanguageprofile) 设置该语言默认配置 | 试验没有执行 |

**当前最重要的判断**是原版能被新进程识别，试验中的启用结果没有在新进程重现。机器启用值、入口可见范围、应用兼容能力和当前桌面状态都存在差异。只有同进程激活已得到证实，现有数据无法确定哪项是菜单缺失的唯一原因。

## 对精简版安装的影响

1. 先为精简版实现可由独立应用加载并完成文档编辑的 TSF 服务。现有 `WeLiteTrialTip.dll` 明确只接受专用试打器，即使菜单显示它，也无法直接在记事本中打字。
2. 沿用独立类标识、配置标识、目录和进程通信名称。分别验证 64 位和 32 位入口可用，在全新进程核对枚举、启用、激活和提交。保留用户的默认选择。涉及全体用户或桌面范围的变化应另行在隔离环境验证。
3. 安装与卸载都应只管理自己的文件和注册项。原包卸载脚本包含 `DeleteAllProfileCache`、`DeleteWetypeRegKey`、`UninstallService` 和 `UnRegSvr32Dll` 等分支。直接复用它会使原版资料和注册项面临风险。原版安装脚本也会检查旧目录、停止服务和替换同名入口，不宜直接用来并装。
4. 将菜单出现、外部应用选词上屏、原版切回、重启后保留和卸载复原分别验收。词库与常用语同步沿用[独立联网验收](Acceptance.md)，不把任何配对凭据放入安装包。

## 只读复核

在项目目录运行。脚本只从固定散列的安装包读取并在内存中解压选定区块，使用 `pefile` 和 `iced_x86` 对照指令，不加载厂商模块。`--host` 额外核对固定的机器注册项与程序文件，不读取个人资料和日志。程序未调用安装或注册接口。原版升级后出现差异时应保留差异信息，重新确认版本。

```powershell
$env:PYTHONPATH = 'tools;tests;dist\audit-tools'
python -B tools\verify_install_chain.py
python -B tools\verify_install_chain.py --host
python -B -m unittest -q test_install_chain
```

测试在内存里更改样本副本的激活范围与类别标识，确认检查会拒绝不同结果。安装包、日志和生成的本机检查结果都不随 Git 分发。
