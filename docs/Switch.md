# Windows 离线试打与系统切换记录

本文记录 Windows 11 x64 22631 上的临时注册试验。**此阶段独立窗口内打字通过，Win + 空格切换未通过。** 当时原版仍然安装，试验注册和临时容器均已撤销。后续[桌面安装版](Desktop.md)已通过系统切换。

## 可复制的离线包

- 本机启动解压版 WeLite.exe（本地生成）。复制到其他电脑时用完整压缩包（本地生成），解压到独立目录，双击 `WeLite.exe`。无需安装 Python。已在这台电脑以普通用户验证，尚未在第二台 Windows 电脑验证。
- 用英文键盘在独立窗口输入 `nihao`，空格提交“你好”。继续输入 `shi`，按 2 选“时”。关闭编辑窗口，等控制台退出。只用虚构测试词，每次启动均建立空白临时资料。
- 文件大小为 196,535,716 字节。此次归档的 SHA-256 为 `35a1fccc53516f4e7f6e262f768dd102216ddda48f2d6d4cf0e86c02044b77c2`。可运行 `Get-FileHash .\dist\WeLite-Offline-3.0.3.11-x64.zip` 核对。重新构建启动器后散列可能变化，以本次构建报告（本地生成）为准。
- 归档共 55 个文件。构建脚本核验离线基线的 649 个文件，再从中取 14 个输入及显示依赖、2 个架构的文本服务核心、33 个内置词库及模型文件。另有 4 个测试程序或组件、说明和启动器。启动器逐一检查其他 54 个文件，解压后添加陌生文件的反向测试已通过。
- 没有 `welite_update.exe`、Flutter 设置资源、配对界面、独立文件传输模块、个人词库、用户配置或令牌。控制台与编辑窗口本身是本机程序，精简输入服务、候选窗和对应的客户端在无网络能力的 AppContainer 中运行。保留了原生界面与引擎加载所需的 `ime_net.dll`、`wcwss.dll`、`XNet.dll` 等依赖。未证明所有非打字代码或遥测路径都已删除，也未以这轮试打测量常驻内存。
- 这个包不提供跨设备同步。[个人词库与常用语的双向同步](Acceptance.md)在保留设置宿主的 `side2-local-trial-config` 构建上完成。联网测试的临时资料不参与离线构建。

## 已验证的路径

| 入口 | 检查和结果 |
|---|---|
| `WeLite.exe` | 通过默认入口启动，向本次临时进程的原生试打窗口投递固定按键，两次读回分别为“你好”和“你好时”。窗口正常关闭，启动器退出码 0，临时容器已清理。 |
| `WeLite.exe --test` | 解压后跑通原生候选窗、两个独立试打进程、Windows 激活的文本服务对象回调。直接调用回调这一项不经过 Windows 的按键分发。 |
| `WeLite.exe --focus` | 在前台试打窗口，Windows 分发 10 个固定按键，共触发 20 次测试及按键回调。候选窗完成 2 次选择，编辑框读回“你好时”。退出时核对本线程键盘布局和容器清理。 |
| `.\scripts\Start-WeLite.cmd --tsf-test` | 在开发目录的完整离线副本对比直连与回调，见离线结果（本地生成）。 |
| `.\scripts\Start-WeLite.cmd --tsf` | 在开发目录复测前台分发，见前台结果（本地生成）。 |

Windows 文本服务框架（TSF）试验采用专用编辑器 `WeLitePad.exe` 与自建 `WeLiteTrialTip.dll`。程序使用[免注册 COM 清单](https://learn.microsoft.com/en-us/windows/win32/sbscs/creating-registration-free-com-objects)和 [RegisterProfile](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofilemgr-registerprofile) 的本进程模式。输入服务和原生候选窗仍使用精简副本。测试组件只绑定同进程、同线程的专用编辑框。自动试验只接受当前预设的测试按键，未安装键盘钩子。

第一次失败时，窗口内部已有焦点，但 TSF 线程没有前台焦点。激活窗口后又观察到中文布局变成英文，文本服务实例数从 1 降到 0。现在先核对前台和线程焦点，再复查试打线程的中文布局与文本服务。通过 [ITfMessagePump](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nn-msctf-itfmessagepump) 取得本窗口预设消息，经 [TestKeyDown](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfkeystrokemgr-testkeydown) 和 [KeyDown](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfkeystrokemgr-keydown) 分发。最终文字由专用编辑器写入自身。尚未实现任意应用的文档编辑接口，未验证其他应用里的物理键盘输入。

## 系统切换试验

后续只读分析已核对原厂安装包及本机注册结果。见[安装流程和差异对照](Installation.md)，其中区分了进程内激活、用户启用、机器默认启用与默认输入法选择。

[文本服务注册](https://learn.microsoft.com/en-us/windows/win32/tsf/text-service-registration)、[系统列表](https://learn.microsoft.com/en-us/windows/win32/tsf/installlayoutortip)和桌面菜单的结果分别核对。系统试验不随离线包分发。

| 对照 | 观察到的事实 |
|---|---|
| 仅临时键盘元数据 | 第一次 UAC 返回取消。后来收到用户确认后重测，系统已建立指定类别和中文配置。首次在启用前查询失败，改为核对精确的类别、配置与名称后再启用。 |
| 键盘类别与列表 | `Get-WinUserLanguageList` 出现测试配置并保留原列表。用户的 Win + 空格截图仅显示原版和英文。 |
| 增加桌面系统托盘类别 | [托盘支持类别](https://learn.microsoft.com/en-us/windows/win32/tsf/predefined-category-values)对应的能力位为 `0x20000`。用户仍看不到测试项，普通进程直接请求激活返回 `0x80004005`。 |
| 当前用户临时 COM | 将专用试打 DLL 临时映射到独立类标识，原版和厂商 DLL 没有被重注册。试打窗口在等待期间未观察到有效切入。用户侧是否看到这一轮的菜单未单独确认。 |
| 显式启用的进程对照 | 同一注册期，普通诊断进程调用 [EnableLanguageProfile](https://learn.microsoft.com/en-us/windows/win32/api/msctf/nf-msctf-itfinputprocessorprofiles-enablelanguageprofile)，再调用按进程激活，返回 0，按键盘类别回读选中测试配置。另一新进程仍回读 `dwFlags=0`。该诊断不验证上屏。 |

`IsEnabledLanguageProfile` 在本机对未安装的对照项也曾返回真，无法单独用于验收。验收要求在系统菜单中实际选择、试打窗口独立观测到键盘类别与服务实例、完成按键提交，并核对回滚。仍需查明新进程未得到启用标记的原因。目前不能推断是系统缓存、兼容性过滤、类可见性还是其他原因。没有改全体用户的默认启用状态，没有声称支持未经验证的应用模型，也没有重启桌面进程。

临时试验由 `Test-WeLiteSwitch.ps1` 从普通 PowerShell 启动，只有固定元数据助手请求 UAC。`-UserCom` 另启当前用户的短时守护程序，锁定并核对专用 DLL。等待试打 90 秒，用户 COM 和元数据分别设置 150 秒和 180 秒清理时限。`EnableTrial.cpp` 为单独的诊断程序，只在当前用户 COM 对照和匹配的试验事件存在期间运行。试验完成后状态核对如下。

- 用户 COM 和机器元数据清理退出码均为 0。32、64 位视图中当前用户和机器的试验类及 TSF 注册项均不存在。
- 默认输入法和用户键盘列表顺序与开始前一致。原版四个进程保持原有进程号。新进程仅枚举到原版对照，临时容器和试验进程数为 0。
- 同步设备组未改动。没有从已登录的微信输入法提取任何账户状态。

## 本机复建

在项目目录用 PowerShell 和现有编译工具运行。`dist` 下的原始程序、离线副本、工具与生成文件不提交到 Git。重新编译后应先核对二进制与固定散列，再运行启动器。

```powershell
g++.exe -std=c++17 -Os -static -shared '-Wl,--no-insert-timestamp' '-Wl,--out-implib,dist\libWeLiteTrialTip.a' -o dist\WeLiteTrialTip.dll native\TrialTip.cpp -lole32 -luuid
windres.exe -I native -i native\TrialPad.rc -O coff -o dist\TrialPad.res
g++.exe -std=c++17 -O1 -DWELITE_SWITCH_PAD -municode -static '-Wl,--no-insert-timestamp' -o dist\WeLitePad.exe native\local_probe.cpp dist\TrialPad.res -luserenv -ladvapi32 -lole32 -lshell32 -luuid -lgdi32
$env:PYTHONPATH = 'tools;tests;dist\audit-tools'
python -B tools\build_offline_trial.py
```

构建脚本只从固定文件清单读取输入。它会在临时目录解压产物，逐文件校验散列并执行 `--test`，通过后更新输出。`--focus` 与默认交互入口在已解压副本另行实测。
