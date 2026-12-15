# 微信输入法 3.0.3.11 精简实验

这是早期实验计划。完成的退出实验、后续发现及判决见 [Reverse-Inventory.md](Reverse-Inventory.md)。原版已自行拉起 update，不能从这次实验确认独立打字。不建议重复在工作系统上结束它。

当时的 Windows x64 实验包内含原版安装程序，尚未对原程序做删减。公开源码仓库不含该包。不要在工作系统上覆盖安装旧版本。测试时使用无私人数据的独立 Windows 虚拟机，安装前保留快照。

## 原版观察结果

| 组件 | 本机证据 | 处理建议 |
|---|---|---|
| 系统目录 wetype_tip.dll 和 WetypeCore 下的 wetype_tip_core.dll | 中文 TSF 配置指向前者，Explorer 同时加载了两者，x86 和 x64 文件均有有效签名 | 保留两套，单测 32 位和 64 位应用 |
| wetype_server | 文件说明为微信输入法引擎，创建 wetype.server.window，映射 21 项内置资源 | 保留 |
| wetype_renderer | 创建 WeType.NativeCandidate.Direct2D.v2 和 Decoration.v2 | 保留候选框 |
| wetype_update | 父进程 Explorer，本次会话启动 server。创建 wetype.flutter.setting、wetype.statusbar.window 和 AboutWindow | 优先测试退出。设置、托盘、启动和恢复能力需分开验收 |
| WeType Management Service | 系统自动启动，约 1 MiB，运行时间长于本次桌面会话 | 保留至完成登录、重启和修复测试 |

注册位置为 HKLM\SOFTWARE\Microsoft\CTF\TIP\{86598FB9-66A2-463E-B9C2-AEB906D477AD}，语言配置为 0x00000804 下的 {607FDF85-FCC8-4DBD-A365-41296F980C9C}。输入接口存在于安装目录外，直接复制 Program Files 不能完成安装。

## 如何判断组件是否可以去掉

运行 `./Get-WeTypeImports.ps1` 可检查普通导入和延迟导入。只列出安装目录中有同名文件的依赖，不覆盖运行中动态加载、进程通信或系统 DLL 的实际搜索位置。

* server → libwxhld → tensorflowlite_c、XNet、ime_net。server 和 renderer 还直接导入 wetap_business，后者导入 ime_net。保留这些文件，即使目标是离线输入。
* update → flurry → WXP2PTransfer。update 直接导入 Flutter、录音、Sentry、WebView 等插件，WebView 插件再导入 WebView2Loader。保留 update 时不能直接抽走这些依赖。加载插件本身不能证明录音或传输发生过。
* update 和 server 共享 heif、CrashRpt1500、wetap_business 等库。即使以后能取消 update 常驻，也不应删除共享库。
* flutter_datas 占用约 34.82 MiB 磁盘，包含候选、设置、传输、翻译、升级、语音资源。voice_engine 仅约 0.08 MiB。删除目录的磁盘收益不能当作内存收益。
* BuildIn 约 224.53 MiB，32 个文件与本地 index.json 的 MD5 一致。运行 `./Get-WeTypeMaps.ps1` 仅查询 server 和 update 位于程序目录内的数据文件映射。它不读取进程内存内容。重复映射会累计，映射长度不代表实际占用。
* 本次未看到映射的文件为 tts、ln2py、prism_v2、md、swbdnc、nnrkvpc、swbd86、nnrkpc、swbd98、lmcnmac 对应的 bin 文件及 cell_dict.n7k.zh。也可能通过普通文件读取、已解除映射或按需加载，暂不删除。

## 分阶段验收

1. 在 64 位 Windows PowerShell 的普通用户会话运行 `./Test-WeTypeUpdate.ps1`。默认只检查签名、散列和进程。运行 `./Measure-WeType.ps1 -Samples 1` 留下基线。
2. 在测试桌面结束传输、保存工作，选中微信输入法。运行 `./Test-WeTypeUpdate.ps1 -RunTest`。先输入 nihao 选“你好”，按提示输入 STOP 才会结束当前会话的 update 一次。过程中保持终端打开，测试后脚本尝试恢复。若意外中断或恢复失败，保存工作并注销后重新登录。
3. 短句只是初筛。第二次输入时核实候选框、翻页、退格、数字选词、中文标点、中英文切换和新开记事本输入，最后再在终端上屏“你好”。记录进程是否回归。脚本只在几个时间点检查进程，无法排除中间快速启动又退出，也不能识别其他输入法代打。
4. 在独立虚拟机中用快照分别验证正常登录、缺少 update 时冷启动、引擎退出后再激活、切换账户和重启。先保留原始文件，逐项对照，任何输入失败都恢复快照。热退出成功不能证明冷启动安全。
5. 只有经过上述验证，才把通过的修改加入可逆安装流程。对照原版测试卸载、重新安装和系统输入法回退。若 update 仅负责引导，优先保留文件、限制常驻时间。若它是必要的进程间通信端点，则保留并改测功能开关。

## 复建实验包

将[腾讯原版安装程序](https://download.z.weixin.qq.com/app/win/WeTypeSetup_3.0.3.11_3.exe)放入项目 dist 目录，运行 `./Build-Lab.ps1`。脚本检查数字签名和 SHA-256 后打包，不运行安装程序。

SHA-256 为 `7EC49332039AB4C049191B66558F4568D5E33C35D97439AC02A64F1D69AD8F3A`。
