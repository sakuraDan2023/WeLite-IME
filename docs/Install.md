# WeLite 安装说明

`WeLite-3.0.3.11-x64.msi` 是一份独立安装包。只需复制 MSI 即可安装。MSI 产品版本为 3.0.315，已在 Windows 11 x64 上测试。安装包和修改过的二进制文件未签名。从 [Releases](https://github.com/sakuraDan2023/WeLite-IME/releases/latest) 下载 MSI 和 [SHA256SUMS.txt](https://github.com/sakuraDan2023/WeLite-IME/releases/latest/download/SHA256SUMS.txt)。请先按下文校验，结果不一致时停止安装。

## 安装和启用

1. 用普通用户双击 MSI，在 Windows 提示时确认管理员权限。可与原版并存。
2. 点入编辑框，按 Win + 空格选择「WeLite 精简版」。没有出现在列表时，从当前用户的开始菜单运行一次「WeLite 启用输入法」。
3. 输入 `nihao`，按空格选「你好」。默认没有悬浮工具栏，输入期间显示候选词。
4. 右键任务栏的输入法图标可打开「设置」「常用语」「跨设备」。开始菜单也有「WeLite 精简版设置」。
5. 需要同步时，在「跨设备」手动配对，确认个人词库、常用语开关。两个功能分别更新，新词到达可能有延迟。安装包不携带原设备的个人词条、配对身份和令牌。

## 卸载

通过 Windows 的「设置 → 应用 → 已安装的应用」选择「WeLite 精简版」，按提示卸载。已加载输入法的应用可能需要关闭或在之后重启电脑。卸载流程针对程序文件和注册项，未保证清除每个账户下的词库、设备关联、缓存和日志。精简版本身尚未完成卸载实测。

## 在下载目录校验安装包

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\WeLite-3.0.3.11-x64.msi
```

将结果与同目录的 `SHA256SUMS.txt` 对照。该校验用于检查文件内容是否与这份构建一致。
