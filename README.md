# StopNet

StopNet 是一个使用 Go 和 Fyne 开发的 Windows 桌面工具。它通过 Windows 高级安全防火墙 COM 接口 `INetFwPolicy2` 管理出站阻断规则，用于批量禁止指定 `.exe` 程序联网，且整个过程不依赖 `netsh` 命令行。

## 正式发布 Checklist

正式发布版必须同时满足这两点：

- 带 `requireAdministrator` manifest
- 使用 `-H windowsgui` 构建

现在仓库已经内置了 [versioninfo.json](/C:/Users/jojo/Documents/StopNet/build/windows/versioninfo.json) 和 [app.manifest](/C:/Users/jojo/Documents/StopNet/build/windows/app.manifest)，发布步骤可以直接简化为：

```powershell
go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest
powershell -ExecutionPolicy Bypass -File .\build\windows\build.ps1
```

脚本会自动：

1. 检查 `goversioninfo`
2. 生成 `cmd/stopnet/resource.syso`
3. 构建正式 GUI 版 `dist\StopNet.exe`

### 发布验收

- `cmd/stopnet/resource.syso` 存在
- 产物为 `dist\StopNet.exe`
- 双击 `dist\StopNet.exe` 时应直接触发 UAC
- 进入界面后顶部显示 `管理员权限: 已具备`

只把 `dist\StopNet.exe` 发给最终用户，不要发普通 `go build` 的调试产物。

## 如何验证封禁真的生效

建议至少做前两项。

### 1. 规则存在性验证

- 在 StopNet 中点击“查询”，应能看到对应 `[Forbidden]-` 规则
- 在 Windows 防火墙中执行 `wf.msc`
- 进入“出站规则”
- 按名称查找 `[Forbidden]-`
- 应能看到对应 exe 的阻断规则

### 2. 功能性验证

- 先选择一个确定会联网的程序，例如带“检查更新 / 在线接口 / 联网登录”的程序
- 封禁前运行一次，确认它确实能联网
- 封禁后再次执行同一联网动作
- 如果动作失败，就说明封禁已经生效

### 3. 网络层验证

可选做更强验证：

- 打开资源监视器 `resmon.exe` 的“网络”页
- 或使用 TCPView / Wireshark
- 观察该 exe 是否不再建立成功的出站连接

## 如何查看 Windows 防火墙中的规则和历史

需要区分“规则列表”和“拦截历史”。

### 规则列表

可以直接看到。

- 打开 `wf.msc`
- 进入“出站规则”
- 你会看到 StopNet 创建的 `[Forbidden]-` 规则

这些规则本身就是当前保留在系统里的封禁记录。

### 实际拦截历史

Windows 默认不一定给出一份清晰的“所有被阻止历史”列表。  
如果你要看被丢弃的数据包记录，需要额外启用防火墙日志：

1. 打开 `wf.msc`
2. 点击右侧“属性”
3. 在当前配置文件中找到“日志记录”
4. 开启“记录丢弃的数据包”
5. 日志文件通常位于：

```text
%systemroot%\system32\LogFiles\Firewall\pfirewall.log
```

也可以启用 Windows 安全审计中的过滤平台事件，再到“事件查看器”里看。

对 StopNet 的日常使用来说，第一阶段建议以这两项作为判断标准：

- `wf.msc` 里能看到对应出站规则
- 目标程序的实际联网动作失败

## 用户使用说明

### 管理员权限说明

正式打包版会依赖 manifest 触发 UAC。  
如果界面顶部显示 `管理员权限: 未具备`，当前进程无法写入防火墙规则。请使用正式打包版，或右键“以管理员身份运行”。

### 封禁操作说明

- 选择单个 `.exe` 后点击“封禁”：这是正确用法
- 选择文件夹后点击“批量封禁”：这也是正确用法

如果封禁失败，请以日志中的失败步骤为准，例如：

```text
封禁失败[Rules.Add]: E:\demo.exe | Rules.Add: ...
```

## 开发者调试说明

### 技术栈

- Go 1.23+
- Fyne v2
- `github.com/go-ole/go-ole`
- `github.com/go-ole/go-ole/oleutil`
- Windows Firewall COM：`HNetCfg.FwPolicy2`

### 项目结构

```text
cmd/stopnet/main.go          程序入口
internal/app                 Fyne UI 与事件绑定
internal/elevate             管理员检测
internal/firewall            COM 防火墙服务
internal/model               共享数据结构
internal/scanner             路径规范化与 exe 扫描
build/windows                manifest、版本信息与构建脚本
```

### 本地调试

安装依赖：

```powershell
go mod tidy
```

运行控制台调试版：

```powershell
go run .\cmd\stopnet
```

控制台调试版允许你直接观察真实 COM 错误，不建议作为最终交付版本。

### 测试

```powershell
go test .\internal\scanner .\internal\firewall
```

### 规则与日志说明

- 规则查询只显示名称以 `[Forbidden]-` 开头的出站阻断规则
- 幂等判断以 `ApplicationName` 为主
- 默认规则名使用：

```text
[Forbidden]- <exe文件名>
```

- 如果出现同名不同路径冲突，则自动追加稳定后缀
- 封禁失败时会输出目标路径、失败步骤、原始 COM 错误文本
