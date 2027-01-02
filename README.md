# DropCraft v1.2.2

跨平台「单目录隔离共享盘 + 实时留言工作台」，用防掉线 WebDAV + Web 工作台 + 实时留言板取代休眠唤醒或切换网络后容易卡死的传统 SMB 共享。

## 三步极简上手

1. **选定文件夹并开启共享**：打开 DropCraft，选择要分享的唯一文件夹并点击「开启文件夹共享」（电脑里的其他盘符和目录完全不可见）。
2. **发给对方连接口令**：点击「复制连接口令」，将口令或 6 位访问码发给另一台电脑（自动识别局域网与异地组网最佳路线）。
3. **打开即用**：对方在浏览器或 DropCraft 客户端「粘贴并打开」，即可拖拽上传大文件、实时互发文字/代码留言，或一键挂载为访达 / Windows 网络磁盘。

## 核心特性

- **单目录严格隔离**：仅开放用户指定的唯一文件夹，所有路径与软链接均经过严格沙盒校验，阻止任何越界访问。
- **防掉线 WebDAV 挂载 (`/dav/`)**：支持 macOS 访达与 Windows 网络驱动器直接挂载，macOS 端自带休眠唤醒自动保活重挂与路线切换。
- **拖拽传文件与实时留言板**：内置暗房 Web 工作台（单文件零外部 CDN），支持大文件流式传输、文件预览及 WebSocket 实时留言/代码片段同步。
- **Windows 原生托盘桌面端**：Windows 版内置原生系统托盘与独立窗口（关闭最小化到托盘、支持开机自启、WebView2 不可用时自动平滑降级 Edge 独立窗口）。
- **AI 助手 MCP 编排**：通过 `--mcp` 提供标准 stdio JSON-RPC 2.0 工具，支持环境诊断、无人值守开机自启配置与连接口令查询。

## 命令行与编译构建

### 命令行 Agent（Windows / Linux / macOS）
```bash
dropcraft-agent --dir ~/DropCraftShare --port 17910
```

### macOS 原生 App 编译安装（`/Applications/DropCraft.app`）
```bash
chmod +x build_dropcraft.sh
./build_dropcraft.sh
```

## 开源协议

本项目基于 [AEL-1.0](./LICENSE) 协议开源。
