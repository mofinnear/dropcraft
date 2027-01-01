# DropCraft v1.0.0

跨平台「单目录隔离共享盘 + 实时消息工作台」，用无状态 HTTP/WebDAV + WebSocket 取代在休眠唤醒或跨网切换后容易卡死 Finder 的传统 SMB 共享。

## 核心特性

- **严格单目录沙盒隔离（Sandbox Jail）**：仅开放用户指定的唯一目录，所有路径经 `canonicalize` + 前缀校验，拦截 `..`、反斜杠及指向沙盒外部的软链接。
- **永不掉线 WebDAV (`/dav/`)**：支持 `OPTIONS` / `PROPFIND` / `PROPPATCH` / `GET` (Range) / `HEAD` / `PUT` (流式写盘) / `MKCOL` / `DELETE` / `MOVE` / `COPY` / `LOCK` / `UNLOCK`，兼容 macOS Finder、Windows 网络驱动器、Linux `davfs2`。
- **暗房 Web 工作台（单文件零 CDN）**：支持大文件拖拽流式上传、多文件批量上传、文件夹浏览/新建/重命名/删除、文本与图片预览、实时 WebSocket 消息与代码片段板。
- **智能选路与一键连接口令**：自动过滤 Clash/Meta (`198.18.0.0/15`)、VMware、WSL、utun 等虚拟网卡，识别真实局域网 IP + Tailscale (`100.64.0.0/10`)，生成带主备路线的一键连接口令。
- **macOS 原生 App (`/Applications/DropCraft.app`)**：内置 `dropcraft-agent` 与后台保活守护进程（监听 `NSWorkspace.didWakeNotification` + 10s 健康探测，使用 `mount_webdav -S` 无弹窗静默重挂并自动切换 LAN/Tailscale 路由）。

## 快速启动

### 命令行 Agent（Windows / Ubuntu / macOS）
```bash
dropcraft-agent --dir ~/DropCraftShare --port 17910
```

### macOS 原生编译安装
```bash
chmod +x build_dropcraft.sh
./build_dropcraft.sh
```
