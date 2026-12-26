# CloudSSH 上游基线与前端复用

## 核验记录

核验日期：2026-12-04。上游项目：[newbietan/CloudSSH](https://github.com/newbietan/CloudSSH)。参考树为 `main` 上已发布版本号 **v2.14.2**，精确提交：

```
f0e78cc35583929f927c5b32d1fb4021e737cd57
```

此提交的主题为 `release: 发布 v2.14.2 移动端云端目录适配版本 (#224)`。通过实际 Git clone、`git rev-parse HEAD`、package.json 与 GitHub commit API 相互核对。GitHub `releases/latest` 指向的是独立 Windows RDP Connector 发行物，不能把它当作 Web SSH 稳定版本号。此次选择其当天主分支发布提交作为可获得的稳定 Web 基线，而不是混用 RDP Connector 的 tag。

上游真实许可证为 **Apache License, Version 2.0**。原作者 **TanXin (@newbietan)**。原始 LICENSE、NOTICE 与所使用 JetBrains Mono 字体的 SIL OFL 均保留在 `LICENSES/upstream/`；NOTICE 未改写。复用文件及 SHA-256 见 `LICENSES/upstream/reuse-manifest.json`。完整 npm 依赖锁定信息在 `web/package-lock.json`；本次构建实际安装的 39 个包及其版本、完整性值与许可文件清单在 `LICENSES/web/manifest.json`，包括生产 bundle 中使用的运行依赖。未安装、未分发的其他平台可选构建器二进制仍由锁文件记录。

来源：

- [固定提交](https://github.com/newbietan/CloudSSH/commit/f0e78cc35583929f927c5b32d1fb4021e737cd57)
- [固定 README](https://github.com/newbietan/CloudSSH/blob/f0e78cc35583929f927c5b32d1fb4021e737cd57/README.md)
- [固定 LICENSE](https://github.com/newbietan/CloudSSH/blob/f0e78cc35583929f927c5b32d1fb4021e737cd57/LICENSE)
- [固定 NOTICE](https://github.com/newbietan/CloudSSH/blob/f0e78cc35583929f927c5b32d1fb4021e737cd57/NOTICE)
- [固定前端目录](https://github.com/newbietan/CloudSSH/tree/f0e78cc35583929f927c5b32d1fb4021e737cd57/frontend)

## 实际直接复用

下列四个 TypeScript 模块从上游直接复制，原业务代码保持不变；只通过相邻的薄适配模块接入本工程的语言与通知层。

| 上游文件 | 本工程位置 | 保留行为 |
| --- | --- | --- |
| `frontend/src/code-editor.ts` | `web/src/upstream/code-editor.ts` | 完整 CodeMirror 6 模态编辑器、语法高亮、搜索、折叠、行号、快捷保存、未保存修改确认、移动端自动换行 |
| `frontend/src/editor-content.ts` | `web/src/upstream/editor-content.ts` | 2 MiB 限额、二进制拒绝、UTF-8 BOM 保留、CRLF/LF 保留、GB18030 只读降级 |
| `frontend/src/terminal-selection.ts` | `web/src/upstream/terminal-selection.ts` | xterm 真实选区、触控拖动手柄、边缘滚动、宽字符边界、屏幕切换后失效处理 |
| `frontend/src/clipboard.ts` | `web/src/upstream/clipboard.ts` | 标准 Clipboard API 与保留焦点的兼容降级、只在浏览器确实复制成功时报告成功 |

另外复用了上游自托管的 JetBrains Mono 字体；主题设计参考了上游的深色终端、绿色强调色、CSS 主题变量与工作区交互。xterm.js 6、Fit/Search addons、CodeMirror 6 等依赖按精确版本安装并锁定。**没有直接把原主界面的全部模块复制后声称兼容**。

## 需要重写主工作区的原因

上游 `main.ts`、`terminal.ts`、`tab-manager.ts`、SFTP 与主机管理模块通过大量回调联动 GitHub 账号、Workers/Durable Objects、原 TypeScript SSH 协议、匿名/分享会话、RDP、Cloudflare SSH CA、内置 AI Agent 与设备配对。将这些旧控制面接口全部模拟在 Go 端会保留任务书明确排除的语义，并使会话的云端持久化与独立 OAuth 授权难以审核。

因此重写薄工作区、API 适配、会话视图、SFTP 控制面与任务面板，直接保留独立且成熟的编辑、触控选择和文本处理部件。前端仍使用 xterm 而非自写终端模拟器。新文件明确属于 GoSSH 的适配实现，原上游不被修改或推送。

## 上游主要功能与差异清单

| 能力 | 上游参考 | GoSSH 前端结果 |
| --- | --- | --- |
| 主机保存、克隆、标签、搜索与最近连接 | 有 | 提供 CRUD、复制时清空凭据、分组/标签/备注/收藏、搜索与最近排序；凭据仅写入 API，不从列表读取 |
| 主机导入导出 | 上游配置格式 | 实现 JSON、OpenSSH config、known_hosts；known_hosts 仅对已配置主机探测、匹配和信任，不盲目建立连接或接受变化密钥；默认导出不含凭据 |
| 多终端标签 | 有 | 保留；标签可重命名、拖动排序、隐藏；隐藏不会结束远端 Shell |
| 分屏和全屏 | 有 | 提供横向/纵向分屏与全屏；移动窄屏把横向分屏折成上下布局 |
| 界面主题 | 多套主题及导入 | 实现深色、浅色、跟随系统；未复刻上游全部自定义主题/视觉动画 |
| 语言 | 简体中文、繁体中文、英文 | 本次实现简体中文与英文；未新增繁体中文 |
| 移动辅助键盘 | 有 | ESC/TAB/CTRL/ALT/方向键/Ctrl+C/D/Z、长文本确认、自定义按键、触控选择、复制粘贴、visualViewport 与安全区适配 |
| SFTP 双栏与跨主机复制 | 文件面板 | 新实现双栏目录、面包屑、绝对路径、隐藏文件、每页最多 500 项、当前页筛选/排序/多选、拖放/批量上传、下载、属性/权限、目录、重命名、跨主机任务；保留用户未提交的路径输入，较晚目录响应不会覆盖草稿 |
| 在线编辑器 | CodeMirror 6 | 直接复用原编辑器与文本编解码；保存携带远端版本，冲突由服务器拒绝，不自动覆盖 |
| 文件传输 | 上游传输协议 | 新 HTTPS 二进制流；Worker 按 1 MiB 块计算 SHA-256；上传有界排队、进度、暂停/取消/续传；浏览器关闭会中断尚未上传的本地数据 |
| 终端弱网重连 | 有 | 重连同一 `session_id`，按 cursor 补齐；服务端发送 snapshot-clear/快照时清屏重绘；配额截断明确显示缺口 |
| 命令片段 | CRUD 与快捷操作 | 实现分组、搜索、插入/确认执行、导入/导出、备注；使用服务端持久化，刷新后同步 |
| 任务中心 | 上游任务模型 | 新后台命令、stdout/stderr 游标读取、真实退出码、来源/时间/状态、取消/清理；重试需重新输入命令，与原任务 ID 关联，不自动重放已丢失的敏感输入 |
| 文件传输任务 | 上游任务模型 | 本地上传队列与服务端传输票据分开显示；已上传部分可重新选择同内容文件后校验续传；显示 SHA-256/进度/速度/错误和取消/重试操作 |
| 端口转发 | 上游模型不同 | 新 Local、Remote、Dynamic/SOCKS5 表单与启停；明确实际监听位置，默认回环；公网需服务端开启、管理员显式选择及来源 IP/CIDR 白名单 |
| MCP 管理 | 上游授权模型 | 新 OAuth 客户端、host/scope 权限、工具目录、撤销、活动会话和审计；不继承 Web 管理员身份；可显式选择只用于续期的 offline_access |
| AI 运维助手 | 上游内置 Agent / Responses API | 按任务书排除；由外部 MCP 客户端提供 AI，前端不要求 AI API Key |
| Cloudflare Workers / Durable Objects / TypeScript SSH | 上游基础设施 | 不进入本工程生产运行；改为单 Go 服务、SQLite 与 Go SSH |
| GitHub OAuth、Cloudflare Access/Turnstile | 上游登录方式 | 改为本地单管理员和独立 OAuth MCP；不复刻这些上游托管登录模式 |
| RDP / Windows Connector / WebRTC | 当前上游扩展 | 不属于本任务 SSH 交付范围；不包含 |
| 分享链接、团队账户、移动原生设备配对 | 上游扩展 | 不属于个人单管理员核心；不包含 |
| PWA | 浏览器支持 | 提供 manifest、192/512 PNG 与 iOS 图标、仅缓存公有静态资源的 Service Worker；绝不缓存 API、HTML、令牌、目录或终端输出 |
