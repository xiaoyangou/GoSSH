# 架构、取舍与资源预算

## 服务边界

生产只运行一个 `cloudssh serve` 进程。Go `net/http` 提供 HTTPS、WebSocket、JSON 管理 API、官方 MCP Go SDK 的 Streamable HTTP 和 `/data/<ticket>/<secret>` 二进制通道。所有静态资源通过 Go embed 内嵌。SQLite 使用 modernc 纯 Go 驱动，CGO_ENABLED=0；不派生数据库、AI、Node 或 Redis 进程。

`internal/auth` 管理单管理员 Cookie、Argon2id、CSRF 和 OAuth。`internal/service` 统一处理 Web/MCP 权限、业务参数与工具契约。`internal/sshcore` 持有 SSH Transport、PTY、任务、转发和历史，不依赖 HTTP 请求生命周期。`internal/transfer` 管理独立 SFTP/HTTPS 数据通道。`internal/store` 负责受限 SQLite 元数据和审计；`internal/vault` 使用 AES-256-GCM 保护主机凭据。

远端普通 SSH/SFTP 不需要专用 Agent。可选 tmux 运行在目标机，成本不计入网关 RSS；目标机本来没有 tmux 时不会自动安装。测试目标使用隔离回环进程和真实 `/bin/sh`/PTY/SFTP，绝不使用生产账户。

## 持久性与状态真实性

HTTP/MCP/浏览器连接关闭只结束当前读写通道。已创建的 Shell、提交的 exec 和网关持有的传输由服务生命周期管理。WebSocket 慢客户端超过有界队列预算后断开，原 SSH 保持；重新附着使用 byte cursor 与有界历史。

普通 PTY 的运行态在网关内存及 SSH 链路中，不能跨进程丢失恢复。SQLite 中恢复的普通会话标为 lost。tmux 恢复先检查已记录的远端 session 名存在，绝不使用 `new -A` 把新 Shell 冒充原 Shell；重连采用退避/抖动并可显式停止。

exec 元数据与日志持久化，但原 command/env/stdin 不保留。网关重启后未有可信退出状态的任务显示 unknown。显式重试需要重新提交命令参数及 `previous_job_id`，服务不会自动重放。取消只在收到真实 SSH exit-status 时标 cancel_verified；这仍不是对远端自行 daemonize 的整个子树的终止保证。

传输临时文件位于目标目录。数据完整、独立源与目标 SHA256 校验完成后才原子重命名。提交已成功但元数据失败时用 `committed_metadata_error`；重启恰逢提交时用 unknown 并要求核对，不盲重试覆盖已提交结果。

## 有界资源

| 项目 | 默认预算与行为 |
|---|---|
| 常驻终端 | 8 个；每终端 32 KiB Ring、8 MiB 历史 |
| 后台命令 | 默认 4 个执行位和 256 个额外排队位，历史记录独立，stdout/stderr 各 4 MiB 配额 |
| 大文件传输 | 同时 1 个；IO 缓冲 32 KiB；最大单文件 64 GiB |
| SFTP | 独立 SSH 连接，32 KiB packet，禁用高并发读写窗口；不阻塞交互 Transport |
| HTTP 业务请求 | 同时最多 8 个，阻塞等待共用 4 个名额。MCP 入口最多暂存 64 个请求并等待 2 秒。容量或时间耗尽返回 429。上传另受传输预算控制 |
| WebSocket 观察者 | 全局最多 16 个；8 条有界发送队列，慢客户端超时断开 |
| 编辑 | 最多 2 MiB；MCP 文本写入默认受 32 KiB 限制，大文件走数据通道 |
| MCP | 文本分页/游标；集合列表按数量及约 24 KiB 内容预算分页；exec 分离输出有独立游标 |
| SQLite | 一条数据库连接、512 KiB page cache、关闭 mmap、WAL + FULL 同步 |
| 审计 | 默认 30 天及 100,000 条上限；每小时清理，无原始输入或令牌 |
| 传输记录 | 最多 1,000 条；临时对象按默认 24 小时保留与清理策略管理 |
| 空闲 SSH Transport | 没有活跃 Shell/任务/转发后默认 5 分钟回收；不扫描所有主机 |
| Go 内存 | GOMEMLIMIT 24 MiB、GOGC 100；不定时强制 GC，不设置伪装 50 MB 的 MemoryMax |

配额不是内存总上限；四终端常驻是否达到 50,000,000 字节必须查看真实 RSS 报告。客户端浏览器、测试目标和构建工具是独立成本，不把它们混成网关 RSS，也不从网关 RSS 中扣掉内嵌资源页或运行时内存。

## 有意作出的取舍

- 原 CloudSSH 主工作区与 Workers/GitHub 登录/TypeScript SSH/内置 Agent 耦合，重写控制面并复用独立成熟编辑/触控模块；详见上游差异清单。
- MCP transport 采用官方 SDK 的 stateless Streamable HTTP。这里只是传输无状态，SSH/job/transfer 状态仍由服务保存，避免大量空闲 MCP 会话占用资源。
- 不用命令黑名单提供假的隔离；exec/shell 就是 SSH 账户权限。文件 scope 不附带“逃不出去”的虚假 chroot 承诺。
- 不在网关完整暂存大文件。客户端未上传的本地字节在浏览器离线后无法凭空继续传输，必须恢复同一文件和 SHA256。
- SFTP 没有通用的 compare-and-swap 文件替换。编辑器在准备前和提交前核对版本，网关内相同路径串行；不能保证敌对外部写入者在最后一次比较与 rename 之间的竞态完全消失。
- 未使用实验性 MCP Tasks、内置 AI 或远端自动安装软件；通用客户端可以靠明确的 job_id、session_id、游标和 HTTPS 完成工作。

## 依赖记录

Go 1.27.5；官方 MCP SDK v1.9.0；x/crypto v0.59.0；modernc SQLite v1.64.0；pkg/sftp v1.13.13（本地增加有界目录分页方法）；Gorilla WebSocket 固定到修复 GO-2026-6278 的 commit。具体版本及校验以 go.mod、go.sum、vendor/modules.txt 和 LICENSES/go-modules.json 为准。
