# SSH 核心、持久化与验证边界

## 生命周期

生产进程直接使用 `golang.org/x/crypto/ssh`。普通终端、exec、端口转发复用同一主机的 SSH Transport；每个 PTY 是独立 Channel，cwd、export、前台程序互不干扰。SFTP 使用独立 Transport 和受限请求窗口，避免大文件挤占交互 Transport。所有目标连接都使用已确认的 SHA256 主机公钥指纹；没有默认忽略主机密钥的路径。

WebSocket 或 MCP 请求只是观察和控制入口，不拥有 SSH 会话生命周期。关闭网页、隐藏标签、结束一次 MCP 请求不会结束终端。`close` 明确关闭终端；tmux 终端的 close 还尝试杀掉该远端 tmux session。无法确认远端终止时返回 `REMOTE_CLOSE_UNVERIFIED`。`disconnect` 只断开当前 SSH attachment：tmux 保留为 recoverable，普通终端报告 lost。删除终端历史会删除元数据和对应日志目录。

exec 在返回 job_id 前提交任务元数据，随后使用网关自身的 context。提交它的 HTTP/MCP 请求结束后继续执行。cwd 与 env 单独 shell quoting；command 本身是用户明确要求执行的远程 shell 程序。stdin、command 与 env 不写入审计或任务持久记录。每次 exec 都是独立 shell，不假称能继承另一次 exec 的 cwd/export；需要这样的语义时使用持久 PTY。

任务输出通过独立 stdout/stderr 日志返回，保留真实 exit status。PTY 只有一条终端输出流，未伪装为分离的 stdout/stderr。对 exec 的取消先发 TERM、再发 KILL；只有收到 SSH exit-status/exit-signal 才报告 `cancel_verified=true`。这只核实被跟踪远程命令，不能证明所有自行 daemonize 的子孙进程已终止。没有可靠终态时标记 unknown。网关重启后的未完成 exec 同样为 unknown，不自动重放有副作用命令。需要跨网关重启的编译、备份等，可显式在 tmux 终端内运行。

## 两类恢复

| 情况 | 实际处理 |
| --- | --- |
| 浏览器刷新、网络切换或 MCP 请求结束，SSH 链路仍在 | 重连同一 session_id，同一 SSH PTY、同一 cwd/export/进程 |
| SSH 链路断开，普通终端 | 原 shell 标记 lost；要求显式创建新终端 |
| SSH 链路断开，tmux 终端 | 指数退避加抖动；先 `tmux has-session`，成功后 attach 旧 session |
| 网关重启，普通终端 | 恢复元数据，但状态为 lost |
| 网关重启，tmux 终端 | 状态为 recoverable；显式恢复时检查远端 session，再 attach |
| tmux 没安装 | 返回 `TMUX_UNAVAILABLE`，不擅自安装远端软件 |
| 远端 tmux session 已不存在 | 返回 `SHELL_LOST`，不会用 `new -A` 创建新 shell 冒充恢复 |

tmux 的 `redraw` 调用对现存 client 执行 refresh-client，请求远端重新绘制屏幕。普通 PTY 只能提供有界历史字节，没有完整终端状态模拟器；历史缺口会明确返回 gap。普通 PTY 的任意全屏应用跨设备画面恢复不是无条件保证，必要时显式触发应用重绘或使用 tmux。

远端 tmux 是可选的目标机软件，内存和进程属于目标机，不属于网关 RSS；仍应在生产报告中单独列出。普通目标无需专用 GoSSH Agent。

## 指纹、跳板与人工认证

支持 password、Ed25519/RSA/ECDSA 私钥、加密私钥及 keyboard-interactive。OTP 挑战在独立待认证列表中提供问题和到期时间，答案只在内存传给 SSH 握手，不进入审计或终端历史。

跳板链是明确排列的主机 ID 列表，最多八跳，禁止循环，逐跳验证已确认指纹。链中的主机自己的 JumpIDs 不会隐式再次展开。首次未知公钥返回 `HOST_KEY_UNTRUSTED`，变化返回 `HOST_KEY_CHANGED`，均失败关闭。Probe 在目标主机的公钥交换阶段结束，先于目标账户认证；经跳板探测时，已信任跳板仍需按既有凭据完成认证。

known_hosts 导入仅限 Web 管理员。成熟 `ssh/knownhosts` 解析器支持标准主机、带端口地址、hash hostname、匹配模式与 revoked 语义。只对文件匹配的现存主机进行探测，再要求实际公钥在导入文件内被接受，才写入指纹。保存前重新核对地址、端口、用户名和跳板链，防止并发主机修改造成错误绑定。导入不创建主机，不执行文件内文字，不发送目标认证凭据。CA-only 记录不会被升级成永久 CA 信任策略；该限制在导入结果中提示。

## 输出、租约和配额

- 输出 cursor 是递增的**字节位置**。`data` 为精确二进制字节的 JSON Base64 表示，终端客户端应以 `Uint8Array` 交给 xterm，保留 UTF-8 跨包和 ANSI 状态。`text` 是方便 AI 阅读的替代视图。
- 单次默认读取 16 KiB、最大 32 KiB，可负 cursor 读尾部，等待上限 30 秒。完整输出保存在限额内的分段日志；已轮转部分明确返回 gap、start_cursor。
- 终端热 ring 默认 64 KiB，主应用配置可使用 32 KiB。终端和每条 exec 输出流的磁盘配额独立；默认核心 exec 每流 4 MiB。分段写入，完整分段及关闭时同步落盘。
- history_enabled 关闭后，新终端输出只留有界 ring，不写历史文件。此前已存在的历史不会因为关闭记录开关而被偷偷删除，用户可显式清理。
- 磁盘写入失败时继续保护 SSH 会话，将错误放入 `log_error`；不能保留的字节以 gap 明示，不伪装完整历史。
- 同一 session 只有一个逻辑输入 owner 和有期限的租约；读取不需取得写入权。acquire、takeover、pause、release、resize 和控制字符走统一逻辑，Web/MCP 授权层另限制可接管对象。敏感输入不记录。
- 不把 SSH 密码、私钥、keyboard-interactive OTP 或原始写入请求加入日志。远端程序自己打印的内容和 PTY 回显仍属于终端输出；应用无法可靠判断任意输出中的字符串是否是密码。执行可能回显密钥的命令时应关闭终端历史并及时清理既有记录，不能把输出记录功能描述为自动秘密识别器。
- 没有活跃终端、任务或转发的已用 Transport，默认五分钟后回收。活跃持久终端不会因没有浏览器连接而回收。不轮询未使用的主机。

## 转发边界

Local 与 Dynamic/SOCKS5 的监听实际位于 GoSSH 网关；Remote 的监听位于 SSH 目标机。它们不会自动出现在用户手机或电脑的 localhost。默认 loopback 监听；公网监听必须同时由全局配置与具体管理员规则明确允许，并提交非空 `source_cidrs` 来源 IP/CIDR 访问列表。拒绝 `0.0.0.0/0`、`::/0` 等不设范围的规则，最多 64 条。每个新连接在 SOCKS 协商和远端拨号前检查其来源地址，Remote 使用 SSH forwarded-tcpip 提供的客户端 origin。MCP 不能自行要求公网监听。

目标域名在网关解析，解析出的每个地址再次经过目的地址策略，然后以固定 IP 字面量交给 SSH，防止 DNS 重绑定绕过检查。远端私有 DNS 名称因而需要填可达 IP。云元数据、链路本地地址、多播和 unspecified 地址会被拒绝。反向转发还保护网关管理端口。任意 shell 权限等价于 SSH 账户本身的权限，不能把这些转发检查描述成可隔离任意 shell 的安全沙箱。
