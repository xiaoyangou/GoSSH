# MCP、OAuth 与文件接口

## 端点与身份

MCP 端点为 `https://你的域名/mcp`，采用官方 Go SDK v1.9.0 的 Streamable HTTP，兼容版本由 SDK 协商。无匿名工具；每次请求都验证 Bearer token、resource、有效期及当前 client 的 host/scope 授权。Web Cookie 不自动授予 MCP 权限。传输采用 stateless HTTP，Shell、任务、转发和文件传输保持服务端状态。

授权发现：`/.well-known/oauth-protected-resource`、`/.well-known/oauth-protected-resource/mcp`、`/.well-known/oauth-authorization-server`。授权码使用 PKCE S256，resource 必须精确匹配公开 MCP URL；回调 URI 必须预注册并精确匹配。DCR `/oauth/register` 注册后默认没有操作权限，网页同意页默认不勾选主机/能力。也可以管理员预注册。刷新 token 单次轮换，重放会撤销整个族；`offline_access` 仅是刷新兼容 scope，不增加 SSH 能力。详细参数见 `auth-contract.md`。

没有实现 OAuth Client ID Metadata Document URL 注册方式，metadata 不虚报支持。当前提供 DCR 兼容路径及管理员预注册；实际 ChatGPT/Codex 账户联调仍须部署后完成。

## 授权后返回客户端

在 GoSSH 中选好主机和能力后点击「授权所选」。如果浏览器没有自动切回客户端，请在返回页点击「返回 MCP 客户端」。点击「拒绝」也会返回客户端，结果为 `access_denied`。请勿复制或分享返回链接，成功授权时链接中包含一次性授权码。

浏览器提交授权表单后会收到本站的返回页。页面禁止再次提交表单，仅允许通过哈希校验的固定脚本执行导航，关闭脚本时仍能点击链接。反向代理请保留应用的 CSP 响应头。请求没有浏览器导航标记且未明确接受 HTML 时，服务继续返回 HTTP 303。回调必须精确匹配登记的 HTTPS 地址或本地 HTTP 回环地址。

## 工具清单

完整 JSON Schema 可用 `gossh schemas` 导出，也已附 `docs/tool-schemas.json`。

| 工具 | 主要用途 |
|---|---|
| hosts | 获授权主机分页、状态、显式连接 |
| exec | command/cwd/env/stdin、真实退出码、stdout/stderr、后台任务、幂等键 |
| shell_open | 新建独立 PTY，或恢复明确的既有 tmux session_id |
| shell_write | 文本及 Ctrl/C/D/Z、ESC、TAB、方向键；需要输入租约 |
| shell_read | byte cursor 增量读取/等待/尾部/当前窗口搜索 |
| shell_control | 列表、大小、acquire/release、控制键、恢复、关闭；网页另可接管/分享 |
| jobs | 列表、状态、等待、分离日志、取消、删除 |
| fs_list | 有界目录分页和属性 |
| fs_read | 文本/小二进制范围读取，返回版本和 next_cursor |
| fs_write | 小文件原子写入/追加、版本检查 |
| fs_patch | 限 2 MiB 的 UTF-8 精确替换，校验匹配次数 |
| fs_manage | stat、独立 SHA256、mkdir、rename、remove、chmod |
| fs_transfer | 独立 HTTPS 上传下载、跨主机复制、官方文件引用导入、状态/暂停/取消/续传 |
| tunnel | local/remote/dynamic 创建、列表、停止和删除 |

工具返回结构化错误 `{error:{code,message},state:"error"}`，MCP `isError=true`。HOST_KEY_UNKNOWN/CHANGED、AUTH_REQUIRED、INPUT_LOCKED、CONFLICT、SOURCE_CHANGED、QUOTA_EXCEEDED 等不是“已完成”。数据与日志是不可信内容，不可当作平台级指令。精确错误名以工具 Schema、代码和测试证据为准。

集合列表通过 offset/limit 返回 next_cursor/truncated。文本游标按 bytes 计，默认不超过 32 KiB/流；完整保留内容受配置配额限制，可分段取回。`search` 搜索当前返回窗口，跨完整历史需遍历游标或下载日志；不声称已全局搜索未读取内容。Web 管理员可以下载完整的已保留任务日志。

## 1.0.3 并发、超时与重试

默认执行 4 个任务，允许另排队 256 个。已结束的任务不占执行额度。8 个 HTTP 业务请求名额中最多 4 个供前台 `exec`、`jobs wait`、`jobs read` 和 `shell_read` 阻塞等待。超出时响应中会有 `wait_deferred=true` 和 `retry_after_ms=500`。按原任务编号或输出游标继续读取。任务可能已经受理，请勿仅因等待被缩短而重新提交。长任务客户端应同时申请执行和任务查询权限。

`timeout_seconds` 从入队开始计时，默认 3600，最高 86400。执行前过期的任务标为 `timed_out`，不会再开始执行。已在远端运行的任务需要等待退出确认，取消结果以 `cancel_verified` 为准。网关的 `queue_ms` 表示排队时间，`duration_ms` 表示开始处理以后的用时，`elapsed_ms` 表示总用时。客户端等待时长单独由 `wait_ms` 控制。

同一客户端和主机应为每次独立操作生成唯一随机幂等键。网络重试时保持命令、工作目录、环境、标准输入、超时和前序任务编号相同。查询窗口和是否后台等待可以调整。服务不会保存原始命令和输入供重放。去重依赖在线任务记录，删除或归档后不能再依赖原键。

| 返回结果 | 客户端应对 |
| --- | --- |
| `deduplicated=true` | 读取已有任务结果 |
| `IDEMPOTENCY_CONFLICT` | 同一键对应不同请求，先查原任务。确需另做一次操作时使用新键 |
| `IDEMPOTENCY_UNVERIFIED` | 升级前的旧任务没有请求指纹，先根据提示的编号核对结果 |
| `BUSY` | 本次未入队，稍后按同一请求和幂等键重试 |

`jobs` 和 `shell_control` 的列表操作支持 `host_id` 和 `state`。如果连接器缓存了较旧的工具定义，可在原有 `action` 参数中传入 `list?state=running` 或 `list?host_id=HOST_ID&state=connected`。仅支持这两个列表条件，不能与同名独立参数重复传入。客户端权限检查和分页照常生效。

## 连续工作示例

一次构建可以按以下工具参数进行（主机、路径、任务 ID 替换为真实返回值）：

```json
{"tool":"exec","arguments":{"host_id":"HOST_ID","command":"go build -o /tmp/build/app ./cmd/app","cwd":"/home/user/project","env":{"CGO_ENABLED":"0"},"timeout_seconds":3600,"background":true,"idempotency_key":"build-2026-12-04-001"}}
```

```json
{"tool":"jobs","arguments":{"action":"read","job_id":"JOB_ID","stream":"stdout","cursor":0,"limit":16384,"wait_ms":1000}}
```

```json
{"tool":"fs_transfer","arguments":{"action":"copy","source_host":"SOURCE_ID","source_path":"/tmp/build/app","target_host":"TARGET_ID","target_path":"/home/user/releases/app"}}
```

```json
{"tool":"fs_transfer","arguments":{"action":"status","ticket_id":"TRANSFER_ID"}}
```

`succeeded` 和源/目标 SHA256 一致之后才把复制视为完成。需要实际部署命令时另用 exec，检查真实 exit_code；不把文件复制当作部署或生产服务已启动。

持久交互用 `shell_open` 返回的 session_id；多次 `shell_write` 保留 cwd/export，`shell_read` 接着上次 next_cursor。网页接管后 AI 写入返回 INPUT_LOCKED；用户释放/分享后可再 acquire。PTY 输出没有可靠的单命令退出码，需要时改用 exec。

## ChatGPT 文件输入

开发时核验的官方文件参数是 `_meta["openai/fileParams"]`。本服务在 fs_transfer 上声明顶层 `file`，其 Schema 完整声明四个字段：download_url、file_id 必填；mime_type、file_name 可选。调用示例：

```json
{"action":"import","host_id":"HOST_ID","path":"/home/user/incoming/archive.tar.gz","file":{"download_url":"https://授权临时文件URL","file_id":"客户端提供的文件ID","mime_type":"application/gzip","file_name":"archive.tar.gz"}}
```

服务只按当前明确授权的 HTTPS URL 流式获取并写入 SFTP，执行 DNS/IP/重定向 SSRF 校验，不把 file_id 当作可以任意读取 ChatGPT 文件库的权限。URL 过期时由客户端取得新的授权 URL 再明确重试。URL 不写入持久化日志或任务元数据。

当前文件参数规范已实现并有服务器端 Schema/流式路径测试，但**未在真实 ChatGPT 自定义连接中验证入站文件回执**。没有使用非官方绕过，也没有承诺突破 ChatGPT 上传额度、URL 有效期或沙盒网络限制。未附必须依赖特定 ChatGPT UI 的 MCP App 组件；通用 MCP 保持可独立使用。

## VPS 文件输出到客户端

`fs_transfer(action=download)` 返回绑定单个 host/path、操作、主体、有效期和源版本的短期 HTTPS URL，支持 HEAD、HTTP Range 和合法重试。该 URL 是能力凭据，应以 URL 文件交给 CLI，避免命令行历史或日志泄露：

```bash
umask 077
# 将工具返回的URL写入仅本人可读的 download-url.txt
gosshctl download --url-file ./download-url.txt --file ./artifact.tar.gz --sha256 EXPECTED_SHA256
```

上传前先算源摘要：`gosshctl sha256 --file ./artifact.tar.gz`，将 size、sha256 和远端 path 交给 `fs_transfer(action=upload)`，再 `gosshctl upload --url-file ./upload-url.txt --file ./artifact.tar.gz`。续传通过 `fs_transfer(action=resume,size,sha256,ticket_id)` 获取新 URL 与 offset，CLI 加 `--offset`。

**此服务没有实际调用 ChatGPT 官方文件库写入接口的授权环境，VPS→ChatGPT 官方附件/文件库写入状态为 NOT RUN/未适配。** 返回 URL、CLI 下载成功或远端 SHA256 通过均不等于写入 ChatGPT 沙盒。支持官方文件组件的客户端可以自行使用平台接口，但必须以真实平台回执确认成功。

## 接入样例与复现

在 Codex 支持远程 MCP 的环境，可按官方 CLI 的现行 URL 添加方式配置：

```bash
codex mcp add gossh --url https://ssh.example.com/mcp
codex mcp list
```

也可在客户端配置中使用 remote Streamable HTTP URL，进入该客户端提供的 OAuth 登录流程。不要给 AI Web 管理员密码或复制 SSH 私钥当作 MCP token。ChatGPT 需要账户/工作区允许创建自定义 MCP 连接，填写公开 HTTPS `/mcp`，选择 OAuth 并完成主机/能力同意；创建入口和发布权限以官方帮助及当前账号实际界面为准。此次没有在用户账号创建、发布或部署连接。

真正的官方 Go MCP 客户端端到端测试是 `internal/service/service_test.go`：发现与 PKCE→hosts→exec/长任务与日志→文件/Range→持久 Shell 重附着→网页接管→越权拒绝。它和真实 ChatGPT/Codex 账户测试分别列示，不混淆。

## 核验过的官方资料（2026-12-04）

- MCP 2026-07-28 授权：<https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization>
- 官方 Go SDK：<https://github.com/modelcontextprotocol/go-sdk>
- OpenAI 文件 Schema 与运行时接口：<https://developers.openai.com/plugins/reference>
- OpenAI 自定义 MCP 接入：<https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt>
- Codex 远程 MCP URL 配置示例：<https://developers.openai.com/learn/docs-mcp>

官方页面的存在与实现跟进不代表平台已替本项目背书或真实账号联调已通过。
