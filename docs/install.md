# 安装、升级、备份与恢复

## 安装前

支持 systemd 和 Alpine OpenRC。需要 Bash、GNU coreutils、tar、gzip、getent 以及服务账号管理命令。Alpine 可运行 `apk add bash coreutils musl-utils ca-certificates`。按发行包根目录的 [README](../README.md) 完成校验、配置、初始化和启动。脚本不修改主机 SSH、防火墙、路由或反向代理。

`gossh init` 在终端中提示输入两次管理员密码，至少 12 字节。无人值守初始化可使用 `-password-file` 指向专用账号可读的普通文件，权限为 0600 或更严格。用后移走密码文件。服务必须以非 root 用户运行。

首次安装不会自动开启未初始化的服务。已有安装使用 `--no-start` 仍会停服。以下维护示例按 systemd 编写。OpenRC 上将停止和启动命令分别换为 `rc-service cloudssh stop` 和 `rc-service cloudssh start`，状态检查用 `rc-service cloudssh status`。无 sudo 的系统可在 root 下用 `su -s /bin/sh cloudssh -c '/usr/local/bin/gossh ...'` 切换账号。

## 默认安装位置

| 路径 | 用途与权限 |
|---|---|
| `/opt/cloudssh/releases/<version>/` | root 所有、不可被服务修改的版本化二进制和文档 |
| `/opt/cloudssh/current` | 当前版本的原子切换符号链接 |
| `/usr/local/bin/gossh`、`gosshctl` | 指向当前版本的入口，旧命令名兼容 |
| `/etc/cloudssh/config.json` | root:cloudssh，0640；不会被升级覆盖 |
| `/etc/cloudssh/secrets/` | cloudssh:cloudssh，0700；与数据库分开保存主密钥 |
| `/etc/cloudssh/secrets/master.key` | 32 字节 AES 主密钥，0600；初始化时生成 |
| `/var/lib/cloudssh/` | cloudssh:cloudssh，0700；SQLite、会话元数据、任务和私密历史 |
| `/var/backups/cloudssh/` | root:root，0700；自动升级前备份，文件 0600 |
| `/etc/systemd/system/cloudssh.service` | 非 root、只允许必要目录写入的 systemd unit |
| `/etc/init.d/cloudssh` | Alpine 的 OpenRC 服务脚本 |

服务账号无交互登录 Shell。systemd 设置 `NoNewPrivileges`、空能力集、只读系统、私有临时目录、设备和内核保护、允许的网络地址族、进程/FD 上限。没有设置 50 MB `MemoryMax` 来制造验收结果。24 MiB `GOMEMLIMIT` 只控制 Go 运行时的软预算，不能代替真实 RSS 测量。

## HTTPS 与域名

先将 `public_url` 改成客户端实际访问的 HTTPS origin，例如 `https://ssh.example.com` 或带端口的 `https://ssh.example.com:8443`。不能带路径、查询或用户名。OAuth resource 固定为该 origin 加 `/mcp`，必须与客户端配置完全相同。

有两种安装方式。

**使用已有反向代理。** 保持 `listen` 为 `127.0.0.1:8443`，`tls_cert`/`tls_key` 为空；在已有代理上单独配置域名、可信证书和 WebSocket/流式请求转发。`deploy/nginx.conf.example` 和 `deploy/Caddyfile.example` 为配置示例，不会自动写入或重载其他业务。`trusted_proxies` 必须只包含实际直接代理的 IP/CIDR，不能填所有来源。示例代理会覆盖而不追加来自客户端的转发头；大文件不在代理层完整缓冲，日志不记录带文件授权的 URI。

**使用 Go 原生 TLS。** 配置证书/私钥绝对路径，并将监听改成需要的受控接口和未被占用的非特权端口，例如 `0.0.0.0:8443`。证书私钥应只允许服务账号读取；不要放进网页静态资源目录。直接 TLS 不需要 Nginx/Caddy。公开 MCP 接入要求客户端信任的证书；自签名证书用于隔离测试，不能视作 ChatGPT 生产接入已验证。

请先确认端口空闲。`gossh check -listen` 临时绑定配置地址后立即关闭，冲突会明确报错。它不证明外部 DNS、证书链或防火墙可达，请从外部网络单独验证。

只有显式设置 `allow_insecure_loopback=true` 且公开 URL、监听都为本地回环时，才允许开发用 HTTP；生产不要启用此例外。默认配置通过受信代理提供 HTTPS，本地监听不是可直接在公网开放的明文服务。

## 配置预算

完整默认字段见 `config/config.example.json`，以程序的 `check` 命令为准。配置错误、未知字段和不合理资源上限会使启动失败。

| 字段 | 默认值 | 影响 |
|---|---:|---|
| `web_session_hours` | 0 | 自动选择，HTTPS 默认 90 天，本机 HTTP 开发模式默认 12 小时 |
| `max_sessions` | 8 | 持久终端总上限；客户端断开不会自动释放 |
| `max_jobs` | 4 | 同时执行任务预算 |
| `max_transfers` | 1 | 大文件流式传输并发，保护交互延迟 |
| `max_hosts` | 200 | 主机元数据上限；不会定时连接所有主机 |
| `max_file_bytes` | 64 GiB | 单文件服务端上限，不代表 ChatGPT 客户端上传额度 |
| `log_bytes` | 4 MiB | 每个 exec 任务的 stdout/stderr 各自配额，请监测历史磁盘占用 |
| `max_queued_jobs` | 256 | 执行位之外的排队容量，范围 1 到 2048，已结束任务不占位 |
| `terminal_log_bytes` | 8 MiB | 每终端历史预算 |
| `history_enabled` | true | 是否保留私密终端历史；远端程序回显的秘密可能进入历史 |
| `audit_enabled`、`audit_days` | true、30 天 | 元数据审计及保留期 |
| `bandwidth_bytes_per_second` | 0 | 0 表示不限速；需要时设置每秒字节预算 |
| `transfer_retention_hours` | 24 | 可恢复的临时传输状态保留期 |
| `ssh_keepalive_seconds` | 30 | 已建立连接的轻量保活 |
| `allow_public_tunnels` | false | 默认不允许公网监听转发 |
| `url_allow_domains` | 空列表 | 外部文件 URL 的额外限制，不能放宽 SSRF 保护 |
| `gomemlimit_mib` | 24 | Go 软内存预算，不是 RSS 硬上限 |

配置重载通过服务重启完成。普通 SSH Shell 在服务重启时会丢失；只有明确选择了远端 tmux 的会话才可尝试恢复。重启不会自动重放有副作用的 exec 命令，无法核实的旧任务显示未知或待恢复。

## 升级与二进制回滚

仅适用于同一服务管理器下、带 `/opt/cloudssh/INSTALL_MANAGED` 标记及绝对路径版本链接的安装。自定义安装应沿用原管理流程，先备份并验证新版本，切勿手工伪造标记。请先确认没有使用中的终端、任务、隧道和传输。通过独立管理连接执行操作，避免用即将重启的网关操作自身。

```bash
# 在新交付包目录中；脚本校验包内哈希、停止服务并先备份。
sudo ./deploy/install.sh

# 查看当前版本和状态。
gossh version
sudo systemctl status cloudssh.service --no-pager

# 回到上一个已安装版本；先备份当前数据。
sudo ./deploy/rollback.sh
```

安装器保留既有配置、数据和密钥。升级备份位于 `/var/backups/cloudssh/pre-upgrade-*.tar.gz`，其旁边保存原版本路径。版本目录不可用同版本号的不同二进制覆盖；需要新版本号。切换通过原子符号链接完成。启动失败会尽力还原原版本/服务，仍须检查 `journalctl -u cloudssh.service` 中的实际原因。

二进制回滚不会自动覆盖数据库。若将来升级包含不向后兼容的数据迁移，应使用该升级前的完整备份恢复到空数据目录，不能把旧主密钥与新数据库混搭。本版本沿用 RC6 的数据库结构。

## 安全备份

维护命令必须在服务停止时运行。程序和维护 CLI 使用同一数据目录锁，不能同时修改运行中的数据库。

```bash
sudo systemctl stop cloudssh.service
sudo install -d -m 0700 /var/backups/cloudssh
sudo gossh backup -config /etc/cloudssh/config.json \
  -output /var/backups/cloudssh/manual-backup.tar.gz
sudo systemctl start cloudssh.service
```

输出路径必须不存在且位于 `data_dir` 之外。备份使用 SQLite 一致性快照；不会跟随日志中的符号链接，失败会删除不完整归档。归档包含：

```text
data/cloudssh.db
data/logs/...
secrets/master.key
config/config.json
```

**备份内含可解密 SSH 凭据的明文主密钥，拿到归档等价于拿到该网关保存的凭据。** 文件权限 0600 只限制当前系统用户，不能抵御已控制宿主机的攻击者。离机备份应放在受控的加密存储中；不要把备份、数据库、密钥、终端回放或完整下载令牌粘贴到公开日志/工单中。

不要单独复制一个正在写入的 SQLite 文件；使用上面的快照备份。终端回放可能包含远端程序输出的密码、配置和文件内容，关闭历史存储不会撤回此前已保存的历史。

## 从备份恢复

`restore` 保留当前配置，要求目标 `data_dir` 为空（除维护锁）且目标 `master_key` 不存在；它不会覆盖既有数据。先保留原数据和原密钥，或把当前配置改为新空目录。用新路径验证是最稳妥的恢复方法。

```bash
sudo systemctl stop cloudssh.service
# 先保留现有目录/密钥，或把 config.json 中的 data_dir、master_key 改为新空路径。
# 创建目标目录并赋予 cloudssh 用户；若更改默认路径，还须调整 systemd ReadWritePaths。
sudo -u cloudssh gossh restore -config /etc/cloudssh/config.json \
  -archive /secure-readable-path/manual-backup.tar.gz
sudo -u cloudssh gossh check -config /etc/cloudssh/config.json
sudo systemctl start cloudssh.service
```

备份文件必须能被执行恢复的用户读取；不要为方便将其设成全局可读。也可以 root 执行恢复后，把新数据目录和新密钥准确改为 `cloudssh:cloudssh`、目录 0700、文件 0600，再启动服务。不要对其他系统路径递归更改所有权。

恢复先写入私有临时目录，校验成员路径、类型、重复项、大小配额、gzip 校验和、SQLite 完整性和全部主机凭据的可解密性。只接受普通文件，拒绝路径穿越、链接、旧目录中的符号链接和缺少数据库/密钥的归档。当前恢复上限为总解压 16 GiB、单成员 8 GiB、10,000 个成员，超限应先减少不需要的历史再重新生成合法备份。

完成校验后才提交数据库、密钥和历史。提交阶段留下 `.restore-in-progress` 标记用于故障闭锁，成功后删除；正常错误会清理本次创建的部分状态。若发生断电/进程被强杀，保留原备份，将部分恢复目录和密钥移走，再恢复到新的空路径；不要手动删除标记后强行启动不确定的数据组合。

## 密钥轮换与密码恢复

```bash
sudo systemctl stop cloudssh.service
sudo gossh backup -config /etc/cloudssh/config.json \
  -output /var/backups/cloudssh/pre-key-rotation.tar.gz
sudo -u cloudssh gossh rotate-key -config /etc/cloudssh/config.json
sudo systemctl start cloudssh.service
```

轮换使用新的随机 32 字节密钥和新的 AEAD nonce，以事务重写加密主机凭据。暂存密钥及 `.rotation` 标记在数据库提交前同步到磁盘；中断时服务拒绝启动，使用：

```bash
sudo -u cloudssh gossh rotate-key -config /etc/cloudssh/config.json -recover
```

恢复会检查当前密钥和暂存密钥能否解开全部记录；不能确认时拒绝继续，需恢复轮换前备份。成功后创建新的受保护备份。旧备份仍需要它自己携带的旧密钥，不会随当前轮换自动变化。

忘记 Web 密码时，本机管理员可以在服务停止后运行 `sudo -u cloudssh gossh password-reset -config /etc/cloudssh/config.json`。这会撤销所有 Web 会话和 OAuth token/family，不会改变 SSH 主机密码。

## MCP 接入与文件 CLI

MCP URL 是 `<public_url>/mcp`。授权发现、注册和同意流程见 `auth-contract.md`。客户端只获得显式选中的主机与能力；默认 DCR 注册没有任何主机或权限。可以在管理员网页的 MCP 管理中预注册严格回调 URI、授权主机和 scope，再在 ChatGPT/Codex/通用 MCP 客户端配置该 URL。

文件字节通过独立 HTTPS 能力链接传输，不把大文件编码进 MCP 文本。由网页或 `fs_transfer` 获取短期授权 URL 后：

```bash
# 先计算源文件 SHA256，创建 upload 票据时把此值和文件大小给 fs_transfer。
gosshctl sha256 -file ./build.tar.gz

# 把工具返回的真实能力 URL 存入权限0600的普通文件，避免写进shell历史。
gosshctl upload -url-file /secure/path/upload.url -file ./build.tar.gz
gosshctl download -url-file /secure/path/download.url -file ./backup.tar.gz \
  -sha256 EXPECTED_64_HEX_SHA256
```

`upload` 的 `-offset` 用于服务端已确认的续传位置；`download` 的 `-sha256` 接收明确的 64 位十六进制期望摘要，并与实际下载内容校验。未提供期望摘要时，只能报告传输结束及本地摘要，不能宣称源/目标一致性已验证。短期 URL 文件本身是能力凭据，应避免公开日志和历史，过期后删除。下载链接不是“已写入 ChatGPT 文件库”的证明；只有真实客户端接口成功回执才可作此判断。客户端不支持附件桥接时，使用链接或 CLI 路径。

## 卸载与隔离验证

```bash
sudo ./deploy/uninstall.sh
```

卸载停止并禁用服务、删除受管理的二进制及 unit；保留配置、密钥、数据、备份和专用账号。没有自动清空数据的开关。确需永久删除应先独立确认备份和删除范围。

安装包可以用 `./deploy/install.sh --root /absolute/empty-stage --arch amd64` 在临时目录验证文件布局。OpenRC 测试可在命令前设置 `GOSSH_STAGE_INIT=openrc`。此模式不操作系统账号、端口或服务。

## 离线构建

另行解压源码包，在其根目录运行 `bash scripts/build.sh`。发行构建使用 Go 1.27.5 和随包提供的 vendor 及内嵌资源。修改网页后需在 web 目录运行 `npm ci`、`npm run check` 和 `npm run build`，再编译 Go。执行 `bash scripts/package.sh /absolute/outside-source` 可生成安装包和源码包。详见源码包里的 `tests/README.md`。
