# 让 AI 部署 GoSSH 1.0.3

适用于能在目标 Linux 服务器执行命令的 AI 助手。普通聊天窗口没有服务器权限时，只能提供操作指导。通过已连接的终端或 SSH 配置选择服务器，别把私钥、管理密码或 API 令牌发进聊天。

## 复制给 AI

```text
请按 https://raw.githubusercontent.com/xiaoyangou/GoSSH/main/quickstart/AI-DEPLOY.md 在我指定的 Linux 服务器全新部署 GoSSH 1.0.3。先确认目标、域名和已有反向代理。只使用校验通过的固定版本，发现旧安装就停止。不要读取或回传密码。完成后分别报告本机服务、HTTPS 和 MCP 发现结果。
```

## 给部署助手的操作步骤

1. 确认用户指定的服务器、独立域名和允许修改的范围。没有目标或域名时一次问清。使用独立管理通道，保留当前 SSH 会话。只处理新安装。先检查已有服务、容器、反代站点和自定义安装目录。发现 GoSSH 或 CloudSSH 实例、遗留数据、端口冲突或归属不明时停止，返回[升级指南](https://github.com/xiaoyangou/GoSSH/blob/main/docs/install.md)。不得卸载、重置密码、重复初始化或停用其他服务。
2. 检查 Linux 架构及服务管理器。支持 x86_64、aarch64 和 arm64，要求 systemd 或 Alpine OpenRC。需要 Python 3.9+、curl、CA 证书、Bash、GNU coreutils、tar、gzip、getent、su 和账号管理工具。Alpine 缺依赖时可在授权范围内运行 `apk add python3 curl ca-certificates bash coreutils tar gzip musl-utils`。用户无需安装 Go、Node.js 或外部数据库。
3. 仅在目标机的独立 root shell 中执行下列代码。将 `ssh.example.com` 替换为用户确认的纯域名。保持 HTTPS 443，不传入端口、协议或路径。预检不写入安装目录。下载失败、校验失败或环境不符时停止，禁止关闭 TLS 检查或改用未经核验的镜像。

```bash
set -eu
umask 077
host='ssh.example.com'
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 \
  https://raw.githubusercontent.com/xiaoyangou/GoSSH/7634df1f0a9cf0c5ead9cad7f4e73bed1b804ea4/quickstart/install.py \
  -o "$work/install.py"
printf '%s  %s\n' 77ff7db5a33e107873c46046a9c6a2c2c6f265f5bead805ac338870a3006853b "$work/install.py" | sha256sum -c -
python3 -I "$work/install.py" --domain "$host"
python3 -I "$work/install.py" --domain "$host" --install
```

脚本固定了 [1.0.3 发行包](https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.3) 的 SHA-256，在解压前核对压缩包，解压后再核对文件清单。它安装专用非 root 服务、配置开机启动、初始化管理员并检查本机健康状态及 MCP 资源地址。仅需检查环境时，省略最后一行。只想核对安装包可运行 `python3 -I install.py --verify-only --arch amd64`，也可将架构换为 `arm64`。

4. 初始密码保存在服务器的 `/root/gossh-initial-password`，权限 0600。只告诉用户保存位置，禁止读取、打印、转发或写入日志。用户应在自己的私密终端查看并存进密码管理器，验证登录后自行删除该文件。删除文件不会更改密码。失败时保留现场，报告已完成的步骤与脱敏错误，检查 `cloudssh` 服务状态，不自动清理或重新初始化。
5. 后端只监听 `127.0.0.1:8443`。如果已获站点配置授权，在同机反向代理上增加独立 HTTPS 站点。先备份相关配置，保留其他虚拟主机。按 [Caddy](https://github.com/xiaoyangou/GoSSH/blob/v1.0.3/deploy/Caddyfile.example) 或 [Nginx](https://github.com/xiaoyangou/GoSSH/blob/v1.0.3/deploy/nginx.conf.example) 模板配置域名、可信证书、原始 Host、X-Forwarded-Proto、WebSocket 和流式响应。避免记录带查询参数的 URI。先验证代理配置再平滑重载，失败时还原本次变更。未经授权不要安装新代理、改 DNS、防火墙、系统 SSH 或其他服务。代理或证书尚未就绪时，标明“本机安装成功，公网待配置”，列出缺项。
6. 通过实际域名验证以下三项。不要带管理员 Cookie 或令牌，不要跳过证书校验。可从独立外部网络复核公网可达性。

```bash
host='ssh.example.com'
curl -q -fsS --max-time 15 "https://$host/healthz"
curl -q -fsS --max-time 15 "https://$host/.well-known/oauth-protected-resource/mcp"
curl -q -sS --max-time 15 -o /dev/null -w '%{http_code}\n' "https://$host/mcp"
```

依次检查 `status=ok` 和 `version=1.0.3`、`resource=https://实际域名/mcp`、匿名请求返回 `401`。返回登录网址、MCP 地址、版本、服务管理器、检查结果和待办。MCP 发现成功只说明端点可用。用户仍应自行登录、核对 SSH 主机指纹，并在客户端 OAuth 页面选择主机和最少权限。没有真实授权时不要声称客户端已连通。

## 安装范围

新建服务沿用 `cloudssh` 服务名，配置在 `/etc/cloudssh`，数据在 `/var/lib/cloudssh`，版本位于 `/opt/cloudssh`。脚本不配送域名和证书，不修改已有代理，也不对现有实例执行升级。安装脚本和工作流独立于 1.0.3 原始运行包，可[审阅固定版本的脚本](https://github.com/xiaoyangou/GoSSH/blob/7634df1f0a9cf0c5ead9cad7f4e73bed1b804ea4/quickstart/install.py)及[安装测试](https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml)。
