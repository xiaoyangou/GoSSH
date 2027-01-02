<a id="top"></a>
<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/cover-phone.webp">
    <img src=".github/images/cover-wide.webp" alt="GoSSH · SSH、SFTP 与 MCP" width="100%">
  </picture>
</p>

<p align="center"><strong>自托管的网页 SSH 终端与 MCP 网关</strong></p>

<p align="center">
  <a href="#ai-deploy"><img src=".github/images/deploy-zh.svg" height="38" alt="AI 一键部署"></a>&nbsp;&nbsp;
  <a href="#download"><img src=".github/images/download-zh.svg" height="38" alt="下载与安装"></a>
</p>

<p align="center">
  <a href="#docker">Docker</a> · <a href="#mcp">接入 MCP</a> · <a href="docs/user-guide.md">使用手册</a> · <a href="https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.6">v1.0.6</a> · <a href="https://github.com/xiaoyangou/GoSSH/blob/main/README.en.md">English</a>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/pocket-zh.png">
    <img src=".github/images/terminal-zh.png" width="100%" alt="GoSSH 多主机终端，在东京主机上查看示例脚本输出并检查应用状态">
  </picture>
  <br>
  <sub>虚构主机与示例脚本输出　<a href=".github/images/terminal-zh.png">桌面端</a> · <a href=".github/images/pocket-zh.png">手机端</a></sub>
</p>

把 GoSSH 部署在自己的 Linux 服务器上，就能从浏览器管理远程主机。电脑上开的终端，可以在手机上接手。需要 AI 协助时，你可以逐个选择允许它访问的主机和工具。

<details>
<summary><strong>更多界面与功能</strong></summary>

### 从电脑切换到手机

可以按标签查找主机、通过多级跳板连接。新开终端会自动申请输入权。切换设备或网络重连后先以只读方式查看，点击「接管输入」再继续操作。HTTPS 默认保持登录 90 天，共用电脑请主动退出。[网页使用手册](docs/user-guide.md)

### 跨主机传文件

左右两栏分别打开一台主机，选择文件就能复制到另一侧。支持在线编辑、传输续传和 SHA-256 校验。[文件传输说明](docs/transfers.md)

<img src=".github/images/sftp-zh.png" width="100%" alt="双栏 SFTP 文件管理，左侧为东京主机，右侧为柏林主机">

### 给每个客户端分配权限

示例中，监控客户端只能查看东京主机和读取文件。开发助手可以在柏林和悉尼的主机上执行命令、查询任务。两份授权可以分别撤销。

<img src=".github/images/mcp-zh.png" width="100%" alt="MCP 管理页展示两个客户端各自的主机范围、权限和撤销按钮">

</details>

<a id="ai-deploy"></a>

## AI 一键部署

准备好一台 Linux 服务器和一个 HTTPS 域名。复制下面整段，交给**已经能在目标服务器执行命令**的 AI 助手。无需把私钥或密码发给 AI。

```text
请按照 GitHub 上的指南
全新部署 GoSSH 1.0.6。
xiaoyangou/GoSSH@v1.0.6
quickstart/AI-DEPLOY.md

确认目标服务器、域名和反向代理。
校验安装包，遇到已有安装就停止。
不要读取或回传密码。
返回登录网址和 MCP 地址。
分别报告本机服务、HTTPS
和 MCP 发现的检查结果。
```

[部署指南](https://github.com/xiaoyangou/GoSSH/blob/v1.0.6/quickstart/AI-DEPLOY.md) · [安装脚本](https://github.com/xiaoyangou/GoSSH/blob/v1.0.6/quickstart/install.py) · [自动安装测试](https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml)

**首次登录**时，请在服务器的私密终端中自行查看 `/root/gossh-initial-password`。将密码保存到密码管理器，确认能登录后删除该文件。

脚本会识别架构、校验发行包、以非 root 账号启动服务并检查本机 MCP 端点。服务只监听 `127.0.0.1:8443`，公网访问还需配置 DNS、证书和同机 HTTPS 反向代理。

<a id="docker"></a>

## Docker 部署

Linux 服务器需安装 Docker 和 Compose v2。将下方域名换成你的 HTTPS 域名。

```bash
(
set -eu
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) exit 1 ;;
esac
mkdir gossh-docker
cd gossh-docker
base=https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6-docker
file=GoSSH-1.0.6-docker-$arch.tar.gz
curl -fLO "$base/$file"
curl -fLO "$base/$file.sha256"
sha256sum -c "$file.sha256"
tar -xzf "$file"
docker load -i image.tar
sed 's/ssh.example.com/ssh.your-domain.com/' config.example.json > config.json
docker compose run --rm gossh init
docker compose up -d
)
```

首次运行按提示设置密码。用宿主机 HTTPS 反向代理转发至 `127.0.0.1:8443`。已有数据卷请跳过初始化。

[Docker Release](https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.6-docker) · [Compose](https://github.com/xiaoyangou/GoSSH/blob/v1.0.6-docker/docker/README.md)

<a id="download"></a>

## 下载与安装

**GoSSH 1.0.6** 支持使用 systemd 的 Linux 和使用 OpenRC 的 Alpine。用 `uname -m` 确认架构。显示 `aarch64` 或 `arm64` 时，选择 arm64 包。网页和 SQLite 随程序一起发布，服务器无需安装 Go、Node.js 或外部数据库。

| 服务器架构 | 下载 | 校验 |
| --- | --- | --- |
| `x86_64` | [amd64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-amd64.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-amd64.tar.gz.sha256) |
| `aarch64` | [arm64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-arm64.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-arm64.tar.gz.sha256) |
| 自行编译 | [源码包](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-source.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-source.tar.gz.sha256) |

<details>
<summary><strong>手动新装</strong> · 校验、初始化、配置 HTTPS 和启动服务</summary>

### 1. 校验安装包

Alpine 请先以 root 执行 `apk add bash coreutils musl-utils ca-certificates tar gzip`。

在下载目录执行下列命令。ARM 服务器把第一行的 `amd64` 换成 `arm64`。

```bash
arch=amd64
v=1.0.6
pkg=GoSSH-$v-linux-$arch
file=$pkg.tar.gz
sha256sum -c \
  "$file.sha256" &&
  tar -xzf "$file" &&
  cd "$pkg" &&
  sha256sum -c SHA256SUMS
```

### 2. 设置域名和管理员密码

两次校验都通过后，在解压目录内以 root 执行安装命令。

```bash
./deploy/install.sh \
  --no-start
```

编辑 `/etc/cloudssh/config.json`，将 `public_url` 设为实际访问地址，例如 `https://ssh.example.com`，不要带路径。再初始化管理员，按提示输入两次至少 12 字节的密码。

```bash
gossh=/usr/local/bin/gossh
su -s /bin/sh cloudssh \
  -c "$gossh init"
"$gossh" check -listen
```

### 3. 配置反向代理并启动

按 [Caddy](deploy/Caddyfile.example) 或 [Nginx](deploy/nginx.conf.example) 示例将 HTTPS 和 WebSocket 请求转发到 `127.0.0.1:8443`。保留 Host 和转发协议头，避免记录含授权码或传输凭据的 URL。

**systemd**

```bash
systemctl enable --now \
  cloudssh.service
```

**Alpine OpenRC**

```bash
rc-update add cloudssh \
  default
rc-service cloudssh start
```

访问域名下的 `/healthz`，确认状态为 `ok`、版本为 `1.0.6`。登录后添加主机，并通过可信渠道核对 SSH 指纹。为兼容已有安装，服务名和配置目录沿用 `cloudssh`，命令入口为 `gossh` 和 `gosshctl`。

</details>

> [!IMPORTANT]
> **已有安装请走[升级与回滚](docs/install.md)流程。** 先备份配置、密钥和数据，保留独立管理通道。确认终端、任务、隧道和传输都空闲后再切换版本。升级无需重新初始化。

<a id="mcp"></a>

## 接入 MCP

<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/gateway-phone.svg">
    <img src=".github/images/gateway.svg" width="100%" alt="浏览器使用 HTTPS，AI 客户端通过 MCP 和 OAuth 接入 GoSSH，再由网关通过 SSH 或 SFTP 连接目标主机">
  </picture>
</p>

网页登录与 MCP 授权彼此独立。建议先让 AI 列出一台测试主机，确认权限范围后再开放其他操作。

1. 在支持 **Streamable HTTP 和 OAuth** 的客户端中添加 `https://你的域名/mcp`。地址必须与 `public_url` 加 `/mcp` 完全一致。
2. 在授权页只选一台测试主机和 `hosts:read`，点击「授权所选」。
3. 发送下面的请求，检查返回的主机是否与授权一致。

```text
请调用 GoSSH 的 hosts 工具，
只列出已授权主机的名称。
不要建立连接或执行命令。
```

<details>
<summary><strong>查看全部 14 个 MCP 工具</strong></summary>

| 用途 | 工具 |
| --- | --- |
| 主机与命令 | `hosts`、`exec` |
| 交互终端 | `shell_open`、`shell_read`、`shell_write`、`shell_control` |
| 后台任务 | `jobs` |
| 文件操作 | `fs_list`、`fs_read`、`fs_write`、`fs_patch`、`fs_manage` |
| 传输与隧道 | `fs_transfer`、`tunnel` |

默认可同时执行 4 个任务，另有 256 个排队名额。已完成记录不占执行名额。收到 `retry_after_ms` 时，按原任务编号或游标继续查询，避免重复执行。

[调用示例](docs/mcp.md) · [JSON Schema](docs/tool-schemas.json) · [OAuth 授权流程](docs/auth-contract.md)

</details>

## 文档与开发

| 想做什么 | 从这里开始 |
| --- | --- |
| 接手终端、管理主机或撤销登录 | [网页使用手册](docs/user-guide.md) |
| 配置备份、恢复与可选的 30 天归档 | [运维指南](docs/install.md) · [归档策略](docs/retention.md) |
| 了解凭据保护和权限边界 | [安全设计](docs/security.md) · [系统架构](docs/architecture.md) |
| 修改代码或复现构建 | [测试步骤](https://github.com/xiaoyangou/GoSSH/blob/main/tests/README.md) · [验证记录](verification/RESULTS.md) · [更新日志](CHANGELOG.md) |

使用 Go 1.27.5 运行 `bash scripts/build.sh` 即可离线编译。要复现发行包，请检出 `v1.0.6` 并运行 `bash scripts/package.sh ../artifacts`。提交问题前请隐去主机地址、凭据、令牌、传输链接和终端隐私内容。

GoSSH 以 Go 实现 SSH 网关，网页编辑器、终端选区和剪贴板等模块改编自 [TanXin 的 CloudSSH](https://github.com/newbietan/CloudSSH)。首页结构参考了 [EdgeSSH](https://github.com/aozorae/EdgeSSH)。详见[上游来源](docs/upstream.md)与[第三方声明](NOTICE)。

<p align="center">
  <a href="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml"><img alt="自动安装测试" src="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/license-Apache_2.0-167967"></a>
  <br>
  <a href="#top">返回顶部 ↑</a>
</p>
