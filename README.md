<div align="center">
  <img src="web/public/icon-192.png" alt="GoSSH" width="76">
  <h1>GoSSH</h1>
  <p><strong>在浏览器里操作 SSH，让 AI 通过 MCP 访问你选定的主机。</strong></p>
  <p>一台 Linux 服务器就能运行。网页终端、SFTP、后台任务和 OAuth 授权随程序一起安装。</p>
  <p>
    <a href="https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.3"><img alt="GoSSH 1.0.3" src="https://img.shields.io/badge/release-v1.0.3-15866c"></a>
    <a href="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml"><img alt="Fresh install" src="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml/badge.svg"></a>
    <a href="docs/mcp.md"><img alt="14 MCP tools" src="https://img.shields.io/badge/MCP-14_tools-325a83"></a>
    <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-546e7a"></a>
  </p>
  <p><strong><a href="#ai-deploy">AI 一键部署</a></strong> · <a href="#download">手动安装</a> · <a href="#mcp">接入 MCP</a> · <a href="docs/user-guide.md">使用手册</a> · <a href="https://github.com/xiaoyangou/GoSSH/blob/main/README.en.md">English</a></p>
  <img src=".github/images/workspace.png" alt="GoSSH 深色工作台，左侧为主机和工具，右侧可快速连接最近使用的主机" width="100%">
  <sub>演示使用虚构主机和文档保留地址。</sub>
</div>

<a id="ai-deploy"></a>
## AI 一键部署

把下面整段复制给**已获目标服务器终端权限**的 AI 助手。准备好服务器名称和 HTTPS 域名即可，私钥和密码留在自己的设备上。

```text
请在我指定的 Linux 服务器全新部署 GoSSH 1.0.3，按这份固定版本指南操作
https://raw.githubusercontent.com/xiaoyangou/GoSSH/5f70139ba1bd2e49b2f513b20bb30a694e236ba8/quickstart/AI-DEPLOY.md
先确认服务器、域名和反向代理。只用校验通过的安装包。遇到已有实例就停下，不要读取或回传密码。
完成后给我登录网址、MCP 地址，分别说明本机服务、外网 HTTPS 和 MCP 发现是否通过。
```

[查看部署步骤](https://github.com/xiaoyangou/GoSSH/blob/main/quickstart/AI-DEPLOY.md) · [审阅安装脚本](https://github.com/xiaoyangou/GoSSH/blob/main/quickstart/install.py) · [查看 Ubuntu 安装测试](https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml)

脚本自动识别架构，检查端口和已有安装，核对压缩包及内部文件，创建非 root 服务并验证本机 MCP 发现。初始密码只保存在目标机的 `/root/gossh-initial-password`。请自行登录服务器查看，存入密码管理器并确认能登录后删除该文件。

安装后的服务仅监听 `127.0.0.1:8443`。对外访问还需域名、可信证书和同机 HTTPS 反向代理。AI 只能在你授权的范围内配置站点。**已有安装请走[升级与回滚](docs/install.md)，不要再次初始化。**

## 浏览器和 AI 如何配合

| 场景 | 操作方式 |
| --- | --- |
| 跨设备接手终端 | 新建会话自动申请输入权，其他窗口可旁观。网络重连后手动接管，避免浏览器与 AI 同时输入。 |
| 运行长任务 | 把命令放入后台，按任务编号查看状态、退出码和输出。默认同时执行 4 个任务，另可排队 256 个，已完成记录不占执行名额。 |
| 编辑和传输 | 在浏览器中用 SFTP 浏览、编辑或传输文件。MCP 支持按版本修改、SHA-256 核对和短期传输链接。 |
| 管理主机 | 支持多级跳板、标签、收藏和 SSH 指纹确认。HTTPS 默认保持登录 90 天，可退出或撤销其他设备。 |
| 维护记录 | 查询审计记录，按需启用 [30 天滚动归档](docs/retention.md)。默认安装不自动清理历史。 |

<details>
<summary>查看手机上的快速连接</summary>
<p align="center"><img src=".github/images/mobile.png" width="310" alt="手机上的 GoSSH 工作台"></p>
</details>

<a id="download"></a>
## 手动安装

在服务器上执行 `uname -m`，下载对应的运行包和同名校验文件。支持 systemd 和 Alpine OpenRC，无需在目标机安装 Go、Node.js 或外部数据库。

| 平台 | 1.0.3 正式版 | SHA-256 |
| --- | --- | --- |
| Linux x86_64 | [amd64 运行包](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-amd64.tar.gz) | [校验文件](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-amd64.tar.gz.sha256) |
| Linux aarch64 / arm64 | [arm64 运行包](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-arm64.tar.gz) | [校验文件](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-arm64.tar.gz.sha256) |
| 离线构建 | [源码、Go 依赖和内嵌网页](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-source.tar.gz) | [校验文件](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-source.tar.gz.sha256) |

### 1. 校验和解压

在下载目录中执行。Alpine 请先以 root 运行 `apk add bash coreutils musl-utils ca-certificates tar gzip`。

```bash
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "不支持当前架构" && exit 1 ;;
esac
pkg=GoSSH-1.0.3-linux-$arch
sha256sum -c "$pkg.tar.gz.sha256" &&
  tar -xzf "$pkg.tar.gz" &&
  cd "$pkg" &&
  sha256sum -c SHA256SUMS
```

### 2. 设置域名和管理员密码

两次校验都成功后，在解压目录内以 root 执行。将 `public_url` 改为实际访问地址，例如 `https://ssh.example.com`。域名不能带路径。初始化时在终端输入两次至少 12 字节的密码。

```bash
./deploy/install.sh --no-start
vi /etc/cloudssh/config.json
su -s /bin/sh cloudssh -c '/usr/local/bin/gossh init'
/usr/local/bin/gossh check -listen
```

### 3. 配置 HTTPS 并启动

参照 [Caddy](deploy/Caddyfile.example) 或 [Nginx](deploy/nginx.conf.example) 将 HTTPS 和 WebSocket 请求转发到 `127.0.0.1:8443`。保留 Host 和转发协议头，避免记录包含授权码或传输凭据的 URL。

| 服务管理器 | 启动并设置开机自启 |
| --- | --- |
| systemd | `systemctl enable --now cloudssh.service` |
| OpenRC | `rc-update add cloudssh default && rc-service cloudssh start` |

访问域名下的 `/healthz`，确认状态为 `ok`、版本为 `1.0.3`。登录后添加第一台主机，通过可信渠道核对 SSH 指纹。服务名和配置路径沿用 `cloudssh`，命令入口为 `gossh` 和 `gosshctl`。

<a id="mcp"></a>
## 接入 MCP

1. 在支持 **Streamable HTTP 与 OAuth** 的客户端中添加 `https://你的域名/mcp`。地址必须与 `public_url` 加 `/mcp` 完全一致。
2. 在浏览器中授权，先只选择测试主机和读取所需的权限。网页登录与客户端授权彼此独立。
3. 让客户端执行一次只读查询，确认返回的主机范围。需要执行命令、修改文件或建立隧道时再单独授权。

```text
请调用 GoSSH 的 hosts 工具列出我已授权的主机，只显示名称和状态。不要建立连接或执行命令。
```

14 个工具覆盖主机、命令、交互式终端、任务、文件和端口转发。等待请求收到 `retry_after_ms` 时，沿用原任务编号或游标继续查询，避免重复执行。

[工具与示例](docs/mcp.md) · [JSON Schema](docs/tool-schemas.json) · [OAuth 授权流程](docs/auth-contract.md) · [文件传输](docs/transfers.md)

## 运维与开发

- **升级前**保留独立管理通道，备份配置、密钥和数据。确认终端、任务、隧道与传输空闲后再切换。见[安装与恢复](docs/install.md)和[更新记录](CHANGELOG.md)。
- **本地构建**使用 Go 1.27.5，运行 `bash scripts/build.sh` 离线编译两个架构。复现正式包请检出 `v1.0.3`，运行 `bash scripts/package.sh ../artifacts`。主分支另含 GitHub 展示和 AI 部署文件。
- **参与开发**请阅读[架构](docs/architecture.md)、[安全边界](docs/security.md)、[测试步骤](https://github.com/xiaoyangou/GoSSH/blob/main/tests/README.md)和[验证记录](verification/RESULTS.md)。提交问题时请隐藏主机地址、密码、令牌、传输链接和终端内容。

## 来源与许可

GoSSH 使用 Go 实现 SSH 网关，网页编辑器、终端选区、剪贴板等部分改编自 [TanXin 的 CloudSSH](https://github.com/newbietan/CloudSSH)。仓库首页的组织方式参考了 [EdgeSSH](https://github.com/aozorae/EdgeSSH)。

项目按 [Apache License 2.0](LICENSE) 发布。详见[上游来源与改动](docs/upstream.md)及[第三方声明](NOTICE)。
