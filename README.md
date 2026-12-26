# GoSSH 1.0.3

在浏览器里管理 SSH 终端、SFTP 文件和后台任务，也可以通过 MCP 连接获授权的客户端。网页、终端字体和编辑器随 Go 程序一起发布。服务器无需安装 Node.js、Go 或外部数据库。

本版修复 MCP 长轮询拥堵和 OAuth 换发令牌的写入一致性问题，增加幂等冲突提示。任务超时从入队开始计时。升级前请阅读[发行说明](CHANGELOG.md)和[MCP 调用约定](docs/mcp.md)。

## 选择安装包

先在服务器上运行 `uname -m`。按结果下载一个运行包及同名的 `.sha256` 文件。

| 服务器架构 | 安装包 |
| --- | --- |
| x86_64 | `GoSSH-1.0.3-linux-amd64.tar.gz` |
| aarch64 或 arm64 | `GoSSH-1.0.3-linux-arm64.tar.gz` |
| 自行编译 | `GoSSH-1.0.3-source.tar.gz`，包含 Go 依赖、网页源码和内嵌网页资源 |

支持使用 systemd 的 Linux 和使用 OpenRC 的 Alpine。请先阅读[安装与升级](docs/install.md)。默认由同机 HTTPS 反向代理转发到 `127.0.0.1:8443`。新装时要设置自己的域名并创建管理员密码。

## 新装

下面以 amd64 为例。ARM 服务器将 `amd64` 改为 `arm64`。Alpine 先以 root 执行 `apk add bash coreutils musl-utils ca-certificates`。先在普通用户目录解压，再以 root 执行安装命令。

```bash
pkg=GoSSH-1.0.3-linux-amd64
sha256sum -c "$pkg.tar.gz.sha256"
tar -xzf "$pkg.tar.gz"
cd "$pkg"
sha256sum -c SHA256SUMS
```

确认两次校验均成功。以下命令在解压目录内用 root 执行。

```bash
./deploy/install.sh --no-start
vi /etc/cloudssh/config.json
su -s /bin/sh cloudssh -c '/usr/local/bin/gossh init'
/usr/local/bin/gossh check -listen
```

将 `public_url` 改为实际 HTTPS 地址，配置 [Caddy](deploy/Caddyfile.example) 或 [Nginx](deploy/nginx.conf.example) 后，选择对应的启动命令。

| 服务管理器 | 启动并设为开机自启 |
| --- | --- |
| systemd | `systemctl enable --now cloudssh.service` |
| OpenRC | `rc-update add cloudssh default && rc-service cloudssh start` |

打开配置的域名登录。访问域名下的 `/healthz` 可查看服务版本。MCP 入口为同一域名下的 `/mcp`，授权时选择主机和权限。首次连接 SSH 主机请核对指纹。

## 已有安装

请保留独立的管理通道。升级会重启服务并断开普通终端，先确认终端、任务、隧道和传输空闲。只对本安装器管理的实例执行 `./deploy/install.sh`。请勿在升级时重复初始化。服务名、配置目录和兼容命令沿用 `cloudssh`，用户命令为 `gossh` 和 `gosshctl`。

- [安装、升级、回滚与恢复](docs/install.md)
- [网页使用](docs/user-guide.md) · [MCP 接入](docs/mcp.md) · [工具定义](docs/tool-schemas.json)
- [可选的 30 天历史归档](docs/retention.md) · [安全边界](docs/security.md)
- [发行说明](CHANGELOG.md) · [项目来源](docs/upstream.md) · [许可证](LICENSE) · [第三方声明](NOTICE)
