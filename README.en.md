<a id="top"></a>
<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/cover-phone.webp">
    <img src=".github/images/cover-wide.webp" alt="GoSSH · SSH, SFTP and MCP" width="100%">
  </picture>
</p>

<p align="center"><strong>Self-hosted SSH and MCP gateway</strong></p>

<p align="center">
  <a href="#ai-deploy"><img src=".github/images/deploy-en.svg" height="38" alt="Deploy with AI"></a>&nbsp;&nbsp;
  <a href="#download"><img src=".github/images/download-en.svg" height="38" alt="Downloads"></a>
</p>

<p align="center">
  <a href="#docker">Docker</a> · <a href="#mcp">MCP setup</a> · <a href="docs/tool-schemas.json">Tools</a> · <a href="https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.6">v1.0.6</a> · <a href="README.md">简体中文</a>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/pocket-en.png">
    <img src=".github/images/terminal-en.png" width="100%" alt="GoSSH terminal showing a sample status script running on the Tokyo demo host">
  </picture>
  <br>
  <sub>Demo hosts and script output　<a href=".github/images/terminal-en.png">Desktop</a> · <a href=".github/images/pocket-en.png">Mobile</a></sub>
</p>

Run GoSSH on your Linux server. Open a shell in your browser, pick it up on your phone and move files between hosts. When you need help, choose which servers and tools an AI assistant can access.

<details>
<summary><strong>Explore the workspace</strong></summary>

### Switch devices

Organize hosts with tags and connect through jump hosts. A new terminal requests control automatically. When you reconnect or open an existing session, you can watch before taking control. HTTPS sessions last 90 days by default. Sign out on shared devices.

### Transfer files between servers

Open a different server in each SFTP pane and copy selected files across. GoSSH also supports in-browser editing, resumable transfers and SHA-256 verification.

<img src=".github/images/sftp-en.png" width="100%" alt="Two SFTP panes open on the Tokyo and Berlin hosts">

### Give each client its own permissions

In this example, System Monitor can list the Tokyo host and read files there. Dev Assistant can run commands and check jobs in Berlin and Sydney. You can revoke either grant independently.

<img src=".github/images/mcp-en.png" width="100%" alt="MCP client cards showing separate scopes and host lists">

</details>

<a id="ai-deploy"></a>

## Deploy with AI

Prepare a Linux server and a domain for HTTPS. Copy this prompt into an assistant that **already has shell access to the target**. Keep passwords and private keys out of the conversation.

```text
Install GoSSH 1.0.6.
Follow this GitHub guide
xiaoyangou/GoSSH@v1.0.6
quickstart/AI-DEPLOY.md

Confirm the host, domain
and proxy. Stop if GoSSH
is already installed.
Verify checksums. Never
read or send passwords.
Share login and MCP URLs.
Check local health, HTTPS
and MCP separately.
```

[Deployment guide in Chinese](https://github.com/xiaoyangou/GoSSH/blob/v1.0.6/quickstart/AI-DEPLOY.md) · [Installer](quickstart/install.py) · [Linux smoke test](https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml)

**First sign-in.** Retrieve the generated password privately from `/root/gossh-initial-password` on the server. Save it in your password manager, verify that you can sign in, then remove the file.

The installer detects the CPU architecture, checks the release archive, starts the service as a dedicated non-root user and verifies local MCP discovery. GoSSH listens on `127.0.0.1:8443`. Public access requires DNS, a trusted certificate and an HTTPS reverse proxy on the same host.

<a id="docker"></a>

## Deploy with Docker

Use Docker Engine and Compose v2 on Linux. Replace the example domain with your HTTPS hostname.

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

Set the password on first use. Proxy HTTPS to `127.0.0.1:8443` on the host. Skip initialization for an existing volume.

[Docker Release](https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.6-docker) · [Compose](https://github.com/xiaoyangou/GoSSH/blob/v1.0.6-docker/docker/README.md)

<a id="download"></a>

## Downloads

**GoSSH 1.0.6** supports Linux with systemd and Alpine with OpenRC. Run `uname -m` to pick your archive and checksum. Both `aarch64` and `arm64` use the arm64 build. The release includes the web UI and SQLite. You can run it without Go, Node.js or an external database.

| CPU | Archive | Check |
| --- | --- | --- |
| `x86_64` | [amd64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-amd64.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-amd64.tar.gz.sha256) |
| `aarch64` | [arm64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-arm64.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-linux-arm64.tar.gz.sha256) |
| Any | [Source](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-source.tar.gz) | [SHA-256](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/GoSSH-1.0.6-source.tar.gz.sha256) |

<details>
<summary><strong>Manual installation</strong> · Verify, initialize, configure TLS and start</summary>

### 1. Verify the archive

Alpine users should first run `apk add bash coreutils musl-utils ca-certificates tar gzip` as root. In your download directory, run the commands below. Replace `amd64` with `arm64` on ARM.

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

### 2. Configure the domain and administrator

After both checks pass, install as root in the extracted directory.

```bash
./deploy/install.sh \
  --no-start
```

Edit `/etc/cloudssh/config.json`. Set `public_url` to your HTTPS origin without a path, such as `https://ssh.example.com`. Initialize the administrator and enter a password of at least 12 bytes when prompted.

```bash
gossh=/usr/local/bin/gossh
su -s /bin/sh cloudssh \
  -c "$gossh init"
"$gossh" check -listen
```

### 3. Enable HTTPS and start the service

Configure [Caddy](deploy/Caddyfile.example) or [Nginx](deploy/nginx.conf.example) to forward HTTPS and WebSocket requests to `127.0.0.1:8443`. Preserve the Host and forwarded protocol headers. Avoid logging URLs that contain authorization codes or file transfer credentials.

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

Check that `/healthz` reports `ok` and version `1.0.6`. Sign in and verify each SSH host fingerprint through a trusted channel. Service and configuration paths retain the `cloudssh` name for compatibility. The command-line tools are `gossh` and `gosshctl`.

</details>

> [!IMPORTANT]
> **Upgrading an existing instance?** Back up the configuration, keys and data. Keep an independent management connection and wait for terminals, jobs, transfers and tunnels to go idle. Skip initialization. See the [upgrade and recovery guide in Chinese](docs/install.md).

<a id="mcp"></a>

## MCP setup

<p align="center">
  <picture>
    <source media="(max-width: 680px)" srcset=".github/images/gateway-phone.svg">
    <img src=".github/images/gateway.svg" width="100%" alt="Browser HTTPS and MCP clients using OAuth connect to GoSSH, which opens SSH and SFTP connections to remote hosts">
  </picture>
</p>

Web sign-in and MCP authorization are independent. Start with a single test host and read-only access.

1. Add `https://your-host.example/mcp` to a client that supports **Streamable HTTP and OAuth**. The URL must exactly match `public_url` plus `/mcp`.
2. On the consent page select one test host and `hosts:read`, then approve.
3. Send this prompt and verify that only your chosen host appears.

```text
Use the GoSSH hosts tool.
List only the names of
authorized hosts. Do not
connect or run commands.
```

<details>
<summary><strong>All 14 MCP tools</strong></summary>

| Purpose | Tools |
| --- | --- |
| Hosts and commands | `hosts`, `exec` |
| Interactive terminals | `shell_open`, `shell_read`, `shell_write`, `shell_control` |
| Background jobs | `jobs` |
| File operations | `fs_list`, `fs_read`, `fs_write`, `fs_patch`, `fs_manage` |
| Transfers and tunnels | `fs_transfer`, `tunnel` |

By default, four jobs can run concurrently and another 256 can queue. Completed jobs free their slots. If a tool returns `retry_after_ms`, poll with the same job ID or cursor to avoid duplicate execution.

[Tool schemas](docs/tool-schemas.json) · [MCP examples](docs/mcp.md) · [OAuth contract](docs/auth-contract.md)

</details>

## Documentation and development

The detailed guides are in Chinese.

| Topic | Reference |
| --- | --- |
| Terminals and file transfers | [User guide](docs/user-guide.md) · [Transfers](docs/transfers.md) |
| Backup, recovery and optional 30-day retention | [Operations](docs/install.md) · [Retention](docs/retention.md) |
| Credentials and access control | [Security](docs/security.md) · [Architecture](docs/architecture.md) |
| Build and validation | [Tests](tests/README.md) · [Verification](verification/RESULTS.md) · [Changelog](CHANGELOG.md) |

Use Go 1.27.5 and run `bash scripts/build.sh` for an offline build. To reproduce release archives, check out `v1.0.6` and run `bash scripts/package.sh ../artifacts`. Remove private host details, credentials, tokens, transfer URLs and sensitive terminal output from bug reports.

GoSSH implements the gateway in Go. Parts of the web editor, terminal selection and clipboard handling were adapted from [CloudSSH by TanXin](https://github.com/newbietan/CloudSSH). The repository layout draws inspiration from [EdgeSSH](https://github.com/aozorae/EdgeSSH). See the [upstream inventory](docs/upstream.md) and [NOTICE](NOTICE).

<p align="center">
  <a href="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml"><img alt="Fresh install test" src="https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Apache License 2.0" src="https://img.shields.io/badge/license-Apache_2.0-167967"></a>
  <br>
  <a href="#top">Back to top ↑</a>
</p>
