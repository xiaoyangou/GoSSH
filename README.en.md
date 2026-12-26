<div align="center">
  <img src="web/public/icon-192.png" alt="GoSSH" width="76">
  <h1>GoSSH</h1>
  <p><strong>Use SSH in your browser and give MCP clients access to selected hosts.</strong></p>
  <p><a href="README.md">简体中文</a> · <a href="https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.3">Download v1.0.3</a> · <a href="quickstart/install.py">Installer</a> · <a href="docs/tool-schemas.json">MCP schemas</a></p>
  <img src=".github/images/workspace.png" alt="Browser workspace showing fictional hosts and quick connections" width="100%">
</div>

GoSSH is a self-hosted Linux gateway with a browser terminal, SFTP file manager, background jobs and 14 OAuth-scoped MCP tools. The Go executable embeds the web UI and uses SQLite. The server needs no Node.js runtime or separate database.

## Deploy with an AI assistant

Copy the following prompt into an assistant that already has authorized shell access to your server. Keep private keys and passwords out of the conversation.

```text
Install GoSSH 1.0.3 on my designated Linux server using this pinned guide. Read the Chinese instructions and respond in English.
https://raw.githubusercontent.com/xiaoyangou/GoSSH/5f70139ba1bd2e49b2f513b20bb30a694e236ba8/quickstart/AI-DEPLOY.md
Confirm the target, hostname and proxy first. Verify all checksums. Stop if an installation exists.
Never read or transmit my password. Report local health, public HTTPS and MCP discovery separately.
```

The [helper](quickstart/install.py) supports new installations on Linux amd64 and arm64 with systemd or Alpine OpenRC. It binds the service to `127.0.0.1:8443` and stores a generated password in `/root/gossh-initial-password` with mode 0600. Retrieve it privately, save it in your password manager and remove the file once you have verified sign-in. Configure DNS and TLS for your domain separately. See the [Linux installation test](https://github.com/xiaoyangou/GoSSH/actions/workflows/quickstart.yml).

## Manual installation

Download the [amd64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-amd64.tar.gz) or [arm64](https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.3/GoSSH-1.0.3-linux-arm64.tar.gz) archive and its matching `.sha256` file from the [release](https://github.com/xiaoyangou/GoSSH/releases/tag/v1.0.3). Use Bash and GNU coreutils. Change `amd64` to `arm64` for aarch64.

```bash
pkg=GoSSH-1.0.3-linux-amd64
sha256sum -c "$pkg.tar.gz.sha256" &&
  tar -xzf "$pkg.tar.gz" &&
  cd "$pkg" &&
  sha256sum -c SHA256SUMS
```

After both checks succeed, run the following commands as root inside the extracted directory. Set `public_url` to the actual HTTPS origin without a path. Initialize the administrator only on a new installation.

```bash
./deploy/install.sh --no-start
vi /etc/cloudssh/config.json
su -s /bin/sh cloudssh -c '/usr/local/bin/gossh init'
/usr/local/bin/gossh check -listen
```

Use [Caddy](deploy/Caddyfile.example) or [Nginx](deploy/nginx.conf.example) on the same host to forward HTTPS and WebSocket requests. Enable the service with `systemctl enable --now cloudssh.service` or `rc-update add cloudssh default && rc-service cloudssh start`. The service name and data paths retain the original `cloudssh` name for compatibility.

Verify `/healthz`, sign in and confirm the host fingerprint through a trusted channel before connecting. For upgrades, keep an independent management connection, back up your data and wait until terminals, jobs, tunnels and transfers are idle. See the [maintenance guide in Chinese](docs/install.md).

## Connect an MCP client

Add `https://your-host.example/mcp` using Streamable HTTP and OAuth. Grant the minimum capabilities for one test host, then ask the client to list authorized hosts with `hosts`. Web sign-in and MCP access are independent. Follow `retry_after_ms` with the existing job ID or cursor when polling a long-running command.

## Build and license

Use Go 1.27.5 and run `bash scripts/build.sh` for an offline build. To reproduce the published archives, check out `v1.0.3` and run `bash scripts/package.sh ../artifacts`. See the [test guide](tests/README.md) and [release verification](verification/RESULTS.md).

GoSSH is distributed under [Apache 2.0](LICENSE). Selected browser modules and fonts were adapted from [CloudSSH](https://github.com/newbietan/CloudSSH). See [NOTICE](NOTICE) and the [upstream inventory](docs/upstream.md).
