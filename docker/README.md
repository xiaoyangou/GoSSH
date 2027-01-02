# GoSSH 1.0.6 · Docker

Linux amd64 / arm64，Docker Engine + Compose v2。适用于新安装，同机反向代理负责 HTTPS。

在空目录解压对应架构的 Docker 发行包。将下方域名改成自己的域名。

```sh
docker load -i image.tar
sed 's/ssh.example.com/ssh.your-domain.com/' config.example.json > config.json
docker compose run --rm gossh init
docker compose up -d
```

首次初始化按提示输入两次管理员密码，至少 12 个字符。已有数据卷不要重复初始化。使用仓库源码时，可在 docker 目录运行 `bash build.sh` 代替第一条命令。

将域名解析到服务器，宿主机 Caddy 配置示例

```caddyfile
ssh.your-domain.com {
    reverse_proxy 127.0.0.1:8443 {
        flush_interval -1
    }
}
```

访问 `https://ssh.your-domain.com` 登录，MCP 地址为 `https://ssh.your-domain.com/mcp`。用 `curl -fsS https://ssh.your-domain.com/healthz` 检查版本。其他代理须保留 Host，覆盖 X-Forwarded-Proto 为 https，并允许 WebSocket 和流式响应。

- 若 8443 被占用，修改 compose.yaml 中宿主机端口和反向代理。网段冲突时同时修改 subnet、gateway 和 config.json 的 trusted_proxies，只信任实际代理地址。
- 程序以 UID 10001 运行。数据库、日志和主密钥保存在 gossh_state 卷。备份时停止服务，分开妥善保管完整卷和 config.json。保留项目名，勿使用 `docker compose down -v`。
- 更新时先确认无活跃会话、任务、隧道和传输，备份后导入新镜像并更新 image 标签，保留 config.json，执行 `docker compose up -d`。旧的原生安装不会自动迁移。
- 镜像不运行宿主机的归档定时任务。容器内的 localhost 指向容器自身。
