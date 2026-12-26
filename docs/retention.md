# 可选的本机归档

日常连接不依赖归档脚本。任务结束后立即释放执行名额。以下独立脚本适合需要限制历史占用的单机部署。安装器不会启用定时清理，也不会记录管理员密码。

## 适用条件

使用默认数据目录、`127.0.0.1` 监听地址和标准 443 端口的 HTTPS 域名。原生 TLS 模式连接本机的配置端口。使用反向代理时连接本机 443。两种方式均核验域名和证书。依赖 Python 3.9 及以上、SQLite 模块、cron 和 flock。先核对程序路径及系统时钟。

## 启用流程

将程序放在仅限 root 写入的位置。用 root 创建 `/etc/cloudssh/retention.password`，权限设为 0600，仅写一行当前管理员密码。密码保存在本机，管理员改密后需同步更新。无法接受保存密码时请保持关闭。

```bash
install -d -m 0755 /usr/local/libexec
install -m 0700 deploy/openrc/retention.py /usr/local/libexec/cloudssh-retention.py
install -d -m 0700 /var/backups/cloudssh-retention
python3 -I /usr/local/libexec/cloudssh-retention.py --dry-run
```

预览会尝试管理员登录和退出，不会删除记录。确认预览结果，再把 `deploy/openrc/cloudssh.cron` 中的一行加入 root 的用户 crontab，每 5 分钟运行一次。只添加一条，保留其他计划任务。请核对模板里的可执行文件路径，确保 cron 服务已启用。移除该行即可停用。

## 保留范围

任务优先保留最近 16 条已完成记录。通常满 72 小时归档。列表达到 96 条时可提前归档满 15 分钟的合格任务，达到 112 条时压力阈值改为 5 分钟。幂等任务另有 7 天保护期。已确认结束的终端保留 72 小时。运行中、状态未知、可恢复或历史不完整的记录不自动移出。

归档 ZIP 位于 `/var/backups/cloudssh-retention/`，上限 256 MiB。写入后会复核归档和在线状态，再从列表移出匹配的记录。满 30 天且符合清理条件的归档会被删除。用 `python3 -I /usr/local/libexec/cloudssh-retention.py --verify` 校验归档。归档可能包含终端输出中的秘密。请勿放入公开下载目录。

## 只读检查

用 `python3 -I /usr/local/libexec/cloudssh-retention.py --report` 查看在线数量、符合归档条件的数量、受保护或活动记录的状态分布及归档字节占用。该命令只读取本机数据库和归档目录，无需登录。受保护记录不会自动删除，不能据此判断实时活动数。

登录后可通过 `/api/metrics` 的 `control` 查看请求和长等待占用，`ssh.active_tunnels` 表示未停止的规则数，`ssh.active_transfers` 包括未完成、暂停和结果待确认的传输。操作前仍应核对完整的实时列表。
