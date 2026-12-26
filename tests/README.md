# 从源码验证 GoSSH

本版使用 Go 1.27.5 编译。开发测试建议在隔离的 Linux 用户环境执行。需要 Bash、GNU coreutils、tar、gzip、tmux、Python 3.9 以上、OpenSSL 和支持 Go race 检测的 C 工具链。测试数据仅供本机临时使用。不要提供正式服务器的密钥、口令或数据库。

```bash
bash tests/run.sh
(cd deploy/openrc && python3 -B -m unittest test_retention test_local_https)
bash scripts/package.sh ../artifacts
python3 tests/verify_release.py ../artifacts
```

网页测试需要 Node.js、npm 和 Chromium。使用全新解压的源码包，不要以 root 运行。真实后端测试仅监听本机回环地址，并以运行测试的用户执行临时 SSH 命令。若使用系统浏览器，将 PLAYWRIGHT_CHROMIUM_EXECUTABLE 设为浏览器的绝对路径。

```bash
mkdir -p bin/local
go build -mod=vendor -o bin/local/gossh ./cmd/cloudssh
go build -mod=vendor -o bin/local/test-ssh ./cmd/test-ssh
export CLOUDSSH_BINARY="$PWD/bin/local/gossh"
export CLOUDSSH_TEST_SSH_BINARY="$PWD/bin/local/test-ssh"
cd web
npm ci
npm run check && npm run build && npm test
npm run test:r2 && npm run test:ux && npm run test:e2e
npm run test:real
npm run test:oauth
```

`test:oauth` 以临时证书启动本机 HTTPS 网关和测试回调端，使用隔离浏览器上下文验证 HTTPS 与 HTTP 回环回调、令牌交换与防重放、拒绝和禁用 JavaScript 时的手动返回。无需连接外部账户。测试需要 openssl 命令。

更改网页后先重新构建网页资源，再重新编译后端。源码包自带已构建的网页，直接编译发行版本无需 npm。打包前核对 VERSION、网页版本和源码指纹。修改源码后请使用新的版本号，并运行 `python3 scripts/package.py --stamp` 更新 COMMIT。COMMIT 的 src 前缀代表构建输入摘要，不能作为 Git 提交号使用。
