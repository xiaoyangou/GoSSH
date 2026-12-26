#!/usr/bin/env python3
"""GoSSH first install only. Run with python3 -I. Never upgrades an existing host."""
import argparse
import grp
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

VERSION = '1.0.3'
BASE = 'https://github.com/xiaoyangou/GoSSH/releases/download/v' + VERSION
DIGEST = {
    'amd64': '4b3ae4b3c4c1962dd6c5eb946f30040658e65ed4c235a5ccf522874cd2d89dae',
    'arm64': 'c21557ddc1fa26ae0e8f981b83138b54e998cef9c5304d0c7279910a5807d003',
}
PASSWORD = Path('/root/gossh-initial-password')
CONFIG = Path('/etc/cloudssh/config.json')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'HOME': '/root'}
RESERVED = (
    '/etc/cloudssh', '/opt/cloudssh', '/var/lib/cloudssh', '/var/backups/cloudssh',
    '/etc/gossh', '/opt/gossh', '/var/lib/gossh', '/var/log/cloudssh.log',
    '/run/cloudssh.pid', '/etc/init.d/cloudssh', '/etc/init.d/gossh', PASSWORD,
    *('/usr/local/bin/' + cmd for cmd in ('gossh', 'gosshctl', 'cloudssh', 'cloudsshctl')),
    *(f'/{base}/systemd/system/{name}.service'
      for base in ('etc', 'run', 'usr/lib', 'lib', 'usr/local/lib')
      for name in ('cloudssh', 'gossh')),
)


def run(*args, cwd='/'):
    subprocess.run(args, check=True, env=ENV, cwd=cwd, stdin=subprocess.DEVNULL)


def domain(value):
    value = value.lower()
    labels = value.split('.')
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch('[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels)
            or re.search(r'(^|\.)example\.(com|org|net)$', value)):
        raise argparse.ArgumentTypeError('Supply a real DNS hostname without scheme, port or path.')
    return value


def machine():
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine())
    if platform.system() != 'Linux' or not arch:
        raise SystemExit('Install requires Linux x86_64 or arm64.')
    return arch


def preflight():
    for path in RESERVED:
        if os.path.lexists(path):
            raise SystemExit(f'Existing path {path}. Fresh installs only. No changes made.')
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup('cloudssh')
        except KeyError:
            continue
        raise SystemExit('Existing cloudssh account or group. No changes made.')
    commands = 'curl tar gzip sha256sum bash getent su install mv cmp'
    if Path('/run/systemd/system').is_dir():
        manager = 'systemd'
        commands += ' systemctl groupadd useradd'
    elif Path('/run/openrc').is_dir() and Path('/etc/alpine-release').exists():
        manager = 'openrc'
        commands += ' rc-service rc-update adduser addgroup'
    else:
        raise SystemExit('Requires running systemd or Alpine OpenRC.')
    for cmd in commands.split():
        if not shutil.which(cmd, path=ENV['PATH']):
            raise SystemExit('Missing command ' + cmd)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 8443))
    return manager


def bundle(folder, arch):
    name = f'GoSSH-{VERSION}-linux-{arch}'
    archive = folder / (name + '.tar.gz')
    run('curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
        '--retry', '2', '--max-time', '150', '--max-filesize', '20000000',
        '-o', archive, f'{BASE}/{archive.name}')
    if hashlib.sha256(archive.read_bytes()).hexdigest() != DIGEST[arch]:
        raise SystemExit('Unexpected release SHA-256. Refusing extraction.')
    run('tar', '-xzf', archive, '-C', folder)
    root = folder / name
    run('sha256sum', '--quiet', '-c', 'SHA256SUMS', cwd=root)
    if (root / 'VERSION').read_text().strip() != VERSION:
        raise SystemExit('Unexpected version.')
    print(f'GoSSH {VERSION} linux-{arch} archive and manifest verified.', flush=True)
    return root


def initialize():
    account = pwd.getpwnam('cloudssh')
    # Never send the password through argv, environment variables, stdout or logs.
    with PASSWORD.open('xb') as saved:
        saved.write(secrets.token_urlsafe(32).encode('ascii') + b'\n')
    print(f'Administrator password saved locally in {PASSWORD} (root only).', flush=True)
    with tempfile.TemporaryDirectory(dir='/run', prefix='gossh-init-') as td:
        source = Path(td) / 'password'
        shutil.copyfile(PASSWORD, source)
        os.chown(source, account.pw_uid, account.pw_gid)
        os.chown(td, 0, account.pw_gid)
        os.chmod(td, 0o710)
        run('su', '-s', '/bin/sh', 'cloudssh', '-c',
            '/usr/local/bin/gossh init -password-file ' + str(source))


def probe(host, path):
    conn = http.client.HTTPConnection('127.0.0.1', 8443, timeout=3)
    try:
        conn.request('GET', path, headers={'Host': host, 'X-Forwarded-Proto': 'https'})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError('non-200 on ' + path)
        return json.loads(response.read(65536))
    finally:
        conn.close()


def verify(host):
    for _ in range(20):
        try:
            health = probe(host, '/healthz')
            resource = probe(host, '/.well-known/oauth-protected-resource/mcp')
            if (health.get('status') == 'ok' and health.get('version') == VERSION
                    and resource.get('resource') == 'https://' + host + '/mcp'):
                print('Loopback health and MCP discovery passed. Public HTTPS still needs verification.')
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise SystemExit('Local checks failed. Inspect cloudssh service status. Do not reinitialize.')


def install(root, host, manager):
    if preflight() != manager:
        raise SystemExit('Service manager changed. Stopping.')
    run('bash', root / 'deploy/install.sh', '--no-start')
    config = json.loads(CONFIG.read_text())
    if config['listen'] != '127.0.0.1:8443' or config['public_url'] != 'https://ssh.example.com':
        raise SystemExit('Unexpected configuration. Stopping.')
    config['public_url'] = 'https://' + host
    CONFIG.write_text(json.dumps(config, indent=2) + '\n')
    run('/usr/local/bin/gossh', 'check', '-listen')
    initialize()
    if manager == 'systemd':
        run('systemctl', 'enable', '--now', 'cloudssh.service')
    else:
        run('rc-update', 'add', 'cloudssh', 'default')
        run('rc-service', 'cloudssh', 'start')
    verify(host)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--install', action='store_true', help='initialize a NEW Linux installation')
    mode.add_argument('--verify-only', action='store_true', help='only download and verify a release')
    p.add_argument('--arch', choices=DIGEST, help='only with --verify-only')
    p.add_argument('--domain', type=domain, help='public HTTPS hostname, e.g. ssh.yourdomain.tld')
    args = p.parse_args()
    os.umask(0o077)
    if args.verify_only:
        with tempfile.TemporaryDirectory() as folder:
            bundle(Path(folder), args.arch or machine())
        return
    if args.arch or not args.domain:
        p.error('--domain required. --arch is only for --verify-only.')
    if os.geteuid() != 0:
        p.error('Run preflight or installation as root on the target host.')
    arch = machine()
    manager = preflight()
    print(f'{manager} linux-{arch} → https://{args.domain} via 127.0.0.1:8443', flush=True)
    if not args.install:
        print('Preflight passed. No changes made. Use --install for a fresh installation.')
        return
    with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='gossh-') as folder:
        install(bundle(Path(folder), arch), args.domain, manager)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f'Installation stopped. Check the local state before retrying. {error}')
