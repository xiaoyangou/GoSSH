"""Build normalized source and binary archives from explicit input sets."""
import gzip
import hashlib
import io
from pathlib import Path
import re
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / 'VERSION').read_text().strip()
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', VERSION):
    raise SystemExit('Expected a stable x.y.z version')
PREFIX = 'GoSSH-' + VERSION

def tree(*dirs):
    for dirname in dirs:
        for p in (ROOT / dirname).rglob('*'):
            if p.is_symlink():
                raise ValueError('Unexpected symlink: ' + str(p))
            if p.name == '.DS_Store' or '__pycache__' in p.parts:
                continue
            if dirname == 'third_party' and p.name.endswith('_test.go'):
                continue
            if p.is_file():
                yield p.relative_to(ROOT).as_posix()

def fingerprint(files):
    digest = hashlib.sha256()
    for p in sorted(map(Path, files)):
        digest.update(p.as_posix().encode() + b'\0' + hashlib.sha256((ROOT/p).read_bytes()).digest())
    return 'src-' + digest.hexdigest()[:16]

def executable(path):
    return path.startswith('bin/') or path.endswith('.sh') or path in (
        'deploy/openrc/cloudssh', 'deploy/openrc/retention.py')

def pack(out, label, files):
    name = PREFIX + '-' + label
    target = out / (name + '.tar.gz')
    with target.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw,
            mtime=0, compresslevel=6) as gz, tarfile.open(fileobj=gz, mode='w|',
            format=tarfile.PAX_FORMAT) as tar:
        def add(rel, data):
            member = tarfile.TarInfo(name + '/' + rel)
            member.size = len(data)
            member.mode = 0o755 if executable(rel) else 0o644
            tar.addfile(member, io.BytesIO(data))
        manifest = []
        for rel in sorted(files):
            p = ROOT / rel
            if p.resolve() != p or not p.is_file() or not p.is_relative_to(ROOT):
                raise ValueError('Invalid input: ' + rel)
            data = p.read_bytes()
            add(rel, data)
            manifest.append(hashlib.sha256(data).hexdigest() + '  ' + rel + '\n')
        add('SHA256SUMS', ''.join(manifest).encode())
    line = hashlib.sha256(target.read_bytes()).hexdigest() + '  ' + target.name + '\n'
    (out / (target.name + '.sha256')).write_text(line)
    return line

def main(arg):
    go = {'go.mod', 'go.sum', *tree('cmd','internal','third_party','vendor')}
    stamp = fingerprint(go)
    if arg == '--stamp':
        (ROOT / 'COMMIT').write_text(stamp + '\n')
        print(stamp)
        return
    if stamp != (ROOT / 'COMMIT').read_text().strip():
        raise SystemExit('Build inputs changed. Update version and stamp before rebuilding.')
    out = Path(arg).resolve()
    if out.is_relative_to(ROOT):
        raise SystemExit('Use an output directory outside the source tree')
    out.mkdir(parents=True, exist_ok=True)
    common = set('''README.md CHANGELOG.md NOTICE LICENSE VERSION COMMIT
        config/config.example.json deploy/install.sh deploy/rollback.sh deploy/uninstall.sh
        deploy/lib-service.sh deploy/cloudssh.service deploy/Caddyfile.example
        deploy/nginx.conf.example deploy/openrc/cloudssh deploy/openrc/cloudssh.cron
        deploy/openrc/config.json.template deploy/openrc/retention.py
        verification/RESULTS.md'''.split()) | set(tree('docs', 'LICENSES'))
    source = set('''.gitignore web/package.json web/package-lock.json web/tsconfig.json
        web/icons.mjs web/build.mjs tests/README.md tests/run.sh tests/install-stage.sh
        tests/verify_release.py deploy/openrc/test_retention.py deploy/openrc/test_local_https.py
        scripts/build.sh scripts/package.sh scripts/package.py'''.split()) | go
    source.update(tree('web/src', 'web/public'))
    source.update('web/tests/' + f for f in '''content.test.mjs e2e.mjs r2_credential.cjs
        r2_interactions.cjs r2_startup.cjs r2_web.cjs real-backend.mjs oauth-callback.mjs web-experience.mjs'''.split())
    with tempfile.TemporaryDirectory(dir=out) as scratch:
        stage = Path(scratch)
        checks = []
        for arch in ('linux-amd64', 'linux-arm64'):
            checks.append(pack(stage, arch, common | {'bin/'+arch+'/'+f for f in ('cloudssh','cloudsshctl')}))
        checks.append(pack(stage, 'source', common | source))
        (stage / 'SHA256SUMS').write_text(''.join(checks))
        import subprocess
        subprocess.run([sys.executable, str(ROOT/'tests/verify_release.py'), str(stage)], check=True)
        for p in sorted(stage.iterdir()):
            p.replace(out / p.name)

if __name__ == '__main__':
    main(sys.argv[1])
