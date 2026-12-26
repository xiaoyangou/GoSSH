#!/usr/bin/env python3
"""Check archives without extracting or executing their contents."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
import sys
import tarfile

VERSION = (Path(__file__).resolve().parents[1] / 'VERSION').read_text().strip()
PREFIX = 'GoSSH-' + VERSION
DB_FIXTURES = {'vendor/modernc.org/sqlite/embed.db','vendor/modernc.org/sqlite/embed2.db'}
FORBIDDEN = {'.git', '.DS_Store', 'node_modules', '__pycache__', 'results', 'reports',
             '.env', 'config.json', 'retention.password', 'secrets', 'master.key', '.ssh'}
SUFFIXES = ('.key','.pem','.p12','.pfx','.pyc','.crt','.sqlite','.db','.db-shm','.db-wal',
            '.log','.har','.zip','.bak','.tar','.gz','.sqlite3','.jsonl')
SECRET = re.compile(rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s+[a-zA-Z0-9+/]{32,}|'
                    rb'(?:github_pat_|ghp_|AKIA)[a-zA-Z0-9_]{16,}|/Users/[^/\s]+/Documents/')
REQUIRED = {'README.md','VERSION','COMMIT','LICENSE','NOTICE','LICENSES/Go-LICENSE',
            'deploy/cloudssh.service','deploy/openrc/cloudssh','deploy/lib-service.sh',
            'deploy/install.sh','deploy/rollback.sh','deploy/uninstall.sh',
            'config/config.example.json','docs/tool-schemas.json','docs/install.md',
            'verification/RESULTS.md','CHANGELOG.md'}

def check(ok, message):
    if not ok:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def parse(raw):
    sums = {}
    for line in raw.splitlines():
        check(re.fullmatch(r'[a-f0-9]{64}  .+',line), 'Bad checksum line')
        key = line[66:]
        check(key not in sums, 'Duplicate checksum for ' + key)
        sums[key] = line[:64]
    return sums

def verify(archive, kind):
    root = PREFIX + '-' + kind
    source = kind == 'source'
    seen = {}
    texts = {}
    modes = set()
    total = 0
    with tarfile.open(archive, 'r|gz') as tf:
        for m in tf:
            p = PurePosixPath(m.name)
            check(m.isfile() and len(p.parts)>1 and p.parts[0]==root and str(p)==m.name
                  and '..' not in p.parts and not re.search(r'[\\\x00-\x1f]', m.name), m.name)
            name = p.relative_to(root).as_posix()
            check(name not in seen and not (set(p.parts) & FORBIDDEN), name)
            check(name in DB_FIXTURES or not name.lower().endswith(SUFFIXES), name)
            check(m.mode in (0o644,0o755) and m.uid==m.gid==m.mtime==0, name)
            total += m.size
            check(m.size <= 100*1024**2 and total <= 512*1024**2 and len(seen)<10000, name)
            if m.mode==0o755:
                modes.add(name)
            if not source:
                check(p.parts[1] in {'bin','deploy','config','docs','LICENSES','verification'}
                    or (len(p.parts)==2 and name in REQUIRED | {'SHA256SUMS'}), name)
                check(not p.name.startswith('test_'), name)
            data = tf.extractfile(m).read()
            seen[name] = sha(data)
            check(not SECRET.search(data), 'Potential secret or workstation path: ' + name)
            if name.startswith('bin/'):
                arch = {'linux-arm64':183, 'linux-amd64':62}.get(kind)
                check(arch and data[:6]==b'\x7fELF\x02\x01' and
                      int.from_bytes(data[18:20], 'little')==arch, 'Unexpected ELF: '+name)
            if name in {'SHA256SUMS','VERSION','COMMIT','docs/tool-schemas.json',
                         'web/package.json','web/package-lock.json','config/config.example.json'} or (
                name.endswith('.md') and p.parts[1] in ('docs','README.md','CHANGELOG.md','verification')):
                texts[name]=data.decode()
    seen.pop('SHA256SUMS')
    check(parse(texts['SHA256SUMS'])==seen, 'Inner checksum mismatch')
    check(REQUIRED<=seen.keys() and texts['VERSION'].strip()==VERSION, 'Incomplete release')
    check({'deploy/install.sh','deploy/rollback.sh','deploy/uninstall.sh','deploy/openrc/cloudssh'}
          <=modes, 'Missing executable mode')
    check(len({tool['name'] for tool in json.loads(texts['docs/tool-schemas.json'])})==14, 'MCP tools')
    check(json.loads(texts['config/config.example.json'])['public_url']=='https://ssh.example.com',
          'Use an example configuration')
    for name, data in texts.items():
        if name.endswith('.md'):
            for raw in re.findall(r'\]\(([^)]+)\)',data):
                if '://' not in raw and not raw.startswith('#'):
                    dest=posixpath.normpath(posixpath.join(posixpath.dirname(name),raw.split('#')[0]))
                    check(dest in seen, 'Invalid link: '+name+' -> '+dest)
    binaries={n for n in seen if n.startswith('bin/')}
    if source:
        check(not binaries and {'scripts/build.sh','scripts/package.py','scripts/package.sh',
            'go.mod','go.sum','vendor/modules.txt','cmd/cloudssh/main.go','tests/verify_release.py',
            'web/package-lock.json','internal/webassets/static/index.html',
            'internal/auth/oauth_return.go','internal/auth/oauth_return_test.go','web/tests/oauth-callback.mjs'}<=seen.keys(), 'Source set')
        for f in ('web/package.json','web/package-lock.json'):
            check(json.loads(texts[f])['version']==VERSION, 'Wrong web version')
        h=hashlib.sha256()
        for path in sorted(map(PurePosixPath,seen)):
            if path.parts[0] in {'go.mod','go.sum','cmd','vendor','internal','third_party'}:
                h.update(str(path).encode()+b'\0'+bytes.fromhex(seen[str(path)]))
        check(texts['COMMIT'].strip()=='src-'+h.hexdigest()[:16], 'Build fingerprint')
    else:
        check(binaries=={'bin/'+kind+'/'+f for f in ('cloudssh','cloudsshctl')} and binaries<=modes,
              'Binaries or their permissions are incorrect')
    print('PASS', archive.name, len(seen),'files plus verified manifest')
    return {k:v for k,v in seen.items() if k not in binaries}

def main(folder):
    sums = parse((folder/'SHA256SUMS').read_text())
    kinds = ['linux-amd64','linux-arm64','source']
    check(set(sums)=={PREFIX+'-'+k+'.tar.gz' for k in kinds}, 'Unexpected package set')
    manifests = []
    for kind in kinds:
        name=PREFIX+'-'+kind+'.tar.gz'
        archive=folder/name
        check(sha(archive.read_bytes())==sums[name] and
              parse((folder/(name+'.sha256')).read_text())=={name:sums[name]}, name)
        manifests.append(verify(archive,kind))
    check(manifests[0]==manifests[1] and manifests[0].items()<=manifests[2].items(),
          'Runtime packages disagree with each other or source')

if __name__=='__main__':
    main(Path(sys.argv[1]))
