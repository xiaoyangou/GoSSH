#!/usr/bin/env python3
"""Archive finished GoSSH records locally before retiring them via its API."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import http.client
import ssl
import socket
from urllib.parse import urlsplit
import shutil
import sqlite3
import stat
import sys
import tempfile
import zipfile
import zlib
from collections import Counter
from contextlib import closing
from pathlib import Path

DATA = Path('/var/lib/cloudssh')
ROOT = Path('/var/backups/cloudssh-retention')
CONFIG = Path('/etc/cloudssh/config.json')
PASSWORD_FILE = Path('/etc/cloudssh/retention.password')
ID = re.compile(r'[0-9a-f]{32}')
LOG = re.compile(r'[0-9]{20}\.log')
KINDS = {'jobs': ('jobs', 'job_id'), 'shells': ('sessions', 'session_id')}
UTC = dt.timezone.utc
MiB = 1 << 20
MAX_TOTAL = 256 * MiB
MIN_FREE = 384 * MiB
KEEP = dt.timedelta(days=30)
PACK = re.compile(r'(jobs|shells)-([0-9a-f]{32})\.zip')


class LocalGoSSH(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection(('127.0.0.1', self.local_port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class Client:
    def __init__(self):
        config = json.loads(CONFIG.read_text())
        target = urlsplit(config['public_url'])
        host, _, port = config['listen'].rpartition(':')
        require(target.scheme == 'https' and target.hostname and not target.username and
                not target.password and target.port in (443, None) and not target.query and
                not target.fragment and target.path in ('', '/') and
                host == '127.0.0.1' and port.isdecimal() and 0 < int(port) < 65536 and
                Path(config['data_dir']) == DATA,
                'unexpected local deployment')
        # Always use TLS with the public certificate name. With an HTTP
        # backend, connect to the HTTPS reverse proxy on this machine.
        self.local_port = int(port) if config.get('tls_cert') else 443
        self.host = target.hostname
        self.origin = 'https://' + target.netloc
        self.context = ssl.create_default_context()
        self.auth = {}

    def request(self, method, path, data=None):
        h = {'Origin': self.origin, **self.auth}
        if data is not None:
            h['Content-Type'] = 'application/json'
        with closing(LocalGoSSH(self.host, 443, timeout=7, context=self.context)) as c:
            c.local_port = self.local_port
            c.request(method, path, None if data is None else json.dumps(data), h)
            r = c.getresponse()
            body = r.read((1 << 20) + 1)
            if r.status >= 300 or len(body) > 1 << 20:
                raise RuntimeError(f'GoSSH API HTTP {r.status}, action stopped')
            return (json.loads(body) if body else {}, r.getheader('Set-Cookie'))

    def login(self):
        res, cookie = self.request('POST', '/api/auth/login',
                                    {'password': PASSWORD_FILE.read_text().strip()})
        if not (res.get('authenticated') and res.get('csrf_token') and cookie):
            raise RuntimeError('GoSSH administrator login not available')
        self.auth = {'Cookie': cookie.split(';', 1)[0], 'X-CSRF-Token': res['csrf_token']}


def failure_type(exc):
    """Only fixed labels may reach maintenance logs, never exception text or paths."""
    if isinstance(exc, (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError)):
        return 'damaged_zip'
    if isinstance(exc, FileNotFoundError):
        return 'missing_file'
    if isinstance(exc, OSError):
        return 'io_error'
    if isinstance(exc, ValueError) and exc.args == ('archive budget reached',):
        return 'budget'
    if isinstance(exc, ValueError) and exc.args == ('low disk space',):
        return 'low_space'
    if isinstance(exc, (ValueError, KeyError, TypeError)):
        return 'invalid_data'
    if isinstance(exc, RuntimeError):
        return 'operation_failed'
    return 'unexpected_error'


def report_failures(errors):
    if errors:
        print(dt.datetime.now(UTC).isoformat(timespec='seconds'), 'maintenance incomplete',
              *(f'{key}={count}' for key,count in sorted(errors.items())), file=sys.stderr)
        raise SystemExit(1)


def require(test, msg):
    if not test:
        raise ValueError(msg)


def stamp(s):
    if not isinstance(s, str):
        return None
    try:
        # Go RFC3339Nano drops trailing zeroes. Python 3.9/3.10 only
        # accept 3 or 6 fractional digits; normalize without rounding up.
        parsed = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)', s)
        if not parsed:
            return None
        whole, fraction, zone = parsed.groups()
        s = whole + '.' + (fraction or '')[:6].ljust(6, '0') + zone
        t = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
        if t.tzinfo and t.year >= 2000:
            return t
    except (ValueError, OverflowError):
        pass
    return None


def confirmed(kind, r):
    if any(r.get(k) for k in ('log_error','stdout_log_error','stderr_log_error')):
        return False
    if kind == 'jobs':
        return r.get('state') in ('succeeded', 'failed') and type(r.get('exit_code')) is int
    return type(r.get('tmux')) is bool and (
        r.get('state') in ('closed', 'exited') or
        (r.get('state') == 'failed' and not r['tmux']))


def select(kind, rows, now):
    """Newest 16 completed jobs stay online. Only short-lived unkeyed jobs may age early."""
    jobs = kind == 'jobs'
    ended = []
    for uid, r in rows.items():
        if not ID.fullmatch(uid) or r.get(KINDS[kind][1]) != uid:
            continue
        if not confirmed(kind,r):
            continue
        start = stamp(r.get('created_at'))
        end = stamp(r.get('finished_at' if jobs else 'updated_at'))
        if start and end and start <= end <= now:
            ended.append((end, uid))
    ended.sort()
    if not jobs:
        return [i for t,i in ended if now-t >= dt.timedelta(hours=72)]
    pressure_age = dt.timedelta(minutes=5 if len(rows) >= 112 else 15)
    selected = []
    for t,i in ended[:-16]:
        age = now - t
        if rows[i].get('idempotency_hash') and age < dt.timedelta(days=7):
            continue
        if age >= dt.timedelta(hours=72) or (len(rows) >= 96 and
                len(rows)-len(selected) > 64 and age >= pressure_age):
            selected.append(i)
    return selected


def snapshot():
    # The on-disk cursors can be stale. Only use these rows to skip unnecessary logins.
    out = {k:{} for k in KINDS}
    with closing(sqlite3.connect(f'file:{DATA}/cloudssh.db?mode=ro', uri=True, timeout=2)) as db:
        for k,i,v in db.execute("SELECT kind,id,value FROM kv WHERE kind IN ('jobs','shells')"):
            out[k][i] = json.loads(v)
    return out


def listing(client, kind):
    path,key = KINDS[kind]
    rows = {}
    total = None
    for _ in range(256):
        data,_ = client.request('GET', f'/api/{path}?limit=100&offset={len(rows)}')
        if total is None:
            total = data['total']
        require(total == data['total'], 'list changed')
        for r in data[path]:
            i = r[key]
            require(ID.fullmatch(i) and i not in rows, 'invalid or duplicate record')
            rows[i] = r
        if not data['truncated']:
            require(total == len(rows), 'incomplete list')
            return rows
        require(data[path] and data['next_cursor'] == len(rows), 'invalid pagination')
    raise ValueError('excess pages')


def log_paths(kind, uid, row):
    require(not any(row.get(k) for k in ('log_error','stdout_log_error','stderr_log_error')),
            'history marked incomplete')
    base = DATA / 'logs' / kind / uid
    require(ID.fullmatch(uid) and base.resolve(strict=True) == base and base.is_dir(), 'invalid log directory')
    if kind == 'jobs':
        require({p.name for p in base.iterdir()} == {'stdout','stderr'}, 'unexpected job files')
        streams = [(base/s, row.get(s+'_start',0), row[s+'_cursor']) for s in ('stdout','stderr')]
    else:
        streams = [(base, row['history_start'], row['cursor'])]
    paths = []
    for folder,start,end in streams:
        require(folder.is_dir() and not folder.is_symlink() and
                type(start) is int and type(end) is int and 0 <= start <= end, 'invalid stream')
        require(start == 0 or end > start, 'incomplete rotated stream')
        pos = start
        for p in sorted(folder.iterdir()):
            st = p.lstat()
            require(LOG.fullmatch(p.name) and int(p.stem) == pos and
                    stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'invalid log segment')
            pos += st.st_size
            paths.append((p, 'logs/'+str(p.relative_to(base))))
        require(pos == end and end-start <= 8*MiB, 'log length mismatch')
    return paths


def digest(f):
    h = hashlib.sha256()
    for chunk in iter(lambda:f.read(65536), b''):
        h.update(chunk)
    return h.hexdigest()


def verify(path, expected=None):
    require(path.is_file() and not path.is_symlink(), 'invalid archive path')
    with zipfile.ZipFile(path) as z:
        m = json.loads(z.read('sha256.json'))
        require(isinstance(m,dict) and 'metadata.json' in m and
                sorted(z.namelist()) == sorted([*m, 'sha256.json']), 'invalid manifest')
        require(expected is None or m == expected, 'archive differs from source')
        for name,sha in m.items():
            with z.open(name) as f:
                require(digest(f) == sha, 'checksum mismatch')
        return json.loads(z.read('metadata.json'))


def expire(cached, now, apply, limit):
    """Use archive creation/write time, never an old terminal's start time."""
    cutoff = now - KEEP
    removed = total = skipped = 0
    if not ROOT.exists():
        return removed, total, skipped
    folder = ROOT.lstat()
    require(ROOT.resolve(strict=True) == ROOT and stat.S_ISDIR(folder.st_mode)
            and folder.st_uid == os.geteuid() and not folder.st_mode & 0o077,
            'unsafe retention directory')
    for p in ROOT.iterdir():
        match = PACK.fullmatch(p.name)
        if not match:
            continue
        kind, uid = match.groups()
        st = p.lstat()
        if st.st_mtime > cutoff.timestamp() or uid in cached[kind]:
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != folder.st_uid:
            skipped += 1
            continue
        try:
            row = verify(p)
            require(isinstance(row, dict) and row.get(KINDS[kind][1]) == uid
                    and confirmed(kind, row), 'invalid record')
            start = stamp(row.get('created_at'))
            end = stamp(row.get('finished_at' if kind=='jobs' else 'updated_at'))
            require(start and end and start <= end <= cutoff, 'invalid record times')
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
            skipped += 1
            continue
        if apply:
            check = p.lstat()
            require((check.st_dev,check.st_ino,check.st_ctime_ns) ==
                    (st.st_dev,st.st_ino,st.st_ctime_ns), 'archive changed')
            p.unlink()
        removed += 1
        total += st.st_size
        if removed >= limit:
            break
    return removed, total, skipped


def identity(row):
    return {k:v for k,v in row.items() if k not in ('duration_ms','lease_until')}


def archive(kind, uid, row, budget):
    paths = log_paths(kind, uid, row)
    dest = ROOT / f'{kind}-{uid}.zip'
    exists = dest.exists()
    if not exists:
        require(budget > 0, 'archive budget reached')
        require(shutil.disk_usage(ROOT).free >= MIN_FREE + 20*MiB, 'low disk space')
    meta = json.dumps(row, sort_keys=True, ensure_ascii=False).encode()
    hashes = {'metadata.json':hashlib.sha256(meta).hexdigest()}
    for p,name in paths:
        with p.open('rb') as f:
            hashes[name] = digest(f)
    if exists:
        prior = verify(dest)
        require(identity(prior) == identity(row), 'prior metadata changed')
        hashes['metadata.json'] = hashlib.sha256(json.dumps(prior,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
        verify(dest, hashes)
        return 0
    with tempfile.NamedTemporaryFile(dir=ROOT, prefix='.writing-', delete=False) as f:
        tmp = Path(f.name)
    try:
        with zipfile.ZipFile(tmp, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=5) as z:
            z.writestr('metadata.json', meta)
            for p,name in paths:
                with p.open('rb') as src,z.open(name, 'w') as dst:
                    shutil.copyfileobj(src,dst,65536)
            z.writestr('sha256.json', json.dumps(hashes, sort_keys=True))
        size = tmp.stat().st_size
        require(size <= budget, 'archive budget reached')
        verify(tmp, hashes)
        with tmp.open('rb') as f:
            os.fsync(f.fileno())
        os.link(tmp,dest)
        fd = os.open(ROOT, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return size
    finally:
        tmp.unlink(missing_ok=True)


def retire(client, kind, uid):
    if kind == 'jobs':
        client.request('POST',f'/api/jobs/{uid}/delete',{})
    else:
        client.request('POST',f'/api/sessions/{uid}/control',{'action':'delete'})


def remaining_budget():
    used = 0
    for path in ROOT.glob('*.zip'):
        st = path.lstat()
        if stat.S_ISREG(st.st_mode):
            used += st.st_size
    return MAX_TOTAL - used


def maintain(client, kind, now, apply, limit, budget, errors=None):
    local = errors is None
    if local:
        errors = Counter()
    rows = listing(client,kind)
    chosen = select(kind,rows,now)[:limit]
    ready = []
    for i in chosen:
        try:
            if apply:
                budget -= archive(kind,i,rows[i],budget)
            else:
                log_paths(kind,i,rows[i])
        except Exception as exc:
            errors[f'{kind}.archive.{failure_type(exc)}'] += 1
            # A failed directory fsync could still have published this file.
            if apply and isinstance(exc,OSError):
                try:
                    if (ROOT / f'{kind}-{i}.zip').exists():
                        budget = min(budget,remaining_budget())
                except OSError:
                    # Do not create new archives if available space cannot be checked.
                    budget = 0
            continue
        ready.append(i)
    if not apply:
        print(f'{kind} online={len(rows)} eligible={len(chosen)} checked={len(ready)}')
    elif ready:
        current = listing(client,kind)
        still = set(select(kind,current,now))
        targets = [i for i in ready if i in still and identity(rows[i]) == identity(current[i])]
        acknowledged = set()
        for i in targets:
            try:
                retire(client,kind,i)
            except Exception as exc:
                errors[f'{kind}.retire.{failure_type(exc)}'] += 1
                continue
            acknowledged.add(i)
        after = listing(client,kind)
        unconfirmed = len(acknowledged.intersection(after))
        if unconfirmed:
            errors[f'{kind}.retire.unconfirmed'] += unconfirmed
        print(f'{kind} before={len(rows)} archived={len(acknowledged)-unconfirmed} online={len(after)}',flush=True)
    if local:
        report_failures(errors)
    return budget


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ('dry-run','apply','verify','report'):
        mode.add_argument('--'+name,action='store_true')
    parser.add_argument('--limit',type=int,default=128)
    args = parser.parse_args()
    require(1 <= args.limit <= 128,'invalid batch size')
    os.umask(0o077)
    if args.verify:
        paths = sorted(ROOT.glob('*.zip'))
        for p in paths:
            r = verify(p)
            k,i = p.stem.split('-',1)
            require(r[KINDS[k][1]] == i and ID.fullmatch(i), 'archive ID mismatch')
        print('verified',len(paths),'archives')
        return
    now = dt.datetime.now(UTC)
    cached = snapshot()
    if args.report:
        for kind,rows in cached.items():
            protected = Counter(row.get('state','unset') for row in rows.values() if not confirmed(kind,row))
            print(kind, 'online='+str(len(rows)), 'eligible='+str(len(select(kind,rows,now))),
                  'protected_or_active='+str(sum(protected.values())), 'states='+json.dumps(protected,sort_keys=True))
        print('archive_bytes='+str(MAX_TOTAL-remaining_budget()), 'archive_limit='+str(MAX_TOTAL),
              'minimum_free='+str(MIN_FREE))
        return
    # Expiry must also run when the live service has nothing new to archive.
    count, size, skipped = expire(cached, now, args.apply, args.limit)
    if count or skipped or args.dry_run:
        print(now.isoformat(timespec='seconds'), 'expired' if args.apply else 'would-expire',
              f'archives={count} bytes={size} skipped={skipped}', flush=True)
    kinds = [k for k in KINDS if not args.apply or select(k,cached[k],now)]
    if not kinds:
        return
    if args.apply:
        ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
        st = ROOT.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o077, 'archive directory permissions')
    print(now.isoformat(timespec='seconds'), 'apply' if args.apply else 'dry-run', flush=True)
    client = Client()
    client.login()
    errors = Counter()
    try:
        for kind in kinds:
            try:
                # A previous batch may have written ZIPs before its API list failed.
                budget = remaining_budget() if args.apply else MAX_TOTAL
                maintain(client,kind,now,args.apply,args.limit,budget,errors)
            except Exception as exc:
                errors[f'{kind}.batch.{failure_type(exc)}'] += 1
    finally:
        try:
            client.request('POST','/api/auth/logout',{})
        except Exception as exc:
            errors[f'logout.{failure_type(exc)}'] += 1
    report_failures(errors)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # Never print metadata, response bodies, auth material or command output.
        message = failure_type(exc)
        print(dt.datetime.now(UTC).isoformat(timespec='seconds'), 'maintenance stopped:', message, file=sys.stderr)
        sys.exit(1)
