"""Optional HTTPS regression with a local gateway, temporary CA and synthetic histories only."""
from contextlib import closing
import datetime as dt
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import retention as r


class LocalEndpoint(unittest.TestCase):
    def test_reverse_proxy_and_native_tls(self):
        with tempfile.TemporaryDirectory() as raw:
            cfg = Path(raw)/'config.json'
            with patch.object(r,'CONFIG',cfg):
                options = dict(public_url='https://ssh.example.com', listen='127.0.0.1:8443', data_dir=str(r.DATA))
                cfg.write_text(json.dumps(options))
                self.assertEqual(r.Client().local_port,443)
                options.update(tls_cert='/example/cert',tls_key='/example/key')
                cfg.write_text(json.dumps(options))
                self.assertEqual(r.Client().local_port,8443)
                options.update(listen='0.0.0.0:8443')
                cfg.write_text(json.dumps(options))
                with self.assertRaises(ValueError):
                    r.Client()


@unittest.skipUnless(os.getenv("CLOUDSSH_BINARY"), "build a native test binary first")
class LocalHTTPS(unittest.TestCase):
    def test_ttl_restart_and_archive(self):
        binary = str(Path(os.environ["CLOUDSSH_BINARY"]).resolve(strict=True))
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw).resolve()
            data = tmp / 'data'
            root = tmp / 'archives'
            root.mkdir(mode=0o700)
            password = tmp / 'init-password'
            password.touch(mode=0o600)
            password.write_text(secrets.token_urlsafe(32))
            cert, key = tmp / 'test.crt', tmp / 'test.key'
            cnf = tmp / 'tls.cnf'
            cnf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n'
                           '[ext]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:TRUE\n')
            subprocess.run(['openssl', 'req', '-x509', '-config', str(cnf), '-newkey',
                            'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(cert), '-days', '1'],
                           check=True, capture_output=True)
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0))
                port = s.getsockname()[1]
            config = tmp / 'config.json'
            config.write_text(json.dumps(dict(listen=f'127.0.0.1:{port}', public_url='https://localhost',
                tls_key=str(key), tls_cert=str(cert), data_dir=str(data), master_key=str(tmp/'secrets'/'key'))))
            subprocess.run([binary, 'init', '-config', str(config), '-password-file', str(password)],
                           check=True, capture_output=True)
            now = dt.datetime.now(r.UTC)
            def past(hours):
                return (now - dt.timedelta(hours=hours)).isoformat()
            with closing(sqlite3.connect(data/'cloudssh.db')) as db:
                def record(kind, ident, row):
                    row.update(host_id='isolated', created_at=past(200))
                    db.execute('INSERT INTO kv VALUES (?,?,?,?)', (kind, ident, json.dumps(row).encode(), int(now.timestamp())))
                for i in range(128):
                    ident = f'{i:032x}'
                    directory = data / 'logs' / 'jobs' / ident
                    (directory/'stdout').mkdir(parents=True)
                    (directory/'stderr').mkdir()
                    row = dict(job_id=ident, state='succeeded', exit_code=0, finished_at=past(5-i/100))
                    if i == 0:
                        row.update(state='running',exit_code=None)
                    elif i == 1:
                        row.update(idempotency_hash='key')
                    elif i == 2:
                        row.update(stdout_cursor=5)
                    elif i == 3:
                        row.update(stdout_start=8192,stdout_cursor=8196)
                        (directory/'stdout'/f'{8192:020d}.log').write_bytes(b'tail')
                    record('jobs',ident,row)
                for i, state in enumerate(('closed','lost','recoverable','unknown','exited')):
                    ident = f'{200+i:032x}'
                    (data/'logs'/'shells'/ident).mkdir(parents=True)
                    record('shells',ident,dict(session_id=ident, state=state, tmux=state=='recoverable', updated_at=past(100)))
                db.commit()

            def start():
                proc = subprocess.Popen([binary, 'serve', '-config', str(config)], stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
                try:
                    for _ in range(150):
                        if proc.poll() is not None:
                            self.fail("gateway exited before HTTPS startup")
                        try:
                            client.request('GET','/api/auth/status')
                            return proc
                        except ConnectionRefusedError:
                            time.sleep(.05)
                    self.fail("local HTTPS startup timeout")
                except BaseException:
                    stop(proc)
                    raise

            def stop(proc):
                proc.terminate()
                proc.wait(timeout=15)

            with patch.multiple(r,CONFIG=config,ROOT=root,DATA=data,PASSWORD_FILE=password):
                client = r.Client()
                client.context = ssl.create_default_context(cafile=str(cert))
                proc = start()
                try:
                    result, header = client.request('POST','/api/auth/login',dict(password=password.read_text()))
                    cookie = SimpleCookie(header)['__Host-cloudssh']
                    self.assertEqual(int(cookie['max-age']), 90*24*3600)
                    self.assertTrue(cookie['secure'] and cookie['httponly'])
                    client.auth = {'Cookie':header.split(';',1)[0], 'X-CSRF-Token':result['csrf_token']}
                    fixture = secrets.token_urlsafe(32)
                    record, _ = client.request('POST', '/api/hosts', dict(name='HTTPS fixture',
                        address='127.0.0.1', port=22, user='fixture',
                        auth=dict(type='password', password=fixture)))
                    self.assertTrue('auth' not in record and 'encrypted_credentials' not in record)
                    stop(proc)
                    proc = start()
                    self.assertTrue(client.request('GET','/api/auth/me')[0]['authenticated'])
                    url = '/api/hosts/' + record['id'] + '/credential/reveal'
                    view, _ = client.request('POST',url,dict(kind='password'))
                    self.assertTrue(view == {'value': fixture})
                    self.assertTrue(client.request('POST',url,dict(kind='private_key'))[0] == {'value': ''})
                    self.assertTrue(fixture not in json.dumps(client.request('GET','/api/hosts/export')[0]))
                    for kind in r.KINDS:
                        r.maintain(client,kind,now,True,128,r.remaining_budget())
                    rows = r.snapshot()
                    self.assertEqual(len(rows['jobs']),64)
                    self.assertEqual(len(rows['shells']),3)
                    for i in range(3):
                        self.assertIn(f'{i:032x}',rows['jobs'])
                    self.assertEqual({row['state'] for row in rows['shells'].values()},{'unknown','recoverable','lost'})
                    self.assertEqual(len(list(root.glob('*.zip'))),66)
                    self.assertEqual(r.verify(root/f'jobs-{3:032x}.zip')['stdout_start'],8192)
                    self.assertEqual(r.expire(rows,now+dt.timedelta(days=29),True,128)[0],0)
                    self.assertEqual(r.expire(rows,now+dt.timedelta(days=31),True,128)[0],66)
                    client.request('POST','/api/auth/logout',{})
                    client.login()
                    client.request('POST','/api/auth/logout',{})
                    with self.assertRaisesRegex(RuntimeError,'401'):
                        client.request('GET','/api/auth/me')
                    with self.assertRaisesRegex(RuntimeError,'401'):
                        client.request('POST',url,dict(kind='password'))
                finally:
                    stop(proc)


if __name__=='__main__':
    unittest.main()
