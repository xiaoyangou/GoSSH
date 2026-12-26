import datetime as dt
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, patch
from pathlib import Path
import retention as r

now = dt.datetime(2026,12,12,tzinfo=r.UTC)
def ago(**kw):
    return (now-dt.timedelta(**kw)).isoformat()

def jobs(n,days=4):
    return {f'{i:032x}':dict(job_id=f'{i:032x}',state='succeeded',exit_code=0,
              created_at=ago(days=9),finished_at=ago(days=days,seconds=-i)) for i in range(n)}

class Tests(unittest.TestCase):
    def test_report_read_only(self):
        data=jobs(24)
        next(iter(data.values()))['state']='unknown'
        out=io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, patch.object(r,'ROOT',Path(tmp)), \
             patch.object(r,'snapshot',return_value={'jobs':data,'shells':{}}), \
             patch.object(r,'Client',side_effect=AssertionError('login')), \
             patch.object(r,'expire',side_effect=AssertionError('expiration')), \
             patch('sys.argv',['retention','--report']),redirect_stdout(out):
            r.main()
        self.assertIn('jobs online=24',out.getvalue())
        self.assertIn('protected_or_active=1',out.getvalue())
        self.assertIn('archive_bytes=0',out.getvalue())
        self.assertNotIn(next(iter(data)),out.getvalue())

    def test_rfc3339nano_precision(self):
        for n in range(1, 10):
            digits = '123456789'[:n]
            expected = now.replace(microsecond=int(digits[:6].ljust(6, '0')))
            self.assertEqual(r.stamp('2026-12-12T00:00:00.' + digits + 'Z'), expected)
            self.assertEqual(r.stamp('2026-12-12T08:00:00.' + digits + '+08:00'), expected)
        self.assertEqual(r.stamp('2026-12-12T00:00:00Z'),now)
        self.assertIsNone(r.stamp('2026-12-12T00:00:00.12345'))
        self.assertIsNone(r.stamp('2026-12-12T00:00:00.1234567890Z'))
        self.assertIsNone(r.stamp('not a timestamp'))


    def test_pressure_age_boundary_and_protections(self):
        def finished(n, **age):
            data = jobs(n)
            for row in data.values():
                row['finished_at'] = ago(**age)
            return data
        for n,minutes,count in [(95,15,0),(96,15,32),(111,14,0),
                                (111,15,47),(112,5,48),(128,5,64)]:
            self.assertEqual(len(r.select('jobs',finished(n,minutes=minutes),now)),count)
        self.assertFalse(r.select('jobs',finished(128,seconds=299),now))
        rows=finished(128,minutes=5)
        for row in rows.values():
            row['idempotency_hash']='key'
        self.assertFalse(r.select('jobs',rows,now))
        for row in rows.values():
            row['finished_at']=ago(days=7)
        self.assertEqual(r.select('jobs',rows,now),list(rows)[:-16])
        for row in rows.values():
            row['finished_at']=ago(days=6,hours=23,minutes=59,seconds=59)
        self.assertFalse(r.select('jobs',rows,now))
        for i,row in enumerate(rows.values()):
            if i<20:
                row.pop('idempotency_hash')
                row['finished_at']=ago(days=1)
        # The oldest 108 keyed records remain protected, as do the newest 16.
        self.assertEqual(r.select('jobs',rows,now),list(rows)[:4])

    def test_archive_and_retire_failures_are_isolated(self):
        data=jobs(23)
        ids=list(data)
        online=dict(data)
        def pack(kind,uid,row,budget):
            if uid==ids[1]: raise FileNotFoundError('private-path')
            if uid==ids[2]: raise ValueError('archive budget reached')
            return 10
        def remove(client,kind,uid):
            if uid==ids[3]: raise RuntimeError('secret-token')
            if uid!=ids[4]: online.pop(uid)
        def fetch(*args):return {k:dict(v) for k,v in online.items()}
        out,err=io.StringIO(),io.StringIO()
        with tempfile.TemporaryDirectory() as tmp,patch.object(r,'ROOT',Path(tmp)), \
             patch.object(r,'listing',side_effect=fetch),patch.object(r,'archive',side_effect=pack), \
             patch.object(r,'retire',side_effect=remove) as retire,redirect_stdout(out),redirect_stderr(err):
            with self.assertRaises(SystemExit) as e:
                r.maintain(object(),'jobs',now,True,128,1000)
        self.assertEqual(e.exception.code,1)
        self.assertEqual([a.args[2] for a in retire.call_args_list],[ids[i] for i in (0,3,4,5,6)])
        self.assertEqual(set(data)-set(online),{ids[0],ids[5],ids[6]})
        self.assertIn('archived=3',out.getvalue())
        for code in ('archive.missing_file','archive.budget','retire.operation_failed','retire.unconfirmed'):
            self.assertIn('jobs.'+code+'=1',err.getvalue())
        for private in ('private-path','secret-token',ids[0]):
            self.assertNotIn(private,out.getvalue()+err.getvalue())

    def test_recheck_identity_before_retiring(self):
        rows=jobs(20)
        ids=list(rows)
        changed={k:dict(v) for k,v in rows.items()}
        changed[ids[0]]['state']='unknown'
        changed[ids[1]]['exit_code']=10
        changed[ids[2]]['idempotency_hash']='key'
        after=dict(changed)
        del after[ids[3]]
        with patch.object(r,'listing',side_effect=[rows,changed,after]), \
             patch.object(r,'archive',return_value=10),patch.object(r,'retire') as retire,redirect_stdout(io.StringIO()):
            self.assertEqual(r.maintain(None,'jobs',now,True,128,1000),960)
        retire.assert_called_once_with(None,'jobs',ids[3])

    def test_failed_job_listing_does_not_block_shell_or_logout(self):
        shell_id='a'*32
        shell={shell_id:dict(session_id=shell_id,state='closed',tmux=False,
               created_at=ago(days=9),updated_at=ago(days=4))}
        listing=[RuntimeError('secret-api-response'),shell,shell,{}]
        client=Mock()
        err=io.StringIO()
        with patch.object(r,'snapshot',return_value={'jobs':jobs(20),'shells':shell}), \
             patch.object(r,'expire',return_value=(0,0,0)),patch.object(r,'ROOT') as root, \
             patch.object(r,'Client',return_value=client), \
             patch.object(r.sys,'argv',['retention.py','--apply']),patch.object(r.dt,'datetime',wraps=dt.datetime) as clock, \
             patch.object(r,'listing',side_effect=listing),patch.object(r,'archive',return_value=10), \
             patch.object(r,'retire') as retire,redirect_stdout(io.StringIO()),redirect_stderr(err):
            clock.now.return_value=now
            root.lstat.return_value=Mock(st_mode=0o40700,st_uid=0)
            root.glob.return_value=[]
            saved=r.os.umask(0o077)
            try:
                with self.assertRaises(SystemExit) as e:r.main()
            finally:r.os.umask(saved)
            self.assertEqual(e.exception.code,1)
        retire.assert_called_once_with(client,'shells',shell_id)
        client.request.assert_called_once_with('POST','/api/auth/logout',{})
        self.assertIn('jobs.batch.operation_failed=1',err.getvalue())
        self.assertNotIn('secret-api-response',err.getvalue())

    def test_job_filters(self):
        rows=jobs(100)
        for row,change in zip(rows.values(),[dict(state=s) for s in ('unknown','running','timed_out','cancelled')]+[
            dict(exit_code=None),dict(finished_at=ago(days=10)),dict(finished_at='2026-12-01'),dict(idempotency_hash='k')]):
            row.update(change)
        self.assertEqual(r.select('jobs',rows,now),list(rows)[8:-16])
        self.assertEqual(len(r.select('jobs',jobs(128,days=0),now)),0)
        self.assertEqual(len(r.select('jobs',jobs(96,days=1),now)),32)
        self.assertEqual(len(r.select('jobs',jobs(95,days=1),now)),0)
        keyed=jobs(80,days=8)
        for row in keyed.values():row['idempotency_hash']='k'
        self.assertEqual(len(r.select('jobs',keyed,now)),64)
    def test_terminal_filters(self):
        uid='f'*32
        base=dict(session_id=uid,state='closed',tmux=False,created_at=ago(days=9),updated_at=ago(days=3))
        for st in ('connected','unknown','recoverable','connecting','lost','exited','closed','failed'):
            for tmux in (False,True):
                eligible=bool(r.select('shells',{uid:dict(base,state=st,tmux=tmux)},now))
                self.assertEqual(eligible,st in ('exited','closed') or st=='failed' and not tmux)
        self.assertFalse(r.select('shells',{uid:dict(base,updated_at=ago(hours=71))},now))
        self.assertFalse(r.select('shells',{uid:dict(base,updated_at=None)},now))
    def test_archive(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(r,'DATA',Path(tmp).resolve()),patch.object(r,'ROOT',Path(tmp).resolve()):
            uid='a'*32
            d=r.DATA/'logs'/'jobs'/uid
            (d/'stderr').mkdir(parents=True)
            (d/'stdout').mkdir()
            f=d/'stdout'/'00000000000000000000.log'
            f.write_bytes(bytes(range(256)))
            row=dict(job_id=uid,stdout_cursor=256,stderr_cursor=0)
            self.assertRaises(ValueError,r.archive,'jobs',uid,row,0)
            self.assertTrue(r.archive('jobs',uid,row,99999))
            self.assertEqual(r.archive('jobs',uid,row,99999),0)
            self.assertEqual(r.verify(next(r.ROOT.glob('*.zip'))),row)
            f.write_bytes(b'x'*256)
            self.assertRaises(ValueError,r.archive,'jobs',uid,row,99999)
            f.write_bytes(b'')
            self.assertRaises(ValueError,r.log_paths,'jobs',uid,row)
            f.unlink()
            f.symlink_to('/dev/null')
            self.assertRaises(ValueError,r.log_paths,'jobs',uid,row)
    def test_rotated_job_stream_needs_explicit_start_and_complete_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(r,'DATA',Path(tmp).resolve()),patch.object(r,'ROOT',Path(tmp).resolve()):
            uid='e'*32
            base=r.DATA/'logs'/'jobs'/uid
            (base/'stderr').mkdir(parents=True)
            (base/'stdout').mkdir()
            (base/'stdout'/f'{8192:020d}.log').write_bytes(b'finished')
            row=dict(job_id=uid,stdout_cursor=8200,stderr_cursor=0,exit_code=0,state='succeeded')
            self.assertRaises(ValueError,r.log_paths,'jobs',uid,row)
            row['stdout_start']=8192
            self.assertTrue(r.archive('jobs',uid,row,123456))
            self.assertEqual(r.verify(next(r.ROOT.glob('*.zip'))),row)
            for change in [dict(stdout_start=8193),dict(stdout_cursor=8201),
                           dict(stdout_log_error='short'),dict(stderr_log_error='failed'),
                           dict(stdout_start=True),dict(stderr_cursor=9,stderr_start=9)]:
                self.assertRaises(ValueError,r.log_paths,'jobs',uid,dict(row,**change))
            self.assertFalse(r.confirmed('jobs',dict(row,stdout_log_error='short')))
            self.assertFalse(r.confirmed('shells',dict(state='closed',tmux=False,log_error='partial')))
    def test_list(self):
        rows=list(jobs(3).values())
        class Api:
            def request(self,method,path):
                batch=rows[:2] if 'offset=0' in path else rows[2:]
                return {'jobs':batch,'next_cursor':2,'total':3,'truncated':len(batch)>1},None
        self.assertEqual(r.listing(Api(),'jobs'),jobs(3))
        rows[2]=rows[0]
        self.assertRaises(ValueError,r.listing,Api(),'jobs')

class ExpiryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name).resolve()
        for attr in ('ROOT','DATA'):
            p=patch.object(r,attr,self.path)
            p.start()
            self.addCleanup(p.stop)
        self.live={'jobs':{}, 'shells':{}}
        self.t=(now-r.KEEP).timestamp()

    def make(self,number,delta=0,kind='jobs',**extra):
        key=f'{number:032x}'
        base=self.path/'logs'/kind/key
        base.mkdir(parents=True)
        if kind=='jobs':
            (base/'stdout').mkdir()
            (base/'stderr').mkdir()
            row=dict(job_id=key,state='succeeded',exit_code=0,stdout_cursor=0,stderr_cursor=0,
                     created_at=ago(days=42),finished_at=ago(days=41))
        else:
            row=dict(session_id=key,state='closed',tmux=False,history_start=0,cursor=0,
                     created_at=ago(days=42),updated_at=ago(days=41))
        row.update(extra)
        r.archive(kind,key,row,10000)
        dest=self.path/f'{kind}-{key}.zip'
        r.os.utime(dest,(self.t+delta,self.t+delta))
        return dest

    def test_30_days_and_no_pending_jobs(self):
        previous=self.make(1,-1)
        boundary=self.make(2,0,'shells')
        newer=self.make(3,1)
        self.assertEqual(r.expire(self.live,now,False,128)[0],2)
        self.assertTrue(previous.exists() and boundary.exists())
        with patch.object(r,'snapshot',return_value=self.live),patch.object(r.sys,'argv',['retention.py','--apply']),patch.object(r.dt,'datetime',wraps=dt.datetime) as clock:
            clock.now.return_value=now
            saved=r.os.umask(0o077)
            try: r.main()
            finally: r.os.umask(saved)
        self.assertFalse(previous.exists() or boundary.exists())
        self.assertTrue(newer.exists())

    def test_skip_online_invalid_and_unrelated(self):
        protected=[self.make(1),self.make(2,state='unknown'),self.make(3,finished_at=ago(days=1)),
                   self.make(4,kind='shells',state='recoverable',tmux=True),self.make(5)]
        self.live['jobs'][f'{1:032x}']={}
        protected[-1].write_bytes(b'bad zip')
        r.os.utime(protected[-1],(self.t,self.t))
        renamed=self.make(6).rename(self.path/'other.zip')
        symlink=self.path/('jobs-'+'f'*32+'.zip')
        symlink.symlink_to(renamed)
        r.os.utime(symlink,(self.t,self.t),follow_symlinks=False)
        self.assertEqual(r.expire(self.live,now,True,128)[0],0)
        self.assertTrue(all(p.exists() for p in [*protected,renamed,symlink]))
        self.assertEqual(r.expire(self.live,now,True,128)[2],5)

    def test_batch_and_idempotency(self):
        for i in range(4): self.make(i)
        self.assertEqual(r.expire(self.live,now,True,3)[0],3)
        self.assertEqual(r.expire(self.live,now,True,3)[0],1)
        self.assertEqual(r.expire(self.live,now,True,3)[0],0)
