import contextlib
import hashlib
import io
import json
import pathlib
import sqlite3
import tarfile
import tempfile
import unittest
from unittest.mock import Mock,patch

import ops_monitor as m
import ops_backup as b
import ops_manager as o
import ops_update as u
import ops_restore as r

GUID='fixture-panel-identity'

def make_db(path,guid=GUID):
    with contextlib.closing(sqlite3.connect(path)) as db:
        db.executescript('CREATE TABLE clients(id INTEGER PRIMARY KEY); CREATE TABLE inbounds(id INTEGER PRIMARY KEY); CREATE TABLE nodes(id INTEGER PRIMARY KEY); CREATE TABLE settings(key TEXT,value TEXT); CREATE TABLE api_tokens(id INTEGER PRIMARY KEY,token TEXT); CREATE TABLE users(id INTEGER PRIMARY KEY,password TEXT);')
        db.execute('INSERT INTO settings VALUES (?,?)',('panelGuid',guid))
        db.execute('INSERT INTO api_tokens VALUES (?,?)',(1,'secret-hash'))
        db.execute('INSERT INTO users VALUES (?,?)',(1,'admin-hash'))
        db.commit()
    path.chmod(0o600)
    return path

def private(path): path.mkdir(mode=0o700,parents=True,exist_ok=True)

class Monitoring(unittest.TestCase):
    def test_metrics_and_unknown(self):
        x=m.metrics({'cpu':12.3,'mem':{'current':3,'total':4},'disk':{'current':3,'total':0},'xray':{'state':'running','errorMsg':'secret'}})
        self.assertEqual(x['memory_pct'],75)
        self.assertIsNone(x['disk_pct'])
        self.assertNotIn('secret',str(x))
        self.assertIsNone(m.num(float('nan')))
        self.assertIsNone(m.num(True))

    def test_user_alert_aggregation_without_identifiers(self):
        base={'enable':True,'expiryTime':0,'totalGB':100,'traffic':{'up':40,'down':55},'email':'secret-user'}
        x=m.user_summary([base,dict(base,expiryTime=10,traffic=None),dict(base,expiryTime=1001,traffic={'up':51,'down':50})],1000)
        self.assertEqual((x['quota_warning'],x['quota_exhausted'],x['expired'],x['expiring_7d'],x['unknown_traffic']),(1,1,1,1,1))
        self.assertNotIn('secret-user',str(x))

    def test_failure_isolation_and_no_error_leak(self):
        entries=[{'guid':str(i),'region':'JP'} for i in range(2)]
        with patch.object(m,'panel_report',side_effect=[ValueError('secret-token'),{'reachable':True,'region':'JP'}]):
            x=m.fleet_reports(entries)
        self.assertEqual(sum(p['reachable'] for p in x),1)
        self.assertNotIn('secret-token',str(x))

    def test_threshold(self):
        report={'local':{'cpu_pct':90,'memory_pct':1,'disk_pct':None},'services':{'x-ui.service':'failed'},'panels':[]}
        self.assertEqual(len(m.warnings(report,m.DEFAULT)),2)

class Backup(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.src=make_db(self.root/'live.db')
        self.store=self.root/'store'
        self.config=self.root/'config'
        self.config.mkdir()
        (self.config/'secret').write_text('private')
        (self.config/'link').symlink_to('/etc/passwd')
        self.patch=patch.object(b.cert,'private_dir',side_effect=private)
        self.patch.start();self.addCleanup(self.patch.stop)

    def bundle(self):
        return b.build([], [self.config],root=self.store,local_db=self.src)

    def test_full_bundle_and_stage(self):
        p=self.bundle();m=b.verify(p)
        self.assertEqual(m['panels'][0]['guid'],hashlib.sha256(GUID.encode()).hexdigest())
        self.assertTrue(any(x['kind']=='link' for x in m['files']))
        self.assertFalse(any(x.is_symlink() for x in p.rglob('*')))
        stage=b.recovery_stage(p,root=self.store)
        self.assertEqual(b.verify(stage),m)
        self.assertEqual(b.db_info(self.src),m['panels'][0]['guid'])

    def test_tampering_refused(self):
        p=self.bundle();m=b.verify(p)
        q=p/m['panels'][0]['file']
        q.write_bytes(b'corrupt')
        with self.assertRaises(monitor_error()): b.verify(p)

    def test_extra_file_refused(self):
        p=self.bundle();(p/'extra').write_text('x')
        with self.assertRaises(monitor_error()): b.verify(p)

    def test_path_traversal_refused(self):
        for s in ('../evil','/etc/shadow','config/../escape','.','panels//a'):
            with self.assertRaises(monitor_error()): b.safe_rel(s)

    def test_permissions_refused(self):
        p=self.bundle();p.chmod(0o755)
        with self.assertRaises(monitor_error()): b.verify(p)

    def test_retention_preserves_corrupt_and_unrelated(self):
        bundles=[self.bundle() for _ in range(4)]
        bad=sorted(bundles)[0]
        (bad/'extra').write_text('x')
        unrelated=self.store/'do-not-delete';unrelated.mkdir()
        self.assertEqual(b.retention(2,root=self.store),1)
        self.assertTrue(bad.exists() and unrelated.exists())
        self.assertEqual(len(b.list_bundles(self.store)),3)

    def test_failed_final_check_never_publishes(self):
        with self.assertRaises(m.OpsError):
            b.build([],[],root=self.store,local_db=self.src,
                    validate_before_publish=lambda: m.require(False,'topology changed'))
        self.assertEqual(b.list_bundles(self.store),[])

    def test_retention_keeps_distinct_identity_sets(self):
        old=[self.bundle() for _ in range(3)]
        other=make_db(self.root/'other.db','different')
        new=[b.build([],[],root=self.store,local_db=other) for _ in range(3)]
        self.assertEqual(b.retention(2,root=self.store),2)
        self.assertEqual(sum(x.exists() for x in old),2)
        self.assertEqual(sum(x.exists() for x in new),2)

    def test_retention_protects_recovery_source(self):
        bundles=sorted([self.bundle() for _ in range(4)])
        self.assertEqual(b.retention(2,root=self.store,protected={bundles[0].name}),1)
        self.assertTrue(bundles[0].exists())

    def test_restore_stopped_rejects_wal_and_identity(self):
        src=make_db(self.root/'restore.db')
        other=make_db(self.root/'other.db','other')
        guid=b.db_info(self.src)
        with self.assertRaises(monitor_error()): r.replace_stopped(self.src,other,guid)
        wal=pathlib.Path(str(self.src)+'-wal');wal.touch()
        with self.assertRaises(monitor_error()): r.replace_stopped(self.src,src,guid)
        wal.unlink()
        with contextlib.closing(sqlite3.connect(src)) as db:
            db.execute('INSERT INTO clients VALUES (1)');db.commit()
        r.replace_stopped(self.src,src,guid)
        self.assertEqual(r.database_guard(self.src)['users'],1)

    def test_transactional_restore_with_wal_preserves_source(self):
        source=make_db(self.root/'restored-source.db')
        with contextlib.closing(sqlite3.connect(source)) as db:
            db.execute('INSERT INTO clients VALUES (2)');db.commit()
        with contextlib.closing(sqlite3.connect(self.src)) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('INSERT INTO clients VALUES (1)');db.commit()
        old=b.sha(source)
        r.restore_into_stopped(self.src,source,r.database_guard(source))
        check=self.root/'check.db';b.snapshot(self.src,check)
        self.assertEqual(r.business_digest(check),r.business_digest(source))
        self.assertEqual(b.sha(source),old)

    def test_stopped_checkpoint_preserves_wal_contents(self):
        with contextlib.closing(sqlite3.connect(self.src)) as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.execute('INSERT INTO clients VALUES (1)');db.commit()
        self.assertEqual(r.checkpoint_stopped(self.src),b.db_info(self.src))
        self.assertFalse(r.sidecars(self.src))
        self.assertEqual(r.database_guard(self.src)['users'],1)

    def test_restore_preserves_admin_credentials(self):
        a=r.database_guard(self.src)
        with contextlib.closing(sqlite3.connect(self.src)) as db:
            db.execute("UPDATE users SET password='different'");db.commit()
        self.assertFalse(r.compatible(a,r.database_guard(self.src)))

    def test_restore_schema_and_token_guards(self):
        a=r.database_guard(self.src)
        with contextlib.closing(sqlite3.connect(self.src)) as db:
            db.execute("UPDATE api_tokens SET token='changed'");db.commit()
        self.assertFalse(r.compatible(a,r.database_guard(self.src)))
        with contextlib.closing(sqlite3.connect(self.src)) as db:
            db.execute('INSERT INTO nodes VALUES (1)');db.commit()
        with self.assertRaises(monitor_error()): r.database_guard(self.src)

def monitor_error(): return m.OpsError

class Scheduler(unittest.TestCase):
    def policy(self):
        return {'schema':1,'enabled':True,'thresholds':dict(m.DEFAULT),'keep':7,'backup_hour':3,'last_backup_day':None,'script':'/opt/vps-manager/releases/0.9.0/ops_manager.py'}

    def test_schedule_no_double_backup(self):
        p=o.policy(self.policy())
        self.assertFalse(o.due(p,'2026-12-04',2))
        self.assertTrue(o.due(p,'2026-12-04',4))
        self.assertFalse(o.due(dict(p,last_backup_day='2026-12-04'),'2026-12-04',23))
        self.assertFalse(o.due(dict(p,enabled=False),'2026-12-04',23))
        self.assertFalse(o.due(dict(p,last_backup_day='2026-12-05'),'2026-12-04',23))

    def test_policy_validation(self):
        for patchval in ({'keep':1},{'backup_hour':24},{'script':'/tmp/test.py'},{'enabled':1}):
            with self.assertRaises(m.OpsError): o.policy(dict(self.policy(),**patchval))

    def test_fixed_timer(self):
        x=o.units(self.policy()['script'])
        self.assertIn('Persistent=true',x[o.NAME+'.timer'])
        self.assertIn('OnCalendar=hourly',x[o.NAME+'.timer'])
        self.assertIn('0.9.0/ops_manager.py --scheduled',x[o.NAME+'.service'])
        with self.assertRaises(m.OpsError): o.units('/tmp/script.py')

class Updates(unittest.TestCase):
    def archive(self,root,entries):
        p=root/'a.tar.gz'
        with tarfile.open(p,'w:gz') as t:
            for name,data in entries:
                info=tarfile.TarInfo(name);info.size=len(data);t.addfile(info,io.BytesIO(data))
        return p

    def test_release_stage_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);commit='a'*40;prefix='VPS-Manager-'+commit+'/'
            entries=[(prefix+'VERSION',b'1.0.0\n'),(prefix+'manager.py',b'print("fixture")\n')]
            a=self.archive(root,entries)
            with self.assertRaises(m.OpsError): u.stage_archive(a,commit,'b'*64,releases=root,required={'manager.py','VERSION'})
            import os,stat
            before=os.umask(0o077)
            try:
                out=u.stage_archive(a,commit,b.sha(a),releases=root,required={'manager.py','VERSION'})
            finally:
                os.umask(before)
            self.assertEqual(out.name,'1.0.0')
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o755)
            self.assertEqual(stat.S_IMODE((out/'manager.py').stat().st_mode),0o755)
            self.assertEqual(stat.S_IMODE((out/'release-manifest.json').stat().st_mode),0o600)
            with self.assertRaises(m.OpsError): u.stage_archive(a,commit,b.sha(a),releases=root,required={'manager.py','VERSION'})

    def test_archive_traversal_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);commit='a'*40
            a=self.archive(root,[('VPS-Manager-'+commit+'/../outside',b'evil')])
            d=root/'stage';d.mkdir()
            with self.assertRaises(m.OpsError): u.extract_release(a,d,commit,[])
            self.assertFalse((root/'outside').exists())


class ServiceMigration(unittest.TestCase):
    def test_old_path_restricted(self):
        import ops_services as s
        self.assertEqual(s.path_version('/opt/vps-manager/releases/0.8.0/cert_reload.py','cert_reload.py'),'0.8.0')
        for path in ('/tmp/cert_reload.py','/opt/vps-manager/releases/0.6.0/cert_reload.py','/opt/vps-manager/releases/0.8.0/other.py'):
            with self.assertRaises(m.OpsError): s.path_version(path,'cert_reload.py')

    def test_disabled_service_preserves_disabled_state_without_start(self):
        import ops_services as s
        item={'kind':'reload','state_path':'/tmp/fixture.json','new':{'phase':'disabled'},'trigger':'fixture.timer','on':False}
        with patch.object(s.boot,'save_to') as save,patch.object(s,'expected') as expected,patch.object(s.cert,'ok') as command:
            s.restart(item)
            save.assert_called_once_with(pathlib.Path('/tmp/fixture.json'),{'phase':'disabled'})
            expected.assert_called_once_with('fixture.timer',False)
            command.assert_not_called()

    def test_migration_pending_blocks_switch(self):
        with patch.object(u.os.path,'lexists',return_value=True),patch.object(u.boot,'private_json',return_value={'phase':'failed'}):
            with self.assertRaises(m.OpsError): u.migration_guard()


class PanelMaintenance(unittest.TestCase):
    def test_wrong_package_blocks_before_rename(self):
        import ops_panel_maintenance as p
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);main=root/'main';stage=root/'stage';hold=root/'hold'
            for d in (main,stage):
                (d/'bin').mkdir(parents=True)
                for name in ('x-ui','bin/xray-linux-amd64'):
                    q=d/name;q.write_text(d.name);q.chmod(0o700)
            hold.mkdir()
            a=p.fingerprints(main,'amd64');b=p.fingerprints(stage,'amd64')
            with self.assertRaises(m.OpsError):
                p.exchange_stopped(main,stage,hold,a,a,'amd64')
            self.assertTrue(main.exists() and stage.exists() and not (hold/'old').exists())
            p.exchange_stopped(main,stage,hold,a,b,'amd64')
            self.assertEqual(p.fingerprints(main,'amd64'),b)
            p.rollback_stopped(main,hold,a,b,'amd64')
            self.assertEqual(p.fingerprints(main,'amd64'),a)
