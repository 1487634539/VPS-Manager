"""Controlled local SQLite recovery for isolated standalone test panels.

Fleet restores require a coordinated cross-node design. Never overwrite a
worker or a managed cluster database from an independent snapshot.
"""
import contextlib
import os
import pathlib
import shutil
import sqlite3
import stat
import tempfile

import bootstrap_client as boot
import certificate as cert
import cert_reload as reload
import cluster_transition as transition
import daily_users as daily
import deploy_wizard as wizard
import inbound_drafts as drafts
import managed_panel as managed
import node_registration as reg
import online_subscription as online
import panel_install as panel
import public_entry as public
import server_registry as registry
import subscription as sub
import subscription_center as center
import worker_entry as worker
import ops_backup as backup
import ops_manager as ops
import ops_monitor as monitor

STATE=ops.ROOT/'local-restore.json'
HOLDS=backup.ROOT/'restore-holds'
require=monitor.require

def database_guard(path):
    guid=backup.db_info(path)
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        names={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        require('nodes' in names and db.execute('SELECT count(*) FROM nodes').fetchone()==(0,),'主从数据库禁止独立覆盖。')
        # Version/identity/management settings and API token table are never
        # silently changed by a historical user-data restore.
        settings=db.execute('SELECT key,value FROM settings ORDER BY key,value').fetchall()
        schema=db.execute("SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        tokens=db.execute('SELECT * FROM api_tokens ORDER BY id').fetchall() if 'api_tokens' in names else []
        administrators=db.execute('SELECT * FROM users ORDER BY id').fetchall() if 'users' in names else []
        def digest_rows(rows):
            import hashlib
            return hashlib.sha256(repr(rows).encode()).hexdigest()
        return {'guid':guid,'settings':digest_rows(settings),'schema':digest_rows(schema),
                'tokens':digest_rows(tokens),'administrators':digest_rows(administrators),
                'users':db.execute('SELECT count(*) FROM clients').fetchone()[0],
                'inbounds':db.execute('SELECT count(*) FROM inbounds').fetchone()[0]}

def compatible(a,b):
    return all(a[k]==b[k] for k in ('guid','settings','schema','tokens','administrators'))

def sidecars(path):
    return [pathlib.Path(str(path)+x) for x in ('-wal','-shm','-journal') if os.path.lexists(str(path)+x)]

def checkpoint_stopped(path):
    """Only after an independently confirmed clean service stop.
    Use SQLite's own recovery/checkpoint and journal transition; never rm
    sidecars or pretend an immutable main file contains uncheckpointed WAL.
    """
    backup.regular(path)
    for p in sidecars(path):
        backup.regular(p)
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=5)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        require(db.execute('PRAGMA locking_mode=EXCLUSIVE').fetchone()==('exclusive',),'SQLite 排他锁设置失败。')
        row=db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        require(row in ((0,0,0),(0,-1,-1)),'SQLite WAL checkpoint 未完成或存在其他连接。')
        require(db.execute('PRAGMA journal_mode=DELETE').fetchone()==('delete',),'SQLite 未能安全退出 WAL 模式。')
        require(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'停止态 SQLite 完整性失败。')
    require(not sidecars(path),'SQLite 仍保留 WAL/SHM/journal，禁止覆盖。')
    backup.sync_dir(path.parent)
    return backup.db_info(path)


def replace_stopped(path,source,expected_guid):
    # Caller must independently prove service stopped. This primitive never
    # unlinks a WAL/journal, never follows a symlink, and installs atomically.
    require(not sidecars(path),'SQLite 仍存在 WAL/SHM/journal，禁止覆盖。')
    st=backup.regular(path)
    require(backup.db_info(source)==expected_guid and backup.db_info(path)==expected_guid,'恢复实例身份不同。')
    with tempfile.TemporaryDirectory(prefix='.restore-',dir=path.parent) as tmp:
        d=pathlib.Path(tmp)/'db';shutil.copyfile(source,d);d.chmod(stat.S_IMODE(st.st_mode)&0o600)
        os.chown(d,st.st_uid,st.st_gid)
        with d.open('rb') as f: os.fsync(f.fileno())
        require(backup.sha(d)==backup.sha(source) and not sidecars(path),'恢复文件或 SQLite 状态变化。')
        os.replace(d,path);backup.sync_dir(path.parent)

def restore_into_stopped(path,source,target):
    """SQLite owns the destination journal; never remove or replace sidecars.

    Caller proves service stopped and preserves the pre-write snapshot. The
    SQLite Backup API commits through the destination database transaction.
    Unknown outcomes must be inspected, never replayed.
    """
    backup.regular(path);backup.regular(source)
    for p in sidecars(path):
        backup.regular(p)
    require(database_guard(source)==target,'恢复源内容变化。')
    digest=backup.sha(source)
    with tempfile.TemporaryDirectory(prefix='.verify-restore-',dir=path.parent) as tmp:
        folder=pathlib.Path(tmp)
        before=folder/'before.db'
        backup.snapshot(path,before)
        require(compatible(database_guard(before),target),'停止态数据库身份、设置或模式不同。')
        with contextlib.closing(sqlite3.connect(source.as_uri()+'?mode=ro&immutable=1',uri=True)) as a, \
             contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,timeout=5)) as b:
            a.execute('PRAGMA trusted_schema=OFF')
            b.execute('PRAGMA trusted_schema=OFF')
            require(b.execute('PRAGMA locking_mode=EXCLUSIVE').fetchone()==('exclusive',),'SQLite 排他锁设置失败。')
            deadline=__import__('time').monotonic()+60
            def progress(*_):
                require(__import__('time').monotonic()<deadline,'SQLite 恢复超时，禁止自动重试。')
            a.backup(b,pages=256,progress=progress,sleep=.1)
            require(b.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'恢复后 SQLite 完整性失败。')
        after=folder/'after.db'
        backup.snapshot(path,after)
        require(database_guard(after)==target and backup.sha(source)==digest,'恢复后数据或原备份变化。')
        require(business_digest(after)==business_digest(source),'恢复后业务表内容不同。')
    backup.sync_dir(path.parent)


def business_digest(path):
    # Exact stopped-state business table content, no plaintext in logs.
    import hashlib
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        tables=('clients','inbounds','client_inbounds','client_traffics','node_client_traffics')
        h=hashlib.sha256()
        for table in tables:
            if table not in names:
                continue
            h.update(table.encode()+b'\0')
            for row in db.execute('SELECT * FROM '+table+' ORDER BY rowid'):
                h.update(repr(row).encode()+b'\n')
        return h.hexdigest()


def environment():
    cert.root_required()
    require(not any(os.path.lexists(p) for p in (wizard.STATE,boot.STATE,drafts.JOURNAL,reload.STATE,transition.STATE,
            managed.STATE,center.STATE,center.CONFIG,worker.STATE,public.STATE,public.CENTER_PROXY_STATE,sub.STATE)),
            '检测到受管部署或生命周期状态；仅允许隔离独立面板恢复演练。')
    require(not os.path.lexists('/etc/default/x-ui'),'存在外部数据库路径覆盖，禁止本地恢复。')
    drafts.private_record()
    panel.verify_blob(panel.UNIT,panel.UNIT_BLOB)
    require(cert.ok(['systemctl','show','-p','FragmentPath','--value','x-ui.service'])==str(panel.UNIT)
            and not cert.ok(['systemctl','show','-p','DropInPaths','--value','x-ui.service']),
            '面板单元或覆盖配置不同。')
    panel.check_version(panel.binary('-v'))
    api=managed.local_api().api
    require(registry.identity(api) and not api.get('nodes/list'),'不是健康独立面板。')
    require(cert.ok(['systemctl','is-active','x-ui.service'])=='active','面板未运行。')
    pid=int(cert.ok(['systemctl','show','-p','MainPID','--value','x-ui.service']))
    require(pid>1 and pathlib.Path('/proc/'+str(pid)+'/exe').resolve()==panel.MAIN/'x-ui','面板进程路径不同。')
    env=pathlib.Path('/proc/'+str(pid)+'/environ').read_bytes().split(b'\0')
    require(not any(v.startswith((b'XUI_DB_',b'XUI_BIN_',b'XUI_LOG_',b'NODE_TOKEN_')) for v in env),'面板环境存在路径覆盖。')
    return api

def stopped():
    require(cert.call(['systemctl','is-active','x-ui.service'])[1]=='inactive'
            and cert.ok(['systemctl','show','-p','MainPID','--value','x-ui.service'])=='0','未确认面板彻底停止。')

def restore():
    with ops.locked(),center.locked(),drafts.lock():
        require(not os.path.lexists(STATE) or boot.private_json(STATE).get('phase')=='verified','已有未确认恢复，禁止重放。')
        api=environment();guid=registry.identity(api)
        folder=backup.select()
        if folder is None: return False
        m=backup.verify(folder);matches=[x for x in m['panels'] if x['guid']==guid]
        require(len(m['panels'])==1 and len(matches)==1,'仅支持同一独立面板的单机备份。')
        source=folder/matches[0]['file']
        target=database_guard(source)
        # Snapshot active WAL database before comparing.
        with tempfile.TemporaryDirectory(dir=backup.ROOT) as tmp:
            p=pathlib.Path(tmp)/'current.db';backup.snapshot(backup.DB,p)
            require(compatible(database_guard(p),target),'管理设置、Token、实例或数据库结构不同。')
        print('仅限隔离测试机：会停止 x-ui，将账号、配置及流量记录回退至备份时间；可能撤销之后的新增账号或恢复旧权限。')
        print('不恢复系统配置、证书、DNS，不支持集群或任意生产 VPS。')
        if input('确认恢复同一独立测试面板？[输入 RESTORE]：').strip()!='RESTORE': return False
        require(registry.identity(environment())==guid and backup.verify(folder)==m,'确认期间面板或备份变化。')
        # Persist before stopping; a failed/unknown action requires inspection.
        cert.private_dir(HOLDS)
        rescue=backup.build([],[],local_db=backup.DB,root=HOLDS)
        rec={'schema':1,'phase':'pending','guid':guid,'source':folder.name,'source_sha256':backup.sha(source),
             'rescue':rescue.name}
        boot.save_to(STATE,rec,initial=not os.path.lexists(STATE))
        try:
            cert.ok(['systemctl','stop','x-ui.service'],timeout=60);stopped()
            # WAL-aware stopped snapshot, then SQLite transactional recovery.
            old=backup.build([],[],local_db=backup.DB,root=HOLDS)
            old_meta=backup.verify(old)
            old_db=old/old_meta['panels'][0]['file']
            require(compatible(database_guard(old_db),target),'停止后数据库身份或设置变化。')
            rec['stopped_backup']=old.name;boot.save_to(STATE,rec)
            require(backup.sha(source)==rec['source_sha256'],'恢复源变化。')
            stopped()
            restore_into_stopped(backup.DB,source,target)
            cert.ok(['systemctl','start','x-ui.service'],timeout=60)
            require(cert.ok(['systemctl','is-active','x-ui.service'])=='active','恢复后面板未运行。')
            panel.tls_probe(drafts.private_record()['domain'],reload.folder(drafts.private_record()['domain']))
            require(registry.identity(api)==guid and not api.get('nodes/list'),'恢复后身份或独立拓扑异常。')
            require(len(api.get('clients/list'))==target['users'] and len(api.get('inbounds/options'))==target['inbounds'],
                    '恢复后用户或入站数量不符。')
            with tempfile.TemporaryDirectory(dir=backup.ROOT) as tmp:
                p=pathlib.Path(tmp)/'restored.db';backup.snapshot(backup.DB,p)
                require(compatible(database_guard(p),target),'恢复后数据库设置或凭据变化。')
            rec['phase']='verified';boot.save_to(STATE,rec)
        except BaseException:
            rec['phase']='failed'
            with contextlib.suppress(Exception): boot.save_to(STATE,rec)
            print('[中止] 保留恢复前备份及操作记录；不自动重放，不覆盖正在运行的数据库。')
            raise
        print('[成功] 独立测试面板恢复及 HTTPS/身份/用户入站数量核验完成。')
        return True
