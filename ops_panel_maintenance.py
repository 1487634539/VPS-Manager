"""Controlled same-version panel package maintenance, isolated standalone only.

No arbitrary version upgrade, shell updater, database downgrade, or cluster
rolling update. A failed operation retains its original package and evidence.
"""
import contextlib
import os
import pathlib
import platform
import re
import secrets
import shutil
import tempfile

import bootstrap_client as boot
import certificate as cert
import daily_users as daily
import inbound_drafts as drafts
import node_registration as reg
import ops_backup as backup
import ops_manager as ops
import ops_monitor as monitor
import ops_restore as restore
import panel_install as panel
import server_registry as registry
import subscription_center as center

STATE=ops.ROOT/'panel-maintenance.json'
PACKAGES=ops.ROOT/'panel-packages'
require=monitor.require

def fingerprints(path,arch):
    require(path.is_dir() and not path.is_symlink(),'面板目录异常。')
    result={}
    for name in ('x-ui','bin/xray-linux-'+arch):
        p=path/name
        st=backup.regular(p)
        require(p.parent.is_dir() and not p.parent.is_symlink() and st.st_mode&0o100,'面板二进制不是可执行普通文件。')
        result[name]=backup.sha(p)
    return result

def prepare(archive,expected,folder,arch):
    require(re.fullmatch(r'[0-9a-f]{64}',expected) and backup.regular(archive).st_size<=panel.MAX_ARCHIVE
            and backup.sha(archive)==expected,'发布包摘要变化。')
    src=panel.unpack(archive,folder)
    wanted=fingerprints(src,arch)
    panel.check_version(panel.cmd([str(src/'x-ui'),'-v'],cwd=src))
    require(backup.sha(archive)==expected,'发布包检查期间变化。')
    return src,wanted

def exchange_stopped(main,staged,hold,old_hash,new_hash,arch):
    """Caller confirms process/service stopped and persists recovery evidence."""
    require(main.parent==hold.parent and hold.is_dir() and not hold.is_symlink()
            and not os.path.lexists(hold/'old'),'回滚目录异常。')
    require(fingerprints(main,arch)==old_hash and fingerprints(staged,arch)==new_hash,'替换前二进制变化。')
    os.rename(main,hold/'old')
    backup.sync_dir(hold);backup.sync_dir(main.parent)
    os.rename(staged,main)
    backup.sync_dir(main.parent)
    require(fingerprints(main,arch)==new_hash and fingerprints(hold/'old',arch)==old_hash,'包替换回读不同。')

def rollback_stopped(main,hold,old_hash,new_hash,arch):
    require(main.parent==hold.parent and hold.is_dir() and not hold.is_symlink(),'回滚目录异常。')
    require(fingerprints(hold/'old',arch)==old_hash and not os.path.lexists(hold/'replaced'),'原二进制不完整或已回滚。')
    if os.path.lexists(main):
        require(fingerprints(main,arch)==new_hash,'当前二进制不是已确认替换包。')
        os.rename(main,hold/'replaced')
        backup.sync_dir(hold)
    os.rename(hold/'old',main)
    backup.sync_dir(main.parent)
    require(fingerprints(main,arch)==old_hash,'回滚包校验失败。')

def saved_db():
    cert.private_dir(restore.HOLDS)
    path=backup.build([],[],root=restore.HOLDS,local_db=backup.DB)
    m=backup.verify(path)
    return path,restore.database_guard(path/m['panels'][0]['file'])

def local_config(api):
    snap=reg.snap(api)
    reg.validated_users(api,snap,allow_unattached=True)
    daily.assert_available(daily.ROOT/snap[0]/'last-operation.json')
    return daily.stable(snap)

def ready(api,guid,signature,guard):
    require(cert.ok(['systemctl','is-active','x-ui.service'])=='active','面板未启动。')
    info=drafts.private_record()
    panel.tls_probe(info['domain'],cert.CONFIG/'live'/info['domain'])
    require(registry.identity(api)==guid and local_config(api)==signature,'面板身份或用户配置变化。')
    with tempfile.TemporaryDirectory(dir=restore.HOLDS) as tmp:
        p=pathlib.Path(tmp)/'after.db'
        backup.snapshot(backup.DB,p)
        require(restore.compatible(restore.database_guard(p),guard),'面板管理凭据、模式或设置变化。')

def selected_package():
    arch=panel.arch_name(platform.machine())
    cert.private_dir(PACKAGES)
    pattern=re.compile(re.escape(panel.TAG+'-'+arch+'-')+r'([0-9a-f]{64})\.tar\.gz')
    files=[p for p in sorted(PACKAGES.iterdir()) if pattern.fullmatch(p.name) and p.is_file() and not p.is_symlink()]
    require(files,'请先暂存已审查的同版本发布包。')
    for i,p in enumerate(files,1): print(str(i)+'. '+p.name)
    value=input('选择同版本维修包（0取消）：').strip()
    if value=='0': return None
    require(value in {str(i) for i in range(1,len(files)+1)},'选择无效。')
    p=files[int(value)-1]
    return p,pattern.fullmatch(p.name).group(1),arch

def replace():
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        require(not os.path.lexists(STATE) or boot.private_json(STATE).get('phase')=='rolled-back','已有面板维修记录；先核验并完成回滚。')
        require(not os.path.lexists(restore.STATE) or boot.private_json(restore.STATE).get('phase')=='verified','已有未确认数据库恢复。')
        api=restore.environment()
        guid=registry.identity(api);signature=local_config(api)
        selected=selected_package()
        if selected is None: return False
        archive,digest,arch=selected
        old_hash=fingerprints(panel.MAIN,arch)
        print('只替换已审查 '+panel.TAG+' 同版本程序包；仅隔离独立测试面板。保留数据库、原程序包和救援快照。')
        print('暂时停止 x-ui；不修改防火墙、DNS、证书或管理凭据，不升级数据库模式。')
        if input('确认同版本维修？[REPLACE]：').strip()!='REPLACE': return False
        with tempfile.TemporaryDirectory(prefix='.vps-panel-stage-',dir=panel.MAIN.parent) as temp:
            source,new_hash=prepare(archive,digest,pathlib.Path(temp)/'unpacked',arch)
            require(registry.identity(restore.environment())==guid and local_config(api)==signature
                    and fingerprints(panel.MAIN,arch)==old_hash,'确认期间配置或二进制变化。')
            rescue,guard=saved_db()
            require(guard['guid']==guid,'本地数据库与面板身份不同。')
            hold=panel.MAIN.parent/('.vps-panel-hold-'+secrets.token_hex(12));hold.mkdir(mode=0o700)
            record={'schema':1,'phase':'pending','guid':guid,'arch':arch,'version':panel.VERSION,'hold':str(hold),
                    'old_hash':old_hash,'new_hash':new_hash,'archive_sha256':digest,'rescue':rescue.name,
                    'guard':guard,'signature':signature}
            boot.save_to(STATE,record,initial=not os.path.lexists(STATE))
            try:
                cert.ok(['systemctl','stop','x-ui.service'],timeout=60);restore.stopped()
                stopped_backup,stopped_guard=saved_db()
                require(restore.compatible(stopped_guard,guard),'停止后数据库设置变化。')
                record['stopped_backup']=stopped_backup.name;boot.save_to(STATE,record)
                restore.stopped()
                exchange_stopped(panel.MAIN,source,hold,old_hash,new_hash,arch)
                cert.ok(['systemctl','start','x-ui.service'],timeout=60)
                ready(api,guid,signature,guard)
                record['phase']='verified';boot.save_to(STATE,record)
            except BaseException:
                record['phase']='failed'
                with contextlib.suppress(Exception): boot.save_to(STATE,record)
                print('[中止] 保留旧包与救援数据库；未自动回退数据库或重放写入。')
                raise
        print('[成功] 同版本程序包已维修并核验原业务。旧包保留供显式回滚。')
        return True

def rollback():
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        rec=boot.private_json(STATE)
        require(rec.get('schema')==1 and rec.get('phase') in ('pending','failed','verified')
                and rec.get('version')==panel.VERSION,'没有可回滚的同版本维修记录。')
        hold=pathlib.Path(rec['hold'])
        require(hold.parent==panel.MAIN.parent and re.fullmatch(r'\.vps-panel-hold-[0-9a-f]{24}',hold.name),'回滚目录异常。')
        arch=panel.arch_name(platform.machine());require(rec['arch']==arch,'架构变化。')
        require(fingerprints(hold/'old',arch)==rec['old_hash'],'原包不完整；禁止回滚。')
        # Only verified, healthy isolated panels are accepted. Unknown failed
        # process/DB outcomes are intentionally left for explicit rescue.
        api=restore.environment()
        guid=registry.identity(api);signature=local_config(api)
        require(guid==rec['guid'] and fingerprints(panel.MAIN,arch)==rec['new_hash'],'当前实例或二进制不同。')
        rescue,guard=saved_db()
        require(restore.compatible(guard,rec['guard']),'当前数据库模式或管理凭据变化；禁止回滚。')
        print('仅回滚程序包，不回退当前数据库；保留本次回滚前救援快照。')
        if input('确认同版本程序包回滚？[ROLLBACK]：').strip()!='ROLLBACK': return False
        require(registry.identity(restore.environment())==guid and local_config(api)==signature,'确认期间业务配置变化。')
        rec=dict(rec,phase='rollback-pending',rollback_rescue=rescue.name);boot.save_to(STATE,rec)
        try:
            cert.ok(['systemctl','stop','x-ui.service'],timeout=60);restore.stopped()
            stopped_backup,stopped_guard=saved_db()
            require(restore.compatible(stopped_guard,guard),'停止后数据库设置变化。')
            rec['rollback_stopped_backup']=stopped_backup.name;boot.save_to(STATE,rec)
            restore.stopped()
            rollback_stopped(panel.MAIN,hold,rec['old_hash'],rec['new_hash'],arch)
            cert.ok(['systemctl','start','x-ui.service'],timeout=60)
            ready(api,guid,signature,guard)
            rec['phase']='rolled-back';boot.save_to(STATE,rec)
        except BaseException:
            rec['phase']='rollback-failed'
            with contextlib.suppress(Exception): boot.save_to(STATE,rec)
            raise
        print('[成功] 原程序包已恢复；当前账号、授权和数据库未回退。')
        return True
