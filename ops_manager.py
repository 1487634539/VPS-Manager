"""Operator workflow, private history and fixed hourly systemd timer."""
import contextlib
import fcntl
import os
import pathlib
import re
import time

import bootstrap_client as boot
import certificate as cert
import inbound_drafts as drafts
import subscription_center as center
import managed_panel as managed
import ops_monitor as monitor
import ops_backup as backup

ROOT=pathlib.Path('/etc/vps-manager/ops')
REPORTS=pathlib.Path('/var/log/vps-manager/ops')
STATE=ROOT/'schedule.json'
UNITDIR=pathlib.Path('/etc/systemd/system')
SCRIPT=pathlib.Path(__file__).resolve()
NAME='vps-manager-ops'
require=monitor.require

@contextlib.contextmanager
def locked(*,wait=False):
    cert.root_required();cert.private_dir(ROOT)
    fd=os.open(ROOT/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        deadline=time.monotonic()+60
        while True:
            try:
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait or time.monotonic()>=deadline:
                    raise monitor.OpsError('已有运维操作，拒绝并行执行。') from None
                time.sleep(.2)
        yield

def policy(data):
    require(set(data)=={'schema','enabled','thresholds','keep','backup_hour','last_backup_day','script'}
            and data['schema']==1 and type(data['enabled']) is bool,'定时任务配置异常。')
    require(type(data['keep']) is int and 2<=data['keep']<=90 and type(data['backup_hour']) is int
            and 0<=data['backup_hour']<=23,'保留份数或时间异常。')
    require(isinstance(data['thresholds'],dict) and set(data['thresholds'])==set(monitor.DEFAULT)
            and all(type(v) is int and 1<=v<=100 for v in data['thresholds'].values()),'阈值异常。')
    require(data['last_backup_day'] is None or re.fullmatch(r'\d{4}-\d{2}-\d{2}',data['last_backup_day']),'备份时间异常。')
    require(re.fullmatch(r'/opt/vps-manager/releases/\d+\.\d+\.\d+/ops_manager\.py',data['script']),'脚本路径异常。')
    return data

def load():
    if os.path.lexists(STATE): return policy(boot.private_json(STATE))
    return {'schema':1,'enabled':False,'thresholds':dict(monitor.DEFAULT),'keep':7,'backup_hour':3,'last_backup_day':None,'script':str(SCRIPT)}

def units(script):
    require(re.fullmatch(r'/opt/vps-manager/releases/\d+\.\d+\.\d+/ops_manager\.py',str(script)),'必须从固定版本安装目录运行。')
    return {NAME+'.service':('[Unit]\nDescription=VPS Manager operations audit and backup\nAfter=network-online.target\nWants=network-online.target\n\n'
        '[Service]\nType=oneshot\nUMask=0077\nTimeoutStartSec=1800\nExecStart=/usr/bin/python3 -B '+str(script)+' --scheduled\n'),
        NAME+'.timer':('[Unit]\nDescription=VPS Manager hourly operations audit\n\n[Timer]\nOnCalendar=hourly\nPersistent=true\nAccuracySec=1min\n\n[Install]\nWantedBy=timers.target\n')}

def save_report(report):
    import secrets
    cert.private_dir(REPORTS)
    path=REPORTS/('audit-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+secrets.token_hex(6)+'.json')
    boot.save_to(path,report,initial=True)
    files=reports()
    for p in files[:-168]: p.unlink()
    return path

def reports():
    return sorted(p for p in REPORTS.iterdir() if re.fullmatch(r'audit-\d{8}T\d{6}Z-[0-9a-f]{12}\.json',p.name) and p.is_file() and not p.is_symlink())

def inspect_once():
    report=monitor.collect(load()['thresholds'])
    monitor.display(report);save_report(report)
    return not report['warnings']

def audit():
    with locked(): return inspect_once()

def config_paths():
    import manager
    # Include root private managed config, but omit transient ACME work/logs.
    root=pathlib.Path('/etc/vps-manager')
    files=[pathlib.Path(p) for p in manager.FILES if p!=str(root)]
    if root.is_dir() and not root.is_symlink():
        files.extend(p for p in root.iterdir() if p not in (cert.ROOT,ROOT))
    if ROOT.is_dir() and not ROOT.is_symlink():
        files.extend(p for p in ROOT.iterdir() if p.name!='panel-packages' and not p.name.endswith('.lock') and p.name!='lock')
    files.extend([cert.CONFIG,cert.CREDS,UNITDIR/(NAME+'.timer'),UNITDIR/(NAME+'.service'),
                  pathlib.Path('/etc/default/x-ui'),pathlib.Path('/etc/x-ui/node_token_key.json'),
                  pathlib.Path('/etc/letsencrypt')])
    return files

def backup_once(keep):
    with cert.locked(),center.locked(),drafts.lock():
        entries=monitor.target_entries()
        if entries:
            import online_subscription as online
            import cluster_transition as transition
            before=online.signature(online.capture(center.load())) if os.path.lexists(center.CONFIG) else None
        else: before=None
        def verify_targets():
            if before is not None:
                require(online.signature(online.capture(center.load()))==before,'备份期间受管配置变化。')
            require(monitor.target_entries()==entries,'备份期间目标连接变化。')
        p=backup.build(entries,config_paths(),validate_before_publish=verify_targets)
        # Preserve a referenced restore source even after it ages out.
        from ops_restore import STATE as restore_state
        protected=set()
        if os.path.lexists(restore_state):
            rec=boot.private_json(restore_state)
            if rec.get('phase') in ('pending','failed'):
                protected.add(rec['source'])
        n=backup.retention(keep,protected=protected)
    print('[成功] 已校验备份 '+p.name+'；清理过期完整备份 '+str(n)+' 份。')
    print('[注意] 含敏感凭据，未加密；远端只保存数据库，本机另保存配置；不是跨面板同一事务。')
    return True

def backup_now():
    with locked(): return backup_once(load()['keep'])

def verify():
    with locked():
        folder=backup.select()
        if folder is None: return False
        m=backup.verify(folder)
        print('[通过] '+str(len(m['panels']))+' 个 SQLite 身份及完整性、'+str(len(m['files']))+' 个清单记录。')
        return True

def stage_restore():
    with locked():
        folder=backup.select()
        if folder is None: return False
        print('仅生成经过校验的隔离恢复副本，不写入实际系统路径。')
        if input('确认生成恢复副本？[YES]：').strip()!='YES': return False
        p=backup.recovery_stage(folder)
        print('[成功] 隔离恢复副本：'+str(p)+'；未覆盖正在运行的面板。')
        return True

def check_units(data):
    for k,v in units(data['script']).items(): managed.unit_exact(UNITDIR/k,v)

def install_timer(old,new):
    # Explicit pending/disabled state is written first; a partially created
    # exact unit pair can be resumed only when no unknown content exists.
    content=units(new['script'])
    if os.path.lexists(STATE):
        require(old['script']==new['script'],'旧定时器固定路径不同；需受控迁移。')
        for k,v in content.items():
            p=UNITDIR/k
            if os.path.lexists(p):
                st=p.lstat()
                import stat
                require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022 and p.read_text()==v,'已有运维单元内容异常。')
            else:
                require(not old['enabled'] and cert.call(['systemctl','show','-p','LoadState','--value',k])[1]=='not-found','已启用任务缺失或存在未知同名单元。')
    else:
        require(all(not os.path.lexists(UNITDIR/k) and cert.call(['systemctl','show','-p','LoadState','--value',k])[1]=='not-found' for k in content),'存在未知运维服务。')
    boot.save_to(STATE,dict(new,enabled=False),initial=not os.path.lexists(STATE))
    for k,v in content.items():
        p=UNITDIR/k
        if not os.path.lexists(p):
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
            with os.fdopen(fd,'w') as out:
                out.write(v);out.flush();os.fsync(out.fileno())
            p.chmod(0o644)
    backup.sync_dir(UNITDIR)
    cert.ok(['systemd-analyze','verify',*(str(UNITDIR/k) for k in content)])
    cert.ok(['systemctl','daemon-reload']);check_units(new)
    boot.save_to(STATE,new)
    try:
        cert.ok(['systemctl','enable','--now',NAME+'.timer'])
        require(cert.ok(['systemctl','is-active',NAME+'.timer'])=='active' and cert.ok(['systemctl','is-enabled',NAME+'.timer'])=='enabled','定时任务未启动或未启用。')
    except BaseException:
        boot.save_to(STATE,dict(new,enabled=False))
        with contextlib.suppress(Exception): cert.ok(['systemctl','disable','--now',NAME+'.timer'])
        raise


def schedule():
    with locked():
        old=load()
        print('每小时巡检；按本机时区每天指定小时备份一次，错过该小时下一次补做。')
        hour=int(input('备份小时（0～23，默认'+str(old['backup_hour'])+'）：').strip() or old['backup_hour'])
        keep=int(input('保留份数（2～90，默认'+str(old['keep'])+'）：').strip() or old['keep'])
        thresholds={}
        for k,label in [('cpu_pct','CPU百分比'),('memory_pct','内存百分比'),('disk_pct','磁盘百分比'),('cert_days','证书剩余天数')]:
            thresholds[k]=int(input(label+'告警阈值（默认'+str(old['thresholds'][k])+'）：').strip() or old['thresholds'][k])
        new=policy(dict(old,enabled=True,backup_hour=hour,keep=keep,thresholds=thresholds,script=str(SCRIPT)))
        if input('确认启用定时巡检和备份？[YES]：').strip()!='YES': return False
        install_timer(old,new)
        print('[成功] 运维定时器已启用。');return True

def disable():
    with locked():
        data=load();require(os.path.lexists(STATE),'未配置运维定时器。');check_units(data)
        if input('确认停止定时运维（保留历史）？[YES]：').strip()!='YES': return False
        boot.save_to(STATE,dict(data,enabled=False));cert.ok(['systemctl','disable','--now',NAME+'.timer'])
        print('[成功] 已停止后续任务，不删除备份。');return True

def due(data,day,hour):
    return data['enabled'] and (data['last_backup_day'] is None or data['last_backup_day']<day) and hour>=data['backup_hour']

def scheduled():
    with locked(wait=True):
        data=load();require(os.path.lexists(STATE) and data['script']==str(SCRIPT),'任务状态与脚本版本不一致。')
        if not data['enabled']: print('[跳过] 运维任务已禁用。');return True
        check_units(data)
        # A monitoring error must not suppress a due independent backup.
        try: healthy=inspect_once()
        except Exception:
            healthy=False
            print('[警告] 巡检未完成；仍按计划尝试备份，不输出原始凭据。')
        now=time.localtime();day=time.strftime('%Y-%m-%d',now)
        if due(data,day,now.tm_hour):
            backup_once(data['keep']);boot.save_to(STATE,dict(data,last_backup_day=day))
        return healthy

def history():
    with locked():
        data=load()
        print('定时任务：'+('启用' if data['enabled'] else '未启用')+'；最后成功备份 '+str(data['last_backup_day'] or '无'))
        if os.path.lexists(STATE): check_units(data);print('systemd '+monitor.service(NAME+'.timer'))
        cert.private_dir(REPORTS);items=reports()
        if items: monitor.display(boot.private_json(items[-1]))
        else: print('暂无巡检历史。')
        return True

if __name__=='__main__':
    import sys
    os.umask(0o077)
    if sys.argv[1:]!=['--scheduled']: sys.exit(2)
    try: sys.exit(0 if scheduled() else 1)
    except Exception:
        print('[失败] 运维任务未完成，检查配置、权限及服务状态；不输出原始凭据。');sys.exit(1)
