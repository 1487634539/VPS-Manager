"""Read-only local release checks and topology-bound recovery rehearsal.

Never write production configuration or interpret a local API check as
external protocol, CA renewal, or reboot acceptance.
"""
import contextlib
import datetime
import io
import os
import pathlib
import stat

import bootstrap_client as boot
import certificate as cert
import cert_reload as reload
import cluster_transition as transition
import deploy_wizard as wizard
import managed_fleet as fleet
import managed_panel as managed
import subscription as sub
import ops_backup as backup
import ops_manager as ops
import ops_monitor as monitor
import ops_update as update
import public_entry as public
import subscription_center as center
import worker_entry as worker

require=monitor.require

def outcome(name,fn):
    try:
        # Existing routines may print addresses or private links. The summary
        # publishes only predefined labels, not raw exceptions or payloads.
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            value=fn()
        if value is False: return {'check':name,'status':'failed'}
        return {'check':name,'status':'passed'}
    except Exception:
        return {'check':name,'status':'failed'}

def deployment():
    if not os.path.lexists(wizard.STATE): return False
    s=wizard.read_state()
    require(s['phase']=='complete' or (s['phase']=='handoff' and s['plan']['role']=='node' and os.path.lexists(worker.STATE)),
            '部署仍待完成或手工交接未核验。')
    wizard.check_deploy_firewall(s['plan'])
    return True

def fixed_units():
    current=update.current_release()
    require(current.name=='1.0.0' and update.pinned_versions()<={current.name},'版本或固定服务路径未迁移。')
    update.read_release(current)
    update.migration_guard()
    return True

def certificates():
    if not os.path.lexists(reload.STATE): return False
    s=boot.private_json(reload.STATE)
    require(s['phase']=='armed' and s.get('pending') is None and s['script']==str(reload.SCRIPT),'证书任务状态未确认。')
    require(reload.catalog()==s['plan'] and reload.snapshots(s['plan']['domains'])==s['loaded'],'证书绑定不同。')
    for k,v in reload.unit_contents(reload.SCRIPT).items():
        managed.unit_exact(reload.UNITDIR/k,v)
    require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active'
            and cert.ok(['systemctl','is-enabled',reload.NAME+'.timer'])=='enabled','证书重载任务未启用。')
    reload.verify(s['plan'])
    return True

def timer_active(unit):
    require(cert.ok(['systemctl','is-active',unit])=='active'
            and cert.ok(['systemctl','is-enabled',unit])=='enabled','定时器未启用或未运行。')
    return True

def ca_renewal():
    p=wizard.read_state()['plan']
    for key in wizard.domains_for(p):
        require(wizard.reconcile_evidence('cert-issue:'+key,p) is True,'证书或续签记录无效。')
    for name,content in cert.unit_contents().items():
        managed.unit_exact(cert.UNITDIR/name,content)
    return timer_active(cert.UNIT+'.timer')

def online_center():
    cfg=center.load();s=center.state_for(cfg)
    center.verify_phase(cfg,s)
    timer_active(center.RENEW+'.timer')
    p=wizard.read_state()['plan']
    o=wizard.advanced(p)
    if o['center']:
        require(cfg['domain']==p['domains']['subscription'] and cfg['port']==public.CENTER_PORT
                and cfg['bind']==wizard.center_bind(p),'订阅中心监听或域名偏离部署计划。')
    center.tls_probe(cfg,attempts=1)
    return True

def center_proxy():
    # A missing state file must not silently skip a planned public entry.
    public.center_proxy_runtime(wizard.read_state()['plan'])
    return True

def native_entry():
    p=wizard.read_state()['plan']
    if transition.present():
        # An explicitly retired native endpoint is expected on a cluster master.
        transition.native_private()
        return True
    record=boot.private_json(public.STATE)
    require(record.get('phase')=='published' and record.get('script')==str(public.SCRIPT)
            and record.get('ip')==p['ip'] and record.get('domain')==p['domains']['subscription'],
            '公网原生订阅未确认或与计划不同。')
    units=public.units(p['ip'])
    require(record.get('units_hash')==boot.digest(units),'公网入口单元摘要不同。')
    for name,content in units.items():
        managed.unit_exact(public.DIR/name,content)
    require(cert.ok(['systemctl','is-active',public.NAME+'.socket'])=='active'
            and cert.ok(['systemctl','is-enabled',public.NAME+'.socket'])=='enabled','公网订阅 socket 未运行。')
    public.dns_check(record['domain'],p['ip'])
    public.verify_endpoint(p['ip'],sub.subscription_bundle())
    return True

def panel_health():
    entries=monitor.target_entries()
    require(bool(entries),'没有已核验面板。')
    results=monitor.fleet_reports(entries)
    require(len(results)==len(entries) and all(x['reachable'] and x['metrics']['xray']=='running'
               and x['certificate_days']>=0 and not x['offline_nodes'] for x in results),'有面板未确认。')
    return True

def timer():
    require(os.path.lexists(ops.STATE),'尚未配置运维任务。')
    s=ops.load()
    require(s['enabled'] and s['script']==str(ops.SCRIPT),'运维任务未启用或未迁移。')
    ops.check_units(s)
    require(cert.ok(['systemctl','is-active',ops.NAME+'.timer'])=='active'
            and cert.ok(['systemctl','is-enabled',ops.NAME+'.timer'])=='enabled','运维定时器未运行。')
    return True

def matching_bundle(m,entries):
    require(bool(entries),'没有当前目标身份，不能确认恢复范围。')
    wanted={e['guid'] for e in entries}
    require(len(wanted)==len(entries) and len(wanted)==len(m['panels'])
            and wanted=={p['guid'] for p in m['panels']},'备份面板身份集合与当前目标不同。')
    return True

def current_backup():
    entries=monitor.target_entries()
    if not os.path.lexists(backup.ROOT): return False
    for path in backup.list_bundles():
        try:
            m=backup.verify(path)
            if matching_bundle(m,entries):
                return True
        except Exception:
            continue
    return False

BASE_CHECKS=('版本及固定服务路径','本机部署及防火墙记录','面板 HTTPS 与运行状态',
             '证书签发及 CA 续签定时器','证书及自动重载','自动运维任务','当前身份集合有效备份')
OPTIONAL_CHECKS=('受管集群拓扑与授权','从机受限管理入口','在线订阅 HTTPS 及续签任务',
                 '公网订阅中心反代','原生公网订阅状态')
EXTERNAL_CHECKS=('外部客户端实际四协议及权限拒绝','公网 DNS 与真实 CA 续签',
                 '真实服务器重启后服务与 SSH','长期流量/周重置','生产集群恢复及在用服务迁移')

def collect():
    cert.root_required()
    p=None
    try:
        p=wizard.read_state()['plan']
    except Exception:
        pass
    role=p['role'] if p else 'unknown'
    options=wizard.advanced(p) if p else {}
    checks=[outcome(BASE_CHECKS[0],fixed_units),outcome(BASE_CHECKS[1],deployment),
            outcome(BASE_CHECKS[2],panel_health),outcome(BASE_CHECKS[3],ca_renewal),
            outcome(BASE_CHECKS[4],certificates)]
    if transition.present():
        checks.append(outcome(OPTIONAL_CHECKS[0],fleet.audit))
    if role=='node' or os.path.lexists(worker.STATE):
        checks.append(outcome(OPTIONAL_CHECKS[1],lambda:worker.verify(wizard.read_state()['plan'])))
    if options.get('center') or os.path.lexists(center.CONFIG) or os.path.lexists(center.STATE):
        checks.append(outcome(OPTIONAL_CHECKS[2],online_center))
    if options.get('center_proxy') or os.path.lexists(public.CENTER_PROXY_STATE):
        checks.append(outcome(OPTIONAL_CHECKS[3],center_proxy))
    if (p and p['public']) or os.path.lexists(public.STATE) or transition.present():
        checks.append(outcome(OPTIONAL_CHECKS[4],native_entry))
    checks.extend([outcome(BASE_CHECKS[5],timer),outcome(BASE_CHECKS[6],current_backup)])
    # No machine identifier, address, credential, or free-form diagnostic.
    return {'schema':2,'time':monitor.utc(),'role':role,'checks':checks,
            'external':[{'check':x,'status':'not-verified'} for x in EXTERNAL_CHECKS]}
    
def check_json():
    import json
    report=collect()
    print(json.dumps(report,ensure_ascii=False,indent=2))
    return all(x['status']=='passed' for x in report['checks'])


def check():
    report=collect()
    print('【v1.0.0 本机交付检查】 '+report['time'])
    for x in report['checks']:
        print(('[通过] ' if x['status']=='passed' else '[未通过] ')+x['check'])
    for x in report['external']:
        print('[待实机证据] '+x['check'])
    print('只读核验；不是生产发布授权。不会修改面板、DNS、防火墙或系统服务。')
    return all(x['status']=='passed' for x in report['checks'])

def recovery_check():
    # This is a read-only identity/membership preflight, not a restore.
    import inbound_drafts as drafts
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        folder=backup.select()
        if folder is None: return False
        m=backup.verify(folder)
        entries=monitor.target_entries()
        matching_bundle(m,entries)
        if transition.present():
            s,cfg,c=transition.topology()
            transition.account_check(cfg,c)
            require(len(c['peers'])+1==len(m['panels']),'当前主从范围不同。')
        print('[通过] 当前面板身份集合与 '+str(len(m['panels']))+' 份完整 SQLite 一致。')
        print('备份时间（UTC）：'+m['created_utc'])
        print('[限制] 历史数据库独立快照并非同一事务；仅可进行隔离恢复演练，不覆盖当前集群。')
        return True


def validate_report(report,role,now):
    require(isinstance(report,dict) and set(report)=={'schema','time','role','checks','external'}
            and type(report['schema']) is int and report['schema']==2 and report['role']==role,
            '交付报告结构、版本或角色不符。')
    require(isinstance(report['time'],str) and len(report['time'])<=40,'交付报告时间无效。')
    try:
        when=datetime.datetime.fromisoformat(report['time'])
        require(when.utcoffset()==datetime.timedelta(0),'交付报告必须为 UTC 时间。')
    except (ValueError,TypeError):
        raise monitor.OpsError('交付报告时间无效。') from None
    require(now-datetime.timedelta(hours=48)<=when<=now+datetime.timedelta(minutes=5),
            '交付报告超过48小时或时钟异常，请重新采集。')
    rows=report['checks']
    require(isinstance(rows,list) and len(BASE_CHECKS)<=len(rows)<=len(BASE_CHECKS)+len(OPTIONAL_CHECKS),
            '交付报告检查数量异常。')
    seen=set()
    for x in rows:
        require(isinstance(x,dict) and set(x)=={'check','status'}
                and isinstance(x['check'],str) and x['check'] in BASE_CHECKS+OPTIONAL_CHECKS
                and x['check'] not in seen and x['status'] in ('passed','failed'),'交付报告检查项无效或重复。')
        seen.add(x['check'])
    required=set(BASE_CHECKS)
    if role=='node':
        required.add(OPTIONAL_CHECKS[1])
    require(required<=seen,'交付报告缺少必须检查项。')
    require(report['external']==[{'check':x,'status':'not-verified'} for x in EXTERNAL_CHECKS],
            '本机报告不能签发外部验收证据。')
    return all(x['status']=='passed' for x in rows)

def fleet_reports_review(folder,count,*,now=None):
    require(type(count) is int and 0<=count<=7,'从机数量必须为0～7。')
    st=folder.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,
            '报告目录必须为 root 私有目录。')
    names=['master.json']+['node-'+str(i)+'.json' for i in range(1,count+1)]
    require({x.name for x in folder.iterdir()}==set(names),'报告目录文件集合与预期主从数量不符。')
    now=datetime.datetime.now(datetime.timezone.utc) if now is None else now
    result=[]
    for name in names:
        path=folder/name
        st=path.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077
                and 0<st.st_size<=64*1024,'报告必须为 root 私有普通 JSON 文件（最大64KiB）。')
        report=boot.private_json(path)
        ok=validate_report(report,'master' if name=='master.json' else 'node',now)
        if count and name=='master.json':
            seen={x['check'] for x in report['checks']}
            require(OPTIONAL_CHECKS[0] in seen,'主机报告缺少受管集群检查。')
        result.append((name,ok))
    return result

def fleet_check():
    cert.root_required()
    raw=input('root 私有验收报告目录（绝对路径）：').strip()
    path=pathlib.Path(raw)
    require(path.is_absolute() and len(raw)<=4096,'需要绝对路径。')
    count=input('预期从机数量（0～7）：').strip()
    require(count in tuple(str(i) for i in range(8)),'从机数量无效。')
    results=fleet_reports_review(path,int(count))
    for name,ok in results:
        print(('[通过] ' if ok else '[未通过] ')+name)
    print('本机报告检查通过 '+str(sum(ok for _,ok in results))+'/'+str(len(results))+' 份。')
    print('[限制] 文件名是人工分配的角色槽位；不验证报告签名、机器唯一性或实际拓扑数量。')
    print('[待实机证据] 外部协议、真实 CA、重启、周期计量及生产恢复；不是正式发布授权。')
    return all(ok for _,ok in results)
