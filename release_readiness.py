"""Read-only local release checks and topology-bound recovery rehearsal.

Never write production configuration or interpret a local API check as
external protocol, CA renewal, or reboot acceptance.
"""
import contextlib
import io
import os
import pathlib
import re

import bootstrap_client as boot
import certificate as cert
import cert_reload as reload
import cluster_transition as transition
import deploy_wizard as wizard
import managed_fleet as fleet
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
        import managed_panel as managed
        managed.unit_exact(reload.UNITDIR/k,v)
    require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active'
            and cert.ok(['systemctl','is-enabled',reload.NAME+'.timer'])=='enabled','证书重载任务未启用。')
    reload.verify(s['plan'])
    return True

def online_center():
    cfg=center.load();s=center.state_for(cfg)
    center.verify_phase(cfg,s)
    require(center.is_active(center.RENEW+'.timer'),'订阅证书定时器未运行。')
    center.tls_probe(cfg,attempts=1)
    if os.path.lexists(public.CENTER_PROXY_STATE):
        public.center_proxy_runtime(wizard.read_state()['plan'])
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

def collect():
    cert.root_required()
    checks=[outcome('版本及固定服务路径',fixed_units),outcome('本机部署及防火墙记录',deployment),
            outcome('面板 HTTPS 与运行状态',panel_health),outcome('证书及自动重载',certificates)]
    if transition.present():
        checks.append(outcome('受管集群拓扑与授权',fleet.audit))
    if os.path.lexists(worker.STATE):
        checks.append(outcome('从机受限管理入口',lambda:worker.verify(wizard.read_state()['plan'])))
    try:
        planned_center=os.path.lexists(wizard.STATE) and wizard.advanced(wizard.read_state()['plan'])['center']
    except Exception:
        planned_center=True
    if planned_center or os.path.lexists(center.CONFIG) or os.path.lexists(center.STATE):
        checks.append(outcome('在线订阅 HTTPS 及续签任务',online_center))
    checks.extend([outcome('自动运维任务',timer),outcome('当前身份集合有效备份',current_backup)])
    # Missing external evidence cannot be synthesized by local checks.
    return {'schema':1,'time':monitor.utc(),'checks':checks,
            'external':[{'check':x,'status':'not-verified'} for x in
                        ('外部客户端实际四协议及权限拒绝','公网 DNS 与真实 CA 续签',
                         '真实服务器重启后服务与 SSH','长期流量/周重置','生产集群恢复及在用服务迁移')]}
    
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
