"""Exact fixed-path migration for standalone and worker services.

Cluster master service migration is handled by managed_fleet.upgrade.
No x-ui restart, no firewall/DNS changes, no upstream panel mutations.
"""
import contextlib
import os
import pathlib
import re
import subprocess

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
import ops_manager as ops
import ops_monitor as monitor
import ops_update as update
import public_entry as public
import subscription as sub
import subscription_center as center
import worker_entry as worker

STATE=ops.ROOT/'fixed-service-migration-1.0.0.json'
OLD=('0.7.0','0.8.0','0.9.0')
require=monitor.require

def active(unit):
    return cert.call(['systemctl','is-active',unit])[1]

def enabled(unit):
    return cert.call(['systemctl','is-enabled',unit])[1]

def expected(unit,on):
    require((active(unit)=='active' and enabled(unit)=='enabled') if on else
            (active(unit) in ('inactive','failed') and enabled(unit)=='disabled'),
            '服务运行或启用状态与记录不同：'+unit)

def local_signature():
    api=managed.local_api().api
    snap=reg.snap(api)
    reg.validated_users(api,snap,allow_unattached=True)
    daily.assert_available(daily.ROOT/snap[0]/'last-operation.json')
    return daily.stable(snap)

def old_probe(version,kinds):
    """Invoke only fixed read-only checks in the original installed release.
    No user input becomes Python source or shell arguments.
    """
    root=update.RELEASES/version
    require(version in OLD,'不支持原服务版本。')
    update.trusted_dir(root);update.release_files(root)
    code=(
        'import sys,os;sys.path.insert(0,sys.argv[1]);'
        'import bootstrap_client as b,cert_reload as r,worker_entry as w,'
        'deploy_wizard as d,subscription_center as c,public_entry as p,subscription as s\n'
        'k=set(sys.argv[2:])\n'
        'if "worker" in k: w.verify(d.read_state()["plan"])\n'
        'if "reload" in k:\n'
        ' x=b.private_json(r.STATE);assert x["phase"]=="armed" and x["pending"] is None and x["plan"]==r.catalog() and x["loaded"]==r.snapshots(x["plan"]["domains"]);r.verify(x["plan"])\n'
        'if "native" in k:\n'
        ' x=b.private_json(p.STATE);p.verify_endpoint(x["ip"],s.subscription_bundle())\n'
        'if "center" in k:\n'
        ' cfg=c.load();x=c.state_for(cfg);c.verify_phase(cfg,x);assert c.cert_digest(c.folder_for(cfg,x),cfg["domain"])==x["cert_digest"];c.tls_probe(cfg)\n'
        'if "proxy" in k: p.center_proxy_runtime(d.read_state()["plan"])\n'
        'print("OPS_OLD_OK")\n')
    p=subprocess.run(['/usr/bin/python3','-I','-B','-c',code,str(root),*sorted(kinds)],
                     capture_output=True,text=True,timeout=240,env={'PATH':'/usr/bin:/bin','HOME':'/root','LC_ALL':'C'})
    require(p.returncode==0 and p.stdout.splitlines()[-1:]==['OPS_OLD_OK'],'旧版服务的只读身份/证书/配置核验失败。')

def path_version(path,filename):
    p=pathlib.Path(path)
    require(p.parent.parent==update.RELEASES and p.name==filename and p.parent.name in OLD,'旧服务不是已审查的固定路径。')
    return p.parent.name

def plan():
    require(update.current_release().name=='0.9.0' and ops.SCRIPT.parent.name=='1.0.0','仅支持从已安装 0.9.0 暂存升级至 1.0.0。')
    update.read_release(update.RELEASES/'1.0.0')
    update.migration_guard(exclude=STATE)
    require(not transition.present(),'受管集群主机请使用 fleet-upgrade，不能用单机/从机迁移。')
    items=[];versions=set();checks=set();units={};next_units={}
    def add(kind,state_path,old,new,original,replacement,trigger,on,extra=()):
        require(set(original)==set(replacement) and not set(units)&set(original),'重复迁移单元。')
        for k,v in original.items(): managed.unit_exact(center.UNITS/k,v)
        expected(trigger,on)
        for unit in extra:
            require(active(unit) in ('inactive','failed') if not on else active(unit) in ('active','inactive','failed'),
                    '附属服务状态未知。')
        items.append({'kind':kind,'state_path':str(state_path),'old':old,'new':new,
                      'trigger':trigger,'on':on,'extra':list(extra)})
        units.update(original);next_units.update(replacement)
    if os.path.lexists(worker.STATE):
        p=wizard.read_state()['plan']
        old=boot.private_json(worker.STATE)
        require(old.get('phase')=='verified','旧从机交接尚未确认。')
        raw=worker.UNIT.read_text()
        candidates=[v for v in OLD if raw==worker.unit_text(p['ip'],p['options']['worker_master_ip'],update.RELEASES/v/'worker_entry.py')]
        require(len(candidates)==1,'旧从机入口单元不匹配已审查模板。')
        v=candidates[0];versions.add(v);checks.add('worker')
        add('worker',worker.STATE,old,old,{worker.UNIT.name:raw},
            {worker.UNIT.name:worker.unit_text(p['ip'],p['options']['worker_master_ip'])},worker.UNIT.name,True)
    if os.path.lexists(reload.STATE):
        old=boot.private_json(reload.STATE)
        v=path_version(old['script'],'cert_reload.py');versions.add(v)
        require(old.get('phase') in ('armed','disabled') and old.get('pending') is None,'旧证书服务有未确认操作。')
        on=old['phase']=='armed'
        if on: checks.add('reload')
        require(active(reload.NAME+'.service') in ('inactive','failed'),'旧证书重载仍在运行。')
        add('reload',reload.STATE,old,dict(old,script=str(reload.SCRIPT)),
            reload.unit_contents(old['script']),reload.unit_contents(reload.SCRIPT),reload.NAME+'.timer',on,(reload.NAME+'.service',))
    if os.path.lexists(public.STATE):
        old=boot.private_json(public.STATE)
        v=path_version(old['script'],'public_entry.py');versions.add(v)
        require(old.get('phase') in ('published','disabled'),'旧原生入口有未确认操作。')
        on=old['phase']=='published'
        if on: checks.add('native')
        original=public.units(old['ip'],old['script']);replacement=public.units(old['ip'])
        require(old['units_hash']==boot.digest(original),'旧原生入口摘要不同。')
        add('native',public.STATE,old,dict(old,script=str(public.SCRIPT),units_hash=boot.digest(replacement)),
            original,replacement,public.NAME+'.socket',on,(public.NAME+'.service',))
    cfg=None
    if os.path.lexists(center.STATE) or os.path.lexists(center.CONFIG):
        cfg=center.load();old=center.state_for(cfg)
        require(len(cfg['panels'])==1 and old['phase']=='verified','仅支持健康单机独立订阅中心。')
        folder=center.folder_for(cfg,old)
        candidates=[v for v in OLD if (center.UNITS/(center.NAME+'.service')).read_text()==center.unit_text(folder,script=update.RELEASES/v/'subscription_center.py')[center.NAME+'.service']]
        require(len(candidates)==1,'旧独立订阅单元不匹配已审查模板。')
        v=candidates[0];versions.add(v);checks.add('center')
        expected(center.RENEW+'.timer',True)
        add('center',center.STATE,old,old,center.unit_text(folder,script=update.RELEASES/v/'subscription_center.py'),
            center.unit_text(folder),center.NAME+'.service',True,(center.RENEW+'.timer',))
        c=online.capture(cfg)
        transition.account_check(cfg,c)
    if os.path.lexists(public.CENTER_PROXY_STATE):
        require(cfg is not None,'反代没有独立订阅中心。')
        old=boot.private_json(public.CENTER_PROXY_STATE)
        v=path_version(old['script'],'public_entry.py');versions.add(v);checks.add('proxy')
        require(old['phase']=='published','旧中心反代尚未确认。')
        original=public.center_proxy_units(old['ip'],old['script']);replacement=public.center_proxy_units(old['ip'])
        require(old['units_hash']==boot.digest(original),'旧中心反代摘要不同。')
        add('proxy',public.CENTER_PROXY_STATE,old,dict(old,script=str(public.SCRIPT),units_hash=boot.digest(replacement)),
            original,replacement,public.CENTER_PROXY+'.socket',True,(public.CENTER_PROXY+'.service',))
    require(items and len(versions)==1,'没有可迁移服务，或旧固定路径跨版本，需人工核查。')
    require(not ('worker' in checks and ('center' in checks or 'native' in checks)),'从机和主机服务混合，不支持。')
    v=next(iter(versions))
    old_probe(v,checks)
    return {'schema':1,'old_version':v,'items':items,'old_units':units,'new_units':next_units,
            'local_signature':local_signature(),'center_hash':boot.digest(cfg) if cfg is not None else None}

def stop(item):
    kind=item['kind']
    if not item['on']: return
    if kind=='native':
        public.stop_units()
    elif kind=='proxy':
        cert.ok(['systemctl','disable','--now',public.CENTER_PROXY+'.socket'])
        cert.ok(['systemctl','stop',public.CENTER_PROXY+'.service'])
    elif kind=='center':
        center.call('disable','--now',center.RENEW+'.timer')
        center.stop_service()
    else:
        cert.ok(['systemctl','disable','--now',item['trigger']])
    require(active(item['trigger'])=='inactive','服务未确认停止。')
    require(all(active(u) in ('inactive','failed') for u in item['extra']),'附属服务未停止。')

def restart(item):
    kind=item['kind'];path=pathlib.Path(item['state_path']);state=dict(item['new'])
    if not item['on']:
        boot.save_to(path,state)
        expected(item['trigger'],False)
        return
    if kind=='center':
        center.activate(center.load(),state)
    elif kind=='proxy':
        boot.save_to(path,dict(state,phase='stopped'))
        public.resume_center_proxy()
    elif kind=='native':
        boot.save_to(path,dict(state,phase='starting'))
        cert.ok(['systemctl','enable','--now',item['trigger']])
        public.verify_endpoint(state['ip'],sub.subscription_bundle())
        boot.save_to(path,state)
    elif kind=='worker':
        boot.save_to(path,state)
        cert.ok(['systemctl','enable','--now',item['trigger']])
        worker.verify(wizard.read_state()['plan'])
    elif kind=='reload':
        require(reload.catalog()==state['plan'] and reload.snapshots(state['plan']['domains'])==state['loaded'],'证书或静态绑定变化。')
        reload.verify(state['plan'])
        boot.save_to(path,state)
        cert.ok(['systemctl','enable','--now',item['trigger']])
    expected(item['trigger'],True)

def execute(review):
    record=dict(review,phase='pending',backup=str(drafts.backup_database()))
    require(plan()==review,'备份期间旧服务或业务配置变化。')
    boot.save_to(STATE,record,initial=True)
    order={'proxy':0,'native':1,'reload':2,'center':3,'worker':4}
    try:
        for item in sorted(review['items'],key=lambda x:order[x['kind']]): stop(item)
        for k,v in review['old_units'].items():
            if v!=review['new_units'][k]:
                managed.replace_unit(center.UNITS/k,v,review['new_units'][k])
        cert.ok(['systemd-analyze','verify',*(str(center.UNITS/k) for k in review['new_units'])])
        cert.ok(['systemctl','daemon-reload'])
        for k,v in review['new_units'].items(): managed.unit_exact(center.UNITS/k,v)
        require(local_signature()==review['local_signature'],'迁移期间业务配置变化。')
        if review['center_hash'] is not None:
            require(boot.digest(center.load())==review['center_hash'],'订阅配置或 Token 变化。')
        # Restore worker first and certificate timer last; center precedes proxy.
        start_order={'worker':0,'center':1,'native':2,'proxy':3,'reload':4}
        for item in sorted(review['items'],key=lambda x:start_order[x['kind']]): restart(item)
        require(local_signature()==review['local_signature'],'迁移后业务配置变化。')
        if review['center_hash'] is not None:
            cfg=center.load();require(boot.digest(cfg)==review['center_hash'],'订阅配置变化。')
            transition.account_check(cfg,online.capture(cfg))
        record['phase']='verified';boot.save_to(STATE,record)
    except BaseException:
        record['phase']='failed'
        with contextlib.suppress(Exception): boot.save_to(STATE,record)
        for item in sorted(review['items'],key=lambda x:order[x['kind']]):
            if not item['on']: continue
            with contextlib.suppress(Exception): stop(item)
            with contextlib.suppress(Exception):
                boot.save_to(pathlib.Path(item['state_path']),dict(item['new'],phase='pending' if item['kind']=='center' else 'failed'))
        print('[中止] 保留原单元和状态及数据库备份；禁止自动重试。')
        raise

def migrate():
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        require(not os.path.lexists(STATE),'已有固定服务迁移记录；禁止覆盖。')
        review=plan()
        print('迁移 '+review['old_version']+' 固定服务至 1.0.0。短暂停止管理入口/订阅/证书任务，不重启 x-ui，不改防火墙。')
        if input('确认备份并迁移？[YES]：').strip()!='YES': return False
        require(plan()==review,'确认期间状态变化。')
        execute(review)
        print('[成功] 固定业务服务已迁移，原业务配置及订阅能力保留。')
        return True
