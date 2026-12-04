"""First managed-master cluster join. Explicit migration, no blind retry.

Only a new tool-deployed master with a verified independent center and a
new empty worker. Native public subscription must already be disabled.
The old journal and private recovery manifest are kept; not a generic
adoption or automatic rollback of a production panel.
"""
import contextlib
import http.client
import time
import json
import os
import pathlib
import re
import secrets

import bootstrap_client as boot
import certificate as cert
import cert_reload as reload
import cluster_users as cluster
import daily_users as daily
import existing_inventory as inv
import inbound_drafts as drafts
import managed_panel as managed
import node_planning as nodes
import node_registration as reg
import online_subscription as online
import public_entry as public
import server_registry as registry
import subscription as sub
import subscription_center as center

STATE=pathlib.Path('/etc/vps-manager/cluster-transition.json')


def require(ok,msg):
    if not ok:
        raise cluster.ClusterError(msg)


def present():
    return os.path.lexists(STATE)


def read_state(*,phases=('ready',)):
    s=boot.private_json(STATE)
    require(s.get('schema')==1 and s.get('phase') in phases,'主从迁移状态未确认；禁止写入或自动重试。')
    for k in ('master','worker','plan_hash','panels_hash'):
        require(isinstance(s.get(k),str) and re.fullmatch(r'[0-9a-f]{64}',s[k]),'主从迁移标识异常。')
    if 'fleet' in s:
        fleet_scopes(s)
    return s


def fleet_scopes(s):
    scopes=s.get('fleet',{s['worker']:s['tags']})
    require(isinstance(scopes,dict) and 1<=len(scopes)<=7
            and s['master'] not in scopes,'受管从机数量或身份异常。')
    for guid,tags in scopes.items():
        require(isinstance(guid,str) and re.fullmatch(r'[0-9a-f]{64}',guid)
                and isinstance(tags,list) and bool(tags) and tags==sorted(set(tags))
                and all(nodes.valid_tag(t) for t in tags),'受管同步范围记录异常。')
    return scopes


def validate_fleet(s,cfg,c):
    scopes=fleet_scopes(s)
    require(len(cfg['panels'])==1+len(scopes) and boot.digest(cfg['panels'])==s['panels_hash']
            and cfg['panels'][0]['guid']==s['master'] and
            {x['guid'] for x in cfg['panels'][1:]}==set(scopes),'受管主从配置发生变化。')
    require(c['master'][0]==s['master'] and
            {x['worker'][0]:sorted(x['tags']) for x in c['peers']}==scopes,
            '受管实际节点或同步范围已变化。')
    return True


def local_plan():
    import deploy_wizard as wizard
    s=wizard.read_state()
    p=s['plan']
    require(s['phase']=='complete' and p['role']=='master' and p.get('options',{}).get('center') is True,
            '仅支持已完成独立中心的新主机部署。')
    require(not managed.present(),'已有多用户迁移记录；当前首次接入不接管。')
    return p


def native_private():
    # Never silently change an existing public native subscription.
    if os.path.lexists(public.STATE):
        require(boot.private_json(public.STATE).get('phase')=='disabled',
                '原生公网订阅仍在使用或状态未知，请先确认用户改用独立中心。')
    for suffix in ('.socket','.service'):
        unit=public.NAME+suffix
        rc,load=cert.call(['systemctl','show','-p','LoadState','--value',unit])
        if load!='not-found':
            require(rc==0 and load in ('loaded','masked') and
                    cert.call(['systemctl','is-active',unit])[1] in ('inactive','failed'),
                    '原生公网入口未停止或状态未知。')
    require(public.local_addresses()==['127.0.0.1:2096'],'原生订阅不是唯一回环监听。')
    public.check_firewall()


def same_api(a,b):
    return (a.host,a.port,a.path,a.dial_host)==(b.host,b.port,b.path,b.dial_host)


def account_check(cfg,capture):
    for email,entry in cfg['accounts'].items():
        require(email in capture['au'] and online.account_binding(capture['master'][0],capture['au'][email]['client'])==entry['binding'],
                '订阅账号身份变化，禁止迁移。')
        online.authorized_nodes(cfg,capture,email,entry)


def local_binding(p,capture):
    info=drafts.private_record()
    a=capture['master']
    local={i:r for i,r in a[1].items() if r.get('nodeId') in (None,0)}
    settings=sub.read_settings(drafts.API(info,allow_settings=True))
    return reload.worker_binding(p,(a[0],local,{}),settings,info)


def reload_ready():
    old=boot.private_json(reload.STATE)
    require(old.get('phase')=='armed' and old.get('pending') is None and old.get('script')==str(reload.SCRIPT),
            '旧重载状态未确认，需先核查。')
    plan=reload.catalog()
    require(old.get('plan')==plan and old.get('loaded')==reload.snapshots(plan['domains']),'原证书基线已变化。')
    for k,v in reload.unit_contents(reload.SCRIPT).items():
        managed.unit_exact(reload.UNITDIR/k,v)
    require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active' and
            cert.ok(['systemctl','is-enabled',reload.NAME+'.timer'])=='enabled','旧重载定时器未启用。')
    require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),'旧重载任务正在执行。')
    reload.verify(plan)
    return old


def worker_panel(worker,region,guid):
    require(worker.dial_host==worker.host and re.fullmatch(registry.REGION,region),'从面板须 HTTPS 直连及合法地区。')
    return {'url':'https://'+worker.host+':'+str(worker.port)+worker.path,'token':worker.token,
            'guid':guid,'region':region,'loopback':False}


def check_empty_worker(plan):
    rows=plan['worker'][1]
    require(not plan['worker'][2] and not plan['imported'] and len(rows)==4 and
            {r.get('protocol') for r in rows.values()}==set(boot.PROTOCOLS),
            '首次迁移只允许四协议空白从机。')
    require(all(r.get('enable') is False and r.get('excludeFromSub') is True and
                not boot.obj(r['settings'])['clients'] and r.get('shareAddrStrategy')=='custom'
                for r in rows.values()),'从机存在已启用、已发布或非预期入站。')


def preflight(p,cfg,worker,name,region,tags):
    import deploy_wizard as wizard
    require(not present(),'已有主从迁移记录，禁止覆盖。')
    native_private()
    state=center.state_for(cfg)
    center.verify_phase(cfg,state)
    require(len(cfg['panels'])==1 and cfg['panels'][0]['loopback'] is True and cfg['accounts'],
            '独立中心必须处于单主机模式且已签发订阅。')
    master=online.api_for(cfg['panels'][0])
    local,_=wizard.local_api(p)
    require(same_api(master,local) and registry.identity(master)==registry.identity(local),'中心主面板与部署实例不同。')
    before=online.capture(cfg)
    account_check(cfg,before)
    require(p['user'] in cfg['accounts'],'缺少部署初始用户的独立订阅。')
    check_initial_https(p,cfg,before)
    old_reload=reload_ready()
    binding=local_binding(p,before)
    old_cert=reload.snapshots(binding['domains'])
    # Exact selection, never silently include future inbounds.
    reg_plan=reg.prepare(master,worker,tags,migrate_custom=True)
    check_empty_worker(reg_plan)
    require(daily.stable(reg_plan['master'])==daily.stable(before['master']),'主面板读回变化。')
    entry=worker_panel(worker,region,reg_plan['worker'][0])
    new=online.validate(dict(cfg,panels=[cfg['panels'][0],entry]))
    daily.assert_available(reg.ROOT/reg_plan['master'][0]/'last-registration.json')
    for name_ in ('last-operation.json','sync-control.json'):
        daily.assert_available(cluster.ROOT/reg_plan['master'][0]/name_)
    for snap in (reg_plan['master'],reg_plan['worker']):
        daily.assert_available(daily.ROOT/snap[0]/'last-operation.json')
    return {'master':master,'registration':reg_plan,'new':new,'old_reload':old_reload,
            'binding':binding,'certs':old_cert,'center_state':state}


def registration_guard(master,worker,name,tags,plan):
    s=read_state(phases=('pending',))
    cfg=center.load()
    require(len(cfg['panels'])==1 and same_api(master,online.api_for(cfg['panels'][0])) and
            registry.identity(master)==s['master']==plan['master'][0] and
            registry.identity(worker)==s['worker']==plan['worker'][0] and
            s['plan_hash']==plan['digest'] and s['name']==name and s['tags']==sorted(tags) and
            boot.digest(cfg['panels']+[worker_panel(worker,s['region'],s['worker'])])==s['panels_hash'],
            '注册请求与已确认迁移计划不同。')
    check_empty_worker(plan)
    native_private()
    require(not center.is_active() and not center.is_active(center.RENEW+'.timer') and
            cert.call(['systemctl','is-active',reload.NAME+'.timer'])[1]=='inactive' and
            cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
            '旧订阅或重载服务未停止。')


def topology(*,phases=('ready',)):
    s=read_state(phases=phases)
    p=local_plan()
    cfg=center.load()
    require(boot.digest(cfg['panels'])==s['panels_hash'],'受管连接配置变化。')
    native_private()
    c=online.capture(cfg)
    validate_fleet(s,cfg,c)
    require(local_binding(p,c)==s['binding'],'主机证书或静态入站基线变化。')
    return s,cfg,c


def catalog():
    return topology()[0]['binding']


def runtime(plan):
    s,cfg,c=topology(phases=('ready','verifying'))
    for path in (reg.ROOT/s['master']/'last-registration.json',cluster.ROOT/s['master']/'last-operation.json',
                 cluster.ROOT/s['master']/'sync-control.json'):
        daily.assert_available(path)
    require(plan==s['binding'],'主机重载计划变化。')
    ports={boot.PROTOCOLS[r['protocol']] for r in c['master'][1].values()
           if r.get('nodeId') in (None,0) and r['enable']}
    return cluster.baseline(c),ports


def connected():
    _,cfg,_=topology()
    apis=[online.api_for(p) for p in cfg['panels']]
    return apis[0],apis[1] if len(apis)==2 else apis[1:]


def user_guard(master,workers):
    if not present():
        return reg.guard()
    s,cfg,_=topology()
    apis=cluster.worker_apis(workers)
    verify_connections(s,cfg,master,apis)
    center.verify_phase(cfg,center.state_for(cfg))
    require(center.is_active(center.RENEW+'.timer'),'订阅中心证书定时器未运行。')
    if local_plan()['options'].get('center_proxy'):
        public.center_proxy_runtime(local_plan())
    state=boot.private_json(reload.STATE)
    require(state.get('phase')=='armed' and state.get('pending') is None and state.get('plan')==s['binding']
            and state.get('script')==str(reload.SCRIPT) and
            cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','主机重载状态未确认。')


def verify_connections(s,cfg,master,apis):
    require(len(apis)==len(cfg['panels'])-1 and
            same_api(master,online.api_for(cfg['panels'][0])) and registry.identity(master)==s['master'],
            '受管主机连接不同。')
    actual={registry.identity(api):api for api in apis}
    require(len(actual)==len(apis) and set(actual)==set(fleet_scopes(s)),
            '受管从机连接不完整或身份重复。')
    require(all(same_api(actual[x['guid']],online.api_for(x)) for x in cfg['panels'][1:]),
            '受管从机 HTTPS 端点变化。')


def check_initial_https(p,cfg,c):
    import deploy_wizard as wizard
    token=wizard.existing_center_token(p,cfg)
    require(online.authenticate(cfg,token)==p['user'],'原始订阅能力不匹配。')
    nodes_,_=online.authorized_nodes(cfg,c,p['user'],cfg['accounts'][p['user']])
    dial=p['ip'] if p.get('options',{}).get('center_proxy') else cfg['bind']
    conn=inv.DirectHTTPS(cfg['domain'],cfg['port'],dial_host=dial,timeout=90)
    try:
        conn.request('GET','/v1/'+token+'/direct',headers={'Host':cfg['domain']+':'+str(cfg['port'])})
        resp=conn.getresponse()
        raw=resp.read(online.MAX_BODY+1)
        require(resp.status==200 and len(raw)<=online.MAX_BODY and json.loads(raw)==online.render(cfg,token,nodes_,'direct'),
                '原订阅链接实际返回不符。')
    except (OSError,http.client.HTTPException,ValueError):
        raise cluster.ClusterError('原订阅 HTTPS 验证失败。') from None
    finally:
        conn.close()


def execute(p,cfg,worker,name,region,tags,reviewed):
    with center.locked():
        require(center.load()==cfg,'确认期间中心配置变化。')
        fresh=preflight(p,cfg,worker,name,region,tags)
        for key in ('binding','certs','old_reload','new','center_state'):
            require(fresh[key]==reviewed[key],'确认期间部署基线变化。')
        require(fresh['registration']['digest']==reviewed['registration']['digest'],'确认期间主从配置变化。')
        # Root-private recovery evidence contains old center credentials.
        folder=reg.ROOT/fresh['registration']['master'][0]
        cert.private_dir(reg.ROOT)
        cert.private_dir(folder)
        backup=folder/('transition-'+secrets.token_hex(12)+'.json')
        boot.save_to(backup,{'center_config':cfg,'center_state':fresh['center_state'],'reload':fresh['old_reload'],
                             'new_config':fresh['new'],'certs':fresh['certs'],
                             'master_digest':daily.stable(fresh['registration']['master']),
                             'worker_digest':daily.stable(fresh['registration']['worker'])},initial=True)
        state={'schema':1,'phase':'pending','master':fresh['registration']['master'][0],
               'worker':fresh['registration']['worker'][0],'plan_hash':fresh['registration']['digest'],
               'name':name,'region':region,'tags':sorted(tags),'binding':fresh['binding'],'panels_hash':boot.digest(fresh['new']['panels']),
               'recovery':str(backup)}
        boot.save_to(STATE,state,initial=True)
        try:
            cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
            require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),'旧重载任务正在执行。')
            center.call('disable','--now',center.RENEW+'.timer')
            cs=fresh['center_state']
            cs['phase']='pending'
            center.save_state(cs)
            center.stop_service()
            reg.execute(fresh['master'],worker,name,tags,fresh['registration'],transition=True)
            new=fresh['new']
            evidence=boot.private_json(backup)
            verify_registered(p,state,evidence)
            center.save_config(new)
            state['phase']='verifying'
            boot.save_to(STATE,state)
            reload.verify(state['binding'])
            new_reload=dict(fresh['old_reload'],plan=state['binding'],loaded=fresh['certs'])
            reload.save(new_reload)
            center.activate(new,cs)
            check_initial_https(p,new,online.capture(new))
            state['phase']='ready'
            boot.save_to(STATE,state)
            cert.ok(['systemctl','enable','--now',reload.NAME+'.timer'])
            require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','主机重载定时器未恢复。')
        except BaseException:
            state['phase']='failed'
            # Never restore databases or repeat registration automatically.
            with contextlib.suppress(Exception):
                boot.save_to(STATE,state)
            with contextlib.suppress(Exception):
                cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
            with contextlib.suppress(Exception):
                center.call('disable','--now',center.RENEW+'.timer')
            with contextlib.suppress(Exception):
                center.stop_service()
                cs=center.state_for(center.load())
                cs['phase']='pending'
                center.save_state(cs)
            print('[中止] 主从迁移未完整确认；保留原配置备份与注册记录，禁止自动重试。')
            raise
    print('[成功] 首次主从登记、旧订阅链接、主机证书重载已完成本机验证。')
    print('从机入站仍禁用且无用户，真实公网及集中授权仍需验收。')
    return True


def verify_registered(p,s,evidence):
    # A verified registration journal is mandatory; even an apparently
    # matching topology cannot prove an unknown node creation succeeded.
    journal=boot.private_json(reg.ROOT/s['master']/'last-registration.json')
    require(journal.get('phase')=='verified' and journal.get('master')==s['master']
            and journal.get('worker')==s['worker'] and journal.get('plan_hash')==s['plan_hash']
            and journal.get('name')==s['name'] and sorted(journal.get('tags',[]))==s['tags'],
            '注册记录未完整确认，禁止恢复。')
    new=online.validate(evidence['new_config'])
    old=online.validate(evidence['center_config'])
    require(new['accounts']==old['accounts'] and new['panels'][0]==old['panels'][0]
            and all(new[k]==old[k] for k in ('domain','port','bind','schema'))
            and boot.digest(new['panels'])==s['panels_hash'],'恢复配置或原订阅能力不同。')
    c=online.capture(new)
    require(len(c['peers'])==1 and c['peers'][0]['node']==journal['node_id']
            and sorted(c['peers'][0]['tags'])==s['tags'],'实际登记与原注册记录不同。')
    a=c['master']
    local=(a[0],{i:r for i,r in a[1].items() if r.get('nodeId') in (None,0)},a[2])
    require(daily.stable(local)==evidence['master_digest']
            and daily.stable(c['peers'][0]['worker'])==evidence['worker_digest'],
            '注册后已有用户或实际从机配置变化；不自动恢复。')
    require(local_binding(p,c)==s['binding'] and reload.snapshots(s['binding']['domains'])==evidence['certs'],
            '证书或静态绑定基线变化。')
    account_check(new,c)
    return new,c


def recovery_evidence(p,s):
    folder=reg.ROOT/s['master']
    path=pathlib.Path(s['recovery'])
    require(path.parent==folder and re.fullmatch(r'transition-[0-9a-f]{24}\.json',path.name),
            '迁移恢复文件路径异常。')
    evidence=boot.private_json(path)
    require({'new_config','certs','master_digest','worker_digest'}<=set(evidence),
            '旧迁移记录缺少充分恢复证据。')
    new,c=verify_registered(p,s,evidence)
    require(center.load() in (evidence['center_config'],new),'磁盘中心配置已发生其他变化。')
    old=evidence['reload']
    current=boot.private_json(reload.STATE)
    intended=dict(old,plan=s['binding'],loaded=evidence['certs'])
    require(current in (old,intended) and old.get('phase')=='armed' and old.get('pending') is None
            and old.get('script')==str(reload.SCRIPT),'重载记录与迁移证据不同。')
    for k,v in reload.unit_contents(reload.SCRIPT).items():
        managed.unit_exact(reload.UNITDIR/k,v)
    center.ensure_units(center.folder_for(new,center.state_for(new)))
    native_private()
    return evidence,new,intended


def recover():
    if present():
        s=boot.private_json(STATE)
        if s.get('phase') in ('fleet-pending','fleet-failed','verifying') and 'fleet_evidence' in s:
            from managed_fleet import recover as fleet_recover
            return fleet_recover()
    # Resume only service/config finalization, never re-send nodes/add.
    with center.locked(), drafts.lock():
        p=local_plan()
        s=read_state(phases=('pending','verifying','failed'))
        evidence,new,intended=recovery_evidence(p,s)
        print('[通过] 已确认原注册成功、现有用户及从机未改变、证书和旧订阅能力一致。')
        if input('仅恢复订阅中心和重载任务（不重复注册）？[YES]：').strip()!='YES':
            return False
        evidence,new,intended=recovery_evidence(p,s)
        try:
            cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
            require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
                    '旧重载任务正在执行。')
            center.call('disable','--now',center.RENEW+'.timer')
            cs=center.state_for(new)
            cs['phase']='pending'
            center.save_state(cs)
            center.stop_service()
            center.save_config(new)
            s['phase']='verifying'
            boot.save_to(STATE,s)
            reload.verify(s['binding'])
            reload.save(intended)
            center.activate(new,cs)
            check_initial_https(p,new,online.capture(new))
            s['phase']='ready'
            boot.save_to(STATE,s)
            cert.ok(['systemctl','enable','--now',reload.NAME+'.timer'])
            require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','重载定时器未恢复。')
        except BaseException:
            s['phase']='failed'
            with contextlib.suppress(Exception):
                boot.save_to(STATE,s)
            with contextlib.suppress(Exception):
                cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
            with contextlib.suppress(Exception):
                center.call('disable','--now',center.RENEW+'.timer')
            with contextlib.suppress(Exception):
                center.stop_service()
                cs=center.state_for(center.load())
                cs['phase']='pending'
                center.save_state(cs)
            raise
    print('[成功] 已恢复原订阅链接和重载任务；未执行任何注册或代理授权写入。')
    return True


def join():
    cert.root_required()
    require(not present(),'已有迁移记录，请先运行 cluster-join-status。')
    p=local_plan()
    cfg=center.load()
    native_private()
    master=online.api_for(cfg['panels'][0])
    worker=registry.select_api('新从面板')
    if worker is None:
        return
    name=input('从节点名称：').strip()
    region=input('从节点地区代码：').strip().upper()
    nodes.connection(worker,name)
    require(re.fullmatch(registry.REGION,region),'地区代码无效。')
    print('将向主机发送从面板凭据用于不保存的连接探测；仅隔离测试机。')
    if input('确认从机由本工具准备且允许本机访问，并执行探测？[YES]：').strip()!='YES':
        return
    nodes.health_probe(nodes.probe(master,'nodes/test',worker,name))
    direct=nodes.options(worker.get('inbounds/options'),direct=True)
    tags=nodes.compare_options(direct,nodes.options(nodes.probe(master,'nodes/inbounds',worker,name),direct=False))
    for i,tag in enumerate(tags,1):
        print(str(i)+' | '+direct[tag][0]+' | '+str(direct[tag][1]))
    selected=nodes.selection(input('精确同步入站编号（英文逗号分隔）：'),tags)
    reviewed=preflight(p,cfg,worker,name,region,selected)
    print('[通过] 只读检查：主机现有账号及订阅、证书重载、从机空白入站、同步范围一致。')
    print('将暂停独立订阅中心及主机重载任务，注册并回读，然后保留原订阅能力恢复中心及重载。')
    print('不启用从机入站，不增加账号授权；不自动恢复失败的未知写入。')
    if input('确认首次接入并迁移现有主机服务？[YES]：').strip()=='YES':
        return execute(p,cfg,worker,name,region,selected,reviewed)


def activation_plan(c,ids):
    require(1<=len(c['peers'])<=7 and isinstance(ids,list) and ids==sorted(set(ids)) and bool(ids),
            '必须精确选择已核验的从机入站。')
    mappings={mi:(peer,wi) for peer in c['peers'] for wi,mi in peer['mapping'].items()}
    require(set(ids)<=set(mappings),'只能启用当前选定的从机入站。')
    pairs=[]
    for mi in ids:
        peer,wi=mappings[mi]
        for row in (c['master'][1][mi],peer['worker'][1][wi]):
            require(row.get('enable') is False and row.get('excludeFromSub') is True
                    and not cluster.embedded(row),'只允许禁用、未发布、无用户的入站。')
        pairs.append((wi,mi))
    return pairs


def changed_snapshot(s,ident,**fields):
    result=(s[0],dict(s[1]),s[2])
    result[1][ident]=dict(result[1][ident],**fields)
    return result


def await_projection(master,worker,expected_master,expected_worker,*,lab=False,attempts=60,other_peers=None):
    # A bounded read-only wait for the exact expected snapshots; no write retries.
    for i in range(attempts):
        try:
            c=cluster.capture(master,worker,lab=lab)
            actual={p['worker'][0]:daily.stable(p['worker']) for p in c['peers']}
            expected=dict(other_peers or {},**{expected_worker[0]:daily.stable(expected_worker)})
            if daily.stable(c['master'])==daily.stable(expected_master) and actual==expected:
                return c
        except (cluster.ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
            pass
        if i+1<attempts:
            time.sleep(1)
    if lab:
        # Only synthetic isolated fixtures; never emit raw settings or secrets.
        try:
            a=reg.snap(master,remote=True)
            b=next(reg.snap(w) for w in cluster.worker_apis(worker) if registry.identity(w)==expected_worker[0])
            for role,got,want in (('master',a,expected_master),('worker',b,expected_worker)):
                print('LAB '+role+' snapshot stable='+str(daily.stable(got)==daily.stable(want)),flush=True)
                for i in sorted(set(got[1])&set(want[1])):
                    if daily.stable((got[0],{i:got[1][i]},{}))!=daily.stable((want[0],{i:want[1][i]},{})):
                        fields=[k for k in ('enable','excludeFromSub','remark','tag','shareAddrStrategy','shareAddr','settings','streamSettings','sniffing','preserveClientTraffic') if got[1][i].get(k)!=want[1][i].get(k)]
                        print('LAB '+role+' inbound drift fields='+','.join(fields),flush=True)
        except Exception:
            print('LAB snapshot diagnostic unavailable',flush=True)
    raise cluster.ClusterError('从机启用/发布的主从配置回读未确认；禁止自动重试。')


def enable_one(master,worker,before,wi,mi,*,lab=False,attempts=60):
    from deploy_wizard import publication_body
    require(activation_plan(before,[mi])==[(wi,mi)],'启用目标与映射不同。')
    peer=next(p for p in before['peers'] if p['mapping'].get(wi)==mi)
    a,b=before['master'],peer['worker']
    others={p['worker'][0]:daily.stable(p['worker']) for p in before['peers'] if p is not peer}
    # v3.12.0's adoptedWireInbound explicitly keeps ExcludeFromSub master-authored.
    # The master's remote update pushes both flags and the reviewed full row.
    daily.decode(daily.response(master,'POST','inbounds/setEnable/'+str(mi),{'enable':True}))
    after=await_projection(master,worker,changed_snapshot(a,mi,enable=True),
                           changed_snapshot(b,wi,enable=True),lab=lab,attempts=attempts,other_peers=others)
    row=after['master'][1][mi]
    target=next(p for p in after['peers'] if p['worker'][0]==b[0])
    require(row.get('nodeId')==target['node'] and not cluster.embedded(row),
            '远程入站映射或用户范围变化。')
    daily.decode(daily.response(master,'POST','inbounds/update/'+str(mi),publication_body(row)))
    return await_projection(master,worker,changed_snapshot(after['master'],mi,excludeFromSub=False),
                            changed_snapshot(target['worker'],wi,excludeFromSub=False),
                            lab=lab,attempts=attempts,other_peers=others)


def activate_worker():
    master,worker=connected()
    user_guard(master,worker)
    before=cluster.capture(master,worker)
    available={}
    for peer in before['peers']:
        for wi,mi in sorted(peer['mapping'].items()):
            a,b=before['master'][1][mi],peer['worker'][1][wi]
            if all(r.get('enable') is False and r.get('excludeFromSub') is True and not cluster.embedded(r)
                   for r in (a,b)):
                available[mi]=wi
                print(str(mi)+' | 从节点 '+str(peer['node'])+' | '+a['protocol']+' | '+str(a['port']))
    require(bool(available),'没有可启用的空白受管从机入站。')
    ids=boot.pick(input('精确选择需启用和发布的主面板入站 ID：').strip(),available)
    pairs=activation_plan(before,ids)
    print('仅启用并发布所选空白入站，不创建用户、不修改任何现有账号权限。')
    print('下一步使用主从集中用户管理精确授权；未授权用户不会获得新节点。')
    if input('确认执行？[YES]：').strip()!='YES':
        return False
    with drafts.lock():
        user_guard(master,worker)
        fresh=cluster.capture(master,worker)
        require(cluster.baseline(fresh)==cluster.baseline(before),'确认期间配置变化。')
        folder=cluster.ROOT/before['master'][0]
        cert.private_dir(cluster.ROOT)
        cert.private_dir(folder)
        journal=folder/'last-operation.json'
        for path in (journal,folder/'sync-control.json',reg.ROOT/before['master'][0]/'last-registration.json'):
            daily.assert_available(path)
        for s in [before['master']]+[p['worker'] for p in before['peers']]:
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        backups=[str(daily.backup_file(daily.UserAPI(a).backup(),folder)) for a in [master,*cluster.worker_apis(worker)]]
        fresh=cluster.capture(master,worker)
        require(cluster.baseline(fresh)==cluster.baseline(before),'备份期间配置变化。')
        state={'phase':'pending','operation':'activate-empty-worker','master':before['master'][0],
               'workers':[p['worker'][0] for p in before['peers']],'ids':ids,'backups':backups,'plan_hash':cluster.baseline(before),
               'confirmed':[]}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        for wi,mi in pairs:
            fresh=enable_one(master,worker,fresh,wi,mi)
            state['confirmed'].append(mi)
            boot.save_to(journal,state)
        cfg=center.load()
        c=online.capture(cfg)
        require(cluster.baseline(c)==cluster.baseline(fresh),'中心实际拓扑与启用结果不同。')
        state['phase']='verified'
        boot.save_to(journal,state)
    print('[成功] 所选空白入站已启用并回读；账号授权未变化，实际协议连接仍需验收。')
    return True


def status():
    cert.root_required()
    if not present():
        print('尚无本机主从迁移记录。')
        return
    s=read_state(phases=('pending','verifying','ready','failed','fleet-pending','fleet-failed','fleet-paused','endpoint-prepared','upgrade-pending','upgrade-failed'))
    print('主从迁移状态：'+s['phase'])
    if s['phase']=='ready':
        topology()
        print('[通过] 实际主从拓扑与证书绑定匹配；从机 '+str(len(fleet_scopes(s)))+'/7 台。')
    else:
        print('[提示] 不自动重试；请核对私有迁移备份、节点注册记录和服务状态。')
