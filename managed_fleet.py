"""Coordinated lifecycle of the tool-managed master and up to seven workers.

Never adopts unrelated local OS state, never replays an uncertain API write.
The transition record is the commit gate for user writes and certificate reload.
All panel and subscription credentials remain root-only.
"""
import contextlib
import os
import pathlib
import re
import secrets
import time

import bootstrap_client as boot
import certificate as cert
import cert_reload as reload
import cluster_transition as transition
import cluster_users as cluster
import daily_users as daily
import existing_inventory as inv
import inbound_drafts as drafts
import managed_panel as managed
import node_planning as nodes
import public_entry as public
import node_registration as reg
import online_subscription as online
import server_registry as registry
import subscription_center as center

require=transition.require


def snapshot_map(c):
    return {p['worker'][0]:{'node':p['node'],'tags':sorted(p['tags']),
                           'mapping':{str(k):v for k,v in p['mapping'].items()},
                           'digest':daily.stable(p['worker']),'address':p['node_address']} for p in c['peers']}


def account_bindings(cfg,c):
    for email,entry in cfg['accounts'].items():
        # A deleted/expired/disabled account must not acquire another identity.
        if email in c['au']:
            require(online.account_binding(c['master'][0],c['au'][email]['client'])==entry['binding'],
                    '旧订阅能力与账号身份不符。')
            try:
                online.authorized_nodes(cfg,c,email,entry)
            except online.Denied:
                pass


def visible_nodes(cfg,c):
    result={}
    for email,entry in cfg['accounts'].items():
        try:
            rows,_=online.authorized_nodes(cfg,c,email,entry)
            result[email]=rows
        except online.Denied:
            result[email]=None
    return result


def visible_digest(cfg,c,*,ignore_group=False):
    result={}
    for email,rows in visible_nodes(cfg,c).items():
        if rows is None:
            result[email]=None
        elif ignore_group:
            result[email]=boot.digest(sorted(boot.digest({k:v for k,v in x[1].items() if k!='name'}) for x in rows))
        else:
            result[email]=boot.digest(rows)
    return result


def ready():
    p=transition.local_plan()
    s,cfg,c=transition.topology()
    master=online.api_for(cfg['panels'][0])
    apis=[online.api_for(x) for x in cfg['panels'][1:]]
    # Fixed installed service paths must already belong to this release.
    # No implicit switch of older pinned service programs.
    transition.user_guard(master,apis)
    old_reload=transition.reload_ready()
    cs=center.state_for(cfg)
    require(center.cert_digest(center.folder_for(cfg,cs),cfg['domain'])==cs['cert_digest'],
            '订阅证书待重载，请先完成证书检查。')
    center.tls_probe(cfg)
    account_bindings(cfg,c)
    require(transition.local_binding(p,c)==s['binding'],'本机入站基线变化。')
    check_journals(c)
    return p,s,cfg,c,master,apis,old_reload,cs


def check_journals(c):
    guid=c['master'][0]
    for path in (reg.ROOT/guid/'last-registration.json',cluster.ROOT/guid/'last-operation.json',
                 cluster.ROOT/guid/'sync-control.json'):
        daily.assert_available(path)
    for snap in [c['master']]+[p['worker'] for p in c['peers']]:
        daily.assert_available(daily.ROOT/snap[0]/'last-operation.json')


def select_peer(c):
    for p in c['peers']:
        print(str(p['node'])+' | '+p['node_address']+' | '+str(len(p['tags']))+' 条受管入站')
    i=boot.bounded_int(input('目标从节点 ID：').strip(),1,2147483647)
    match=[p for p in c['peers'] if p['node']==i]
    require(len(match)==1,'从节点未核验。')
    return match[0]


def find_api(apis,guid):
    matches=[a for a in apis if registry.identity(a)==guid]
    require(len(matches)==1,'从机身份不唯一。')
    return matches[0]


def add_plan(cfg,c,master,worker,name,region,tags,*,existing=False):
    require(len(cfg['panels'])<8,'最多一主七从。')
    plan=reg.prepare(master,worker,tags,existing=c,migrate_custom=True)
    if not existing:
        transition.check_empty_worker(plan)
    else:
        # Nonempty imports must be fully selected, no silent split/merge.
        require(set(plan['imported'])==set(plan['worker'][2]),'已有从机用户并非全部处于明确同步范围。')
        require(all(reg.share_strategy(r)[0]=='custom' for r in plan['worker'][1].values()
                    if r['tag'] in tags),'已有从机迁移要求自定义分享域名，禁止隐式更改客户端地址。')
        require(not set(plan['imported'])&set(cfg['accounts']),
                '导入账号与已签发或失效的订阅账号标识冲突；先显式吊销旧能力。')
    entry=transition.worker_panel(worker,region,plan['worker'][0])
    new=online.validate(dict(cfg,panels=cfg['panels']+[entry]))
    return plan,new


def verify_addition(before,after,plan,tags):
    verify_retained(before,after,allow_master_extra=True)
    target=plan['worker'][0]
    matches=[x for x in after['peers'] if x['worker'][0]==target]
    require(len(matches)==1 and daily.stable(matches[0]['worker'])==daily.stable(plan['worker'])
            and sorted(matches[0]['tags'])==tags,'新从机读回变化。')
    require(set(after['master'][2])-set(before['master'][2])==set(plan['imported']),'导入用户集合不同。')
    require(set(after['master'][1])-set(before['master'][1])==set(matches[0]['mapping'].values()),
            '新增远程入站范围不同。')
    for email,record in plan['imported'].items():
        user=after['au'][email]
        require(boot.client_digest(user['client'])==record['hash']
                and daily.links(user)==sorted(matches[0]['mapping'][i] for i in record['ids']),
                '导入账号认证、策略或授权变化。')
    return True


def verify_retained(before,after,*,changed_guid=None,allow_master_extra=False):
    a,b=before['master'],after['master']
    require(a[0]==b[0] and set(a[1])<=set(b[1]) and set(a[2])<=set(b[2]),
            '已有主机入站或用户丢失。')
    if not allow_master_extra:
        require(set(a[1])==set(b[1]) and set(a[2])==set(b[2]),'出现计划外用户或入站。')
    require(daily.stable((b[0],{i:b[1][i] for i in a[1]},{n:b[2][n] for n in a[2]}))==daily.stable(a),
            '已有主机配置或认证变化。')
    old,new=snapshot_map(before),snapshot_map(after)
    require(all(g in new and new[g]==x for g,x in old.items() if g!=changed_guid),
            '其他从机配置、端点或映射变化。')


def registration_guard(master,worker,name,tags,plan):
    s=transition.read_state(phases=('fleet-pending',))
    evidence=read_evidence(s)
    require(evidence['operation']=='add' and evidence['registration_digest']==plan['digest']
            and evidence['name']==name and evidence['tags']==sorted(tags)
            and registry.identity(master)==s['master']
            and registry.identity(worker)==evidence['target'],'扩容注册请求与确认记录不同。')
    old=evidence['old_config']
    require(center.load()==old and boot.digest(old['panels'])==s['panels_hash']
            and transition.same_api(master,online.api_for(old['panels'][0]))
            and transition.same_api(worker,online.api_for(evidence['new_config']['panels'][-1])),
            '扩容连接或配置变化。')
    require(plan['existing_nodes']==sorted(x['node'] for x in evidence['before_peers'].values()),
            '现有节点范围不一致。')
    stopped()


def stopped():
    require(not center.is_active() and not center.is_active(center.RENEW+'.timer')
            and cert.call(['systemctl','is-active',reload.NAME+'.timer'])[1]=='inactive'
            and cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
            '订阅或证书重载服务尚未停止。')


def read_evidence(s):
    path=pathlib.Path(s['fleet_evidence'])
    require(path.parent==reg.ROOT/s['master'] and re.fullmatch(r'fleet-[0-9a-f]{24}\.json',path.name),
            '受管变更记录路径异常。')
    e=boot.private_json(path)
    require(e.get('schema')==1 and boot.digest(e)==s['fleet_evidence_hash'],'受管变更记录摘要变化。')
    return e


def pause_services(cs):
    cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
    require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
            '证书重载任务正在运行。')
    center.call('disable','--now',center.RENEW+'.timer')
    cs['phase']='pending'
    center.save_state(cs)
    center.stop_service()
    stopped()


def finish(p,s,e,after):
    new=online.validate(e['new_config'])
    require(new['accounts']==e['old_config']['accounts'] and all(new[k]==e['old_config'][k] for k in ('schema','domain','port','bind'))
            and new['panels'][0]==e['old_config']['panels'][0],
            '受管变更不得修改已有订阅能力、入口或主机身份。')
    require(boot.private_json(reload.STATE)==e['old_reload'],'重载状态已变化。')
    account_bindings(new,after)
    # Every prior online capability must retain its exact authorized nodes
    # unless a region regroup was explicitly chosen.
    now=visible_digest(new,after,ignore_group=e['operation']=='endpoint')
    if e['operation']=='migrate-access':
        verify_access(after,e['access'])
        require(set(now)==set(e['visible']) and all(now[k]==v for k,v in e['visible'].items() if k not in e['access']),
                '未迁移账号订阅发生变化。')
    else:
        require(e['visible']==now,'原账号可用状态、授权或代理数据面变化。')
    require(transition.local_binding(p,after)==s['binding']
            and reload.snapshots(s['binding']['domains'])==e['old_reload']['loaded'],'主机证书或本地入站变化。')
    scopes={x['worker'][0]:sorted(x['tags']) for x in after['peers']}
    require(scopes==e['new_scopes'],'实际同步范围与计划不符。')
    center.save_config(new)
    s['fleet']=scopes
    s['panels_hash']=boot.digest(new['panels'])
    s['phase']='verifying'
    boot.save_to(transition.STATE,s)
    reload.verify(s['binding'])
    center.activate(new,center.state_for(new))
    if p.get('options',{}).get('center_proxy'):
        transition.public.center_proxy_runtime(p)
    # Existing link files are not regenerated; real HTTPS checked when
    # the initial account remains entitled. Inactive accounts stay denied.
    if now.get(p['user']) is not None:
        transition.check_initial_https(p,new,after)
    s['phase']='ready'
    boot.save_to(transition.STATE,s)
    cert.ok(['systemctl','enable','--now',reload.NAME+'.timer'])
    require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','主机重载定时器未恢复。')


def fail(s):
    s['phase']='fleet-failed'
    with contextlib.suppress(Exception):
        boot.save_to(transition.STATE,s)
    with contextlib.suppress(Exception):
        cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
    with contextlib.suppress(Exception):
        center.call('disable','--now',center.RENEW+'.timer')
    with contextlib.suppress(Exception):
        center.stop_service()
        cs=center.state_for(center.load())
        cs['phase']='pending'
        center.save_state(cs)
    print('[中止] 保留受管变更记录，禁止重发注册或节点修改请求。')


def readback(cfg,verify,*,attempts=60,apis=None,lab=False):
    for i in range(attempts):
        try:
            c=online.capture(cfg,apis=apis,lab=lab)
            verify(c)
            return c
        except (cluster.ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError,online.CenterError):
            if i+1==attempts:
                raise
            time.sleep(1)


def transact(review,operation,target,new,new_scopes,apply,*,registration=None,extra=None):
    p,s,cfg,before,master,apis,old_reload,cs=review
    with center.locked():
        with drafts.lock():
            current=ready()
            require(current[1]==s and current[2]==cfg and cluster.baseline(current[3])==cluster.baseline(before)
                    and current[6]==old_reload and current[7]==cs,'确认期间受管状态变化。')
            folder=reg.ROOT/s['master']
            cert.private_dir(reg.ROOT)
            cert.private_dir(folder)
            backups=[str(daily.backup_file(daily.UserAPI(a).backup(),folder)) for a in [master,*apis]]
            require(cluster.baseline(online.capture(cfg))==cluster.baseline(before),'备份期间拓扑变化。')
            evidence={'schema':1,'operation':operation,'target':target,'old_config':cfg,'new_config':new,
                      'old_state':s,'old_reload':old_reload,'old_center_state':cs,'backups':backups,
                      'before_master':daily.stable(before['master']),'before_peers':snapshot_map(before),
                      'visible':visible_digest(cfg,before,ignore_group=operation=='endpoint'),'new_scopes':new_scopes}
            if registration:
                evidence.update(registration_digest=registration['digest'],worker_digest=daily.stable(registration['worker']))
            if extra:
                evidence.update(extra)
            path=folder/('fleet-'+secrets.token_hex(12)+'.json')
            boot.save_to(path,evidence,initial=True)
            s=dict(s,phase='fleet-pending',fleet_evidence=str(path),fleet_evidence_hash=boot.digest(evidence))
            s.pop('fleet_proof_hash',None)
            boot.save_to(transition.STATE,s)
        try:
            pause_services(dict(cs))
            check=online.capture(cfg)
            require(daily.stable(check['master'])==evidence['before_master'] and snapshot_map(check)==evidence['before_peers'],
                    '停止服务期间拓扑变化；不发送写入。')
            if operation=='add':
                # Registration owns the draft lock itself.
                after=apply(evidence)
            else:
                with drafts.lock():
                    require(transition.read_state(phases=('fleet-pending',))==s,'变更记录变化。')
                    check=online.capture(cfg)
                    require(daily.stable(check['master'])==evidence['before_master'] and snapshot_map(check)==evidence['before_peers'],
                            '写入锁取得后拓扑变化。')
                    after=apply(evidence)
            # Immutable post-write proof, persisted before any service change.
            proof={'schema':1,'evidence_hash':s['fleet_evidence_hash'],
                   'master':daily.stable(after['master']),'peers':snapshot_map(after)}
            boot.save_to(path.with_suffix('.verified.json'),proof,initial=True)
            s['fleet_proof_hash']=boot.digest(proof)
            boot.save_to(transition.STATE,s)
            with drafts.lock():
                require(transition.read_state(phases=('fleet-pending',))==s,'受管操作记录变化。')
                after=online.capture(new)
                require(daily.stable(after['master'])==proof['master'] and snapshot_map(after)==proof['peers'],
                        '最终提交前拓扑变化。')
                finish(p,s,evidence,after)
        except BaseException:
            fail(s)
            raise
    print('[成功] 受管变更已完成，原订阅 Token 保留。')
    return True


def add_worker():
    review=ready()
    p,s,cfg,before,master,apis,_,_=review
    require(len(apis)<7,'已达到七台从机上限。')
    worker=registry.select_api('新从面板')
    if worker is None:
        return
    name=input('从节点名称：').strip()
    region=input('地区代码：').strip().upper()
    nodes.connection(worker,name)
    existing=input('接入已有独立测试面板（包含现有用户）？[YES/默认否]：').strip()=='YES'
    print('仅受控测试面板，需确认从机未被其他主机管理；将探测其 TLS/API。')
    if input('确认执行无保存探测？[YES]：').strip()!='YES':
        return
    nodes.health_probe(nodes.probe(master,'nodes/test',worker,name))
    direct=nodes.options(worker.get('inbounds/options'),direct=True)
    choices=nodes.compare_options(direct,nodes.options(nodes.probe(master,'nodes/inbounds',worker,name),direct=False))
    for i,t in enumerate(choices,1):
        print(str(i)+' | '+direct[t][0]+' | '+str(direct[t][1]))
    tags=sorted(nodes.selection(input('同步入站编号（逗号分隔）：'),choices))
    plan,new=add_plan(cfg,before,master,worker,name,region,tags,existing=existing)
    target=plan['worker'][0]
    scopes=dict(transition.fleet_scopes(s),**{target:tags})
    print('新增从机；现有 '+str(len(apis))+' 台从机与账号授权保持不变。将导入 '+str(len(plan['imported']))+' 个非冲突账号，不自动签发订阅。')
    if input('确认备份并接入？[YES]：').strip()!='YES':
        return
    def apply(e):
        reg.execute(master,worker,name,tags,plan,existing_apis=apis,transition='fleet')
        return readback(new,lambda after:verify_addition(before,after,plan,tags))
    return transact(review,'add',target,new,scopes,apply,registration=plan,extra={'name':name,'tags':tags})


def idle(row):
    return (row.get('enable') is False and row.get('excludeFromSub') is True
            and not cluster.embedded(row) and inv.integer(row.get('up'))==0 and inv.integer(row.get('down'))==0)


def scope_plan(c,peer,tags):
    require(isinstance(tags,list) and tags==sorted(set(tags)) and bool(tags)
            and tags!=sorted(peer['tags']),'范围必须明确、非空且有变化。')
    require(set(peer['tags'])<set(tags),'v3.12.0 缩减 selected 会保留旧中央投影；禁止直接缩减。请先解除授权、停用并取消发布。')
    rows={r['tag']:(i,r) for i,r in peer['worker'][1].items()}
    require(set(tags)<=set(rows),'同步 tag 不存在。')
    for tag in set(tags)^set(peer['tags']):
        wi,r=rows[tag]
        require(idle(r),'仅允许调整停用、未发布、无用户且无流量的入站。')
        if wi in peer['mapping']:
            require(idle(c['master'][1][peer['mapping'][wi]]),'主机投影仍在使用。')
        else:
            require(reg.share_strategy(r)[0] in ('node','custom'),'不支持的分享地址。')
    return {rows[t][0]:t for t in tags}


def verify_scope(before,after,peer,tags):
    guid=peer['worker'][0]
    old,new=snapshot_map(before),snapshot_map(after)
    require(set(old)==set(new) and all(old[g]==new[g] for g in old if g!=guid),'其他节点变化。')
    q=next(x for x in after['peers'] if x['worker'][0]==guid)
    require(q['node']==peer['node'] and q['node_address']==peer['node_address']
            and daily.stable(q['worker'])==daily.stable(peer['worker']) and sorted(q['tags'])==tags,
            '同步范围调整改变了实际从机配置。')
    retained=set(peer['mapping'])&set(q['mapping'])
    require(all(peer['mapping'][i]==q['mapping'][i] for i in retained),'保留的入站 ID 变化。')
    a,b=before['master'],after['master']
    removed=set(peer['mapping'].values())-set(q['mapping'].values())
    added=set(q['mapping'].values())-set(peer['mapping'].values())
    require(set(b[1])==(set(a[1])-removed)|added and
            daily.stable((a[0],{i:r for i,r in a[1].items() if i not in removed},a[2]))==
            daily.stable((b[0],{i:r for i,r in b[1].items() if i not in added},b[2])),
            '现有入站、用户或权限变化。')
    require(all(idle(b[1][i]) for i in added),'新增投影不是空闲禁用状态。')


def endpoint_plan(cfg,peer,new_api,region):
    guid=peer['worker'][0]
    require(registry.identity(new_api)==guid and daily.stable(reg.snap(new_api))==daily.stable(peer['worker']),
            '新端点不是原实例或实际配置已变化。')
    require(all(reg.share_strategy(peer['worker'][1][i])[0]=='custom' for i in peer['mapping']),
            '管理端点变更仅允许独立 custom 数据面域名，避免意外改变客户端地址。')
    entry=transition.worker_panel(new_api,region,guid)
    return online.validate(dict(cfg,panels=[entry if x['guid']==guid else x for x in cfg['panels']]))


def scope_mutation(master,apis,before,peer,tags,body,cfg,*,lab=False,attempts=60,clients=None):
    selected=scope_plan(before,peer,tags)
    require(body.get('inboundSyncMode')=='selected' and sorted(body['inboundTags'])==tags,
            '写入范围不同于确认计划。')
    api=find_api(apis,peer['worker'][0])
    daily.decode(daily.response(master,'POST','nodes/update/'+str(peer['node']),body))
    for attempt in range(attempts):
        try:
            actual=reg.snap(master,remote=True)
            remote={i:r for i,r in actual[1].items() if r.get('nodeId')==peer['node']}
            mapping=reg.projection_map(remote,selected,peer['worker'][1],peer['node'])
            if set(mapping)==set(selected):
                break
        except (nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
            pass
        if attempt+1==attempts:
            raise cluster.ClusterError('同步范围尚未完整投影；禁止重复写入。')
        time.sleep(1)
    reg.align_custom(master,api,{'worker':peer['worker'],'selected':selected,'migrate_custom':True},peer['node'])
    return readback(cfg,lambda after:verify_scope(before,after,peer,tags),
                    attempts=attempts,apis=clients,lab=lab)


def endpoint_mutation(master,apis,before,peer,body,cfg,*,lab=False,attempts=60,clients=None):
    guid=peer['worker'][0]
    require(body.get('enable') is True and body.get('inboundSyncMode')=='selected'
            and sorted(body['inboundTags'])==sorted(peer['tags']),'节点更新不能改变启用或同步范围。')
    daily.decode(daily.response(master,'POST','nodes/update/'+str(peer['node']),body))
    def verify(after):
        verify_retained(before,after,changed_guid=guid)
        old,new_peers=snapshot_map(before),snapshot_map(after)
        want=dict(old[guid],address=body['address'])
        require(new_peers.get(guid)==want and set(old)==set(new_peers),'节点身份、映射或数据面变化。')
        r=next(x for x in inv.rows(master.get('nodes/list')) if x['id']==peer['node'])
        require(r['name']==body['name'] and r['address']==body['address'] and r['port']==body['port']
                and r['basePath'].rstrip('/')==body['basePath'].rstrip('/'),'管理端点或名称未确认。')
    return readback(cfg,verify,attempts=attempts,apis=clients,lab=lab)


def change_worker(operation):
    review=ready()
    p,s,cfg,before,master,apis,_,_=review
    peer=select_peer(before)
    guid=peer['worker'][0]
    api=find_api(apis,guid)
    row=next(r for r in inv.rows(master.get('nodes/list')) if r['id']==peer['node'])
    require(row.get('outboundTag') in (None,''),'不支持经出站桥接的节点。')
    scopes=dict(transition.fleet_scopes(s))
    new=cfg
    name=row['name']
    tags=sorted(peer['tags'])
    replacement=api
    if operation=='rename':
        name=input('新管理名称：').strip()
        require(not any(x['name']==name for x in inv.rows(master.get('nodes/list'))),'名称相同或重复。')
    elif operation=='endpoint':
        replacement=inv.input_panel('同一从面板的新 HTTPS 端点')
        if replacement is None:
            return
        region=input('新地区代码（原地区可保持）：').strip().upper()
        new=endpoint_plan(cfg,peer,replacement,region)
        require(new!=cfg,'连接配置没有变化。')
        if input('确认向主机执行新端点无保存探测？[YES]：').strip()!='YES':
            return
        nodes.health_probe(nodes.probe(master,'nodes/test',replacement,name))
        direct=nodes.options(replacement.get('inbounds/options'),direct=True)
        nodes.compare_options(direct,nodes.options(nodes.probe(master,'nodes/inbounds',replacement,name),direct=False))
    elif operation=='scope':
        choices=sorted(r['tag'] for r in peer['worker'][1].values())
        for i,t in enumerate(choices,1):
            print(str(i)+' | '+t+(' [已同步]' if t in tags else ''))
        tags=sorted(nodes.selection(input('扩大后的完整同步范围（编号逗号分隔，保留全部原 tag）：'),choices))
        scope_plan(before,peer,tags)
        scopes[guid]=tags
    elif operation=='retire':
        require(len(apis)>1,'最后一台从机暂不自动解除，避免退回旧单机状态。')
        cluster.decommission_plan(before,peer['node'])
        del scopes[guid]
        new=online.validate(dict(cfg,panels=[x for x in cfg['panels'] if x['guid']!=guid]))
    elif operation=='drain':
        # Non-destructive: only an already unassigned inbound can be disabled.
        ids=sorted(peer['mapping'].values())
        for i in ids:
            print(str(i)+' | '+before['master'][1][i]['protocol'])
        ids=boot.pick(input('停用及取消发布的入站 ID：').strip(),{i:i for i in ids})
        for i in ids:
            wi=next(k for k,v in peer['mapping'].items() if v==i)
            for r in (before['master'][1][i],peer['worker'][1][wi]):
                require(not cluster.embedded(r) and r.get('enable') is True and r.get('excludeFromSub') is False,
                        '仅允许停用已解除全部用户授权的入站。')
    else:
        raise cluster.ClusterError('未知生命周期操作。')
    body=nodes.connection(replacement,name,tags)
    body.update(enable=True,remark=row.get('remark',''))
    if operation!='endpoint':
        body.pop('apiToken')
    print('操作：'+{'rename':'重命名','endpoint':'变更管理端点/地区','scope':'扩大空闲同步范围','retire':'不可逆空闲从机退役','drain':'停用及取消发布空闲入站'}[operation])
    print('备份全部受管面板，短暂停止独立订阅；不迁移实际 VPS 的 IP、证书、DNS 或系统服务，不自动改变已有用户权限。')
    expected='DECOMMISSION' if operation=='retire' else 'YES'
    if input('确认执行？[输入 '+expected+']：').strip()!=expected:
        return
    def apply(e):
        if operation=='retire':
            cluster.decommission_mutation(master,apis,before,peer['node'])
            def verify(after):
                a,b=before['master'],after['master']
                expected=(a[0],{i:r for i,r in a[1].items() if i not in peer['mapping'].values()},a[2])
                require(daily.stable(expected)==daily.stable(b),'退役影响其他主机配置。')
                require(snapshot_map(after)=={k:v for k,v in snapshot_map(before).items() if k!=guid},'其他从机变化。')
        elif operation=='drain':
            return drain(master,apis,before,peer,ids)
        else:
            if operation=='scope':
                return scope_mutation(master,apis,before,peer,tags,body,new)
            return endpoint_mutation(master,apis,before,peer,body,new)
        return readback(new,verify)
    return transact(review,operation,guid,new,scopes,apply,extra={'name':name,'tags':tags})


def drain(master,apis,before,peer,ids,*,lab=False):
    c=before
    from deploy_wizard import publication_body
    for mi in ids:
        q=next(p for p in c['peers'] if p['worker'][0]==peer['worker'][0])
        wi=next(k for k,v in q['mapping'].items() if v==mi)
        a,b=c['master'],q['worker']
        for r in (a[1][mi],b[1][wi]):
            require(r.get('enable') is True and r.get('excludeFromSub') is False and not cluster.embedded(r),
                    '待停用入站已变化。')
        others={x['worker'][0]:daily.stable(x['worker']) for x in c['peers'] if x is not q}
        payload=publication_body(dict(a[1][mi],excludeFromSub=True))
        payload['excludeFromSub']=True
        daily.decode(daily.response(master,'POST','inbounds/update/'+str(mi),payload))
        c=transition.await_projection(master,apis,transition.changed_snapshot(a,mi,excludeFromSub=True),
                                      transition.changed_snapshot(b,wi,excludeFromSub=True),other_peers=others,lab=lab)
        q=next(p for p in c['peers'] if p['worker'][0]==peer['worker'][0])
        daily.decode(daily.response(master,'POST','inbounds/setEnable/'+str(mi),{'enable':False}))
        c=transition.await_projection(master,apis,transition.changed_snapshot(c['master'],mi,enable=False),
                                      transition.changed_snapshot(q['worker'],wi,enable=False),other_peers=others,lab=lab)
    return c


def node_metadata(master):
    fields=('id','guid','name','remark','scheme','address','port','basePath','outboundTag',
            'inboundSyncMode','enable','tlsVerifyMode','allowPrivateAddress')
    return sorted([dict({k:r.get(k) for k in fields},inboundTags=sorted(r.get('inboundTags') or []))
                   for r in inv.rows(master.get('nodes/list'))],key=lambda r:r['id'])


def prepared_snapshot(master,apis,target_api,e):
    # The old target endpoint is allowed to be unreachable. Do not trust a
    # replacement GUID alone: prove the original full physical configuration,
    # all other workers and the unchanged central projection independently.
    require(daily.stable(reg.snap(master,remote=True))==e['before_master'],
            '主面板配置已变化；禁止提交迁移。')
    require(node_metadata(master)==e['node_metadata'],'登记节点配置已变化。')
    expected=e['before_peers']
    observed={}
    for api in [*apis,target_api]:
        snap=reg.snap(api)
        guid=snap[0]
        require(guid in expected and guid not in observed and daily.stable(snap)==expected[guid]['digest'],
                '新端点或其他从机的实例/配置与迁移证据不同。')
        observed[guid]=snap
    require(set(observed)==set(expected) and registry.identity(target_api)==e['target'],
            '全部从机身份未核验或新端点不是原实例。')
    # Revalidate real client links and the exact selected projections even
    # though the old endpoint is no longer directly reachable.
    a=reg.snap(master,remote=True)
    au=reg.validated_users(master,a)
    peers=[]
    for guid,x in expected.items():
        b=observed[guid]
        mapping={int(k):v for k,v in x['mapping'].items()}
        bu=reg.validated_users(target_api if guid==e['target'] else find_api(apis,guid),b,allow_unattached=True)
        require(cluster.mapping_for(a,b,x['node'],x['tags'])==mapping,'迁移前入站映射变化。')
        cluster.validate_peer(a,b,au,bu,mapping)
        peers.append({'worker':b,'bu':bu,'mapping':mapping,'node':x['node'],
                      'tags':x['tags'],'node_address':x['address']})
    peers.sort(key=lambda p:p['node'])
    c=dict(peers[0],master=a,au=au,peers=peers)
    require(daily.stable(a)==e['before_master'] and snapshot_map(c)==expected
            and node_metadata(master)==e['node_metadata'],'迁移核验期间配置变化。')
    return c


def endpoint_prepare():
    review=ready()
    p,s,cfg,c,master,apis,old_reload,cs=review
    peer=select_peer(c)
    guid=peer['worker'][0]
    require(all(reg.share_strategy(peer['worker'][1][i])[0]=='custom' for i in peer['mapping']),
            '只支持数据面独立 custom 域名不变的管理端点迁移。')
    metadata=node_metadata(master)
    print('第一阶段保存全部面板配置并暂停集中写入/在线订阅；原管理地址可在之后失效。')
    print('请自行完成新公网地址、DNS、HTTPS 证书及从机系统入口配置；本操作不修改这些系统设置。')
    print('保留旧代理分享域名及用户认证；仅在新端点核验同一实例和完整配置后提交。')
    if input('确认进入地址迁移维护？[YES]：').strip()!='YES':
        return False
    with center.locked(),drafts.lock():
        fresh=ready()
        require(fresh[1:3]==review[1:3] and cluster.baseline(fresh[3])==cluster.baseline(c)
                and fresh[6:]==review[6:] and node_metadata(master)==metadata,
                '确认期间受管状态变化。')
        folder=reg.ROOT/s['master']
        cert.private_dir(reg.ROOT)
        cert.private_dir(folder)
        backups=[str(daily.backup_file(daily.UserAPI(a).backup(),folder)) for a in [master,*apis]]
        require(cluster.baseline(online.capture(cfg))==cluster.baseline(c)
                and node_metadata(master)==metadata,'备份期间配置变化。')
        e={'schema':1,'operation':'endpoint-prepare','target':guid,'old_config':cfg,'new_config':cfg,
           'old_state':s,'old_reload':old_reload,'old_center_state':cs,'backups':backups,
           'before_master':daily.stable(c['master']),'before_peers':snapshot_map(c),
           'node_metadata':metadata,'visible':visible_digest(cfg,c,ignore_group=True),
           'new_scopes':transition.fleet_scopes(s)}
        path=folder/('fleet-'+secrets.token_hex(12)+'.json')
        boot.save_to(path,e,initial=True)
        s=dict(s,phase='fleet-pending',fleet_evidence=str(path),fleet_evidence_hash=boot.digest(e))
        s.pop('fleet_proof_hash',None)
        boot.save_to(transition.STATE,s)
        try:
            pause_services(dict(cs))
            s['phase']='endpoint-prepared'
            boot.save_to(transition.STATE,s)
        except BaseException:
            fail(s)
            raise
    print('[成功] 已进入迁移维护，未执行面板节点写入。新端点就绪后使用提交命令；也可在旧地址完好时取消。')
    return True


def endpoint_prepared():
    p=transition.local_plan()
    s=transition.read_state(phases=('endpoint-prepared',))
    e=read_evidence(s)
    require(e['operation']=='endpoint-prepare' and center.load()==e['old_config']
            and boot.private_json(reload.STATE)==e['old_reload'],'迁移准备状态变化。')
    stopped()
    return p,s,e


def endpoint_commit(*,cancel=False):
    # No write retry is allowed after leaving endpoint-prepared.
    with center.locked(),drafts.lock():
        p,s,e=endpoint_prepared()
        cfg=e['old_config']
        master=online.api_for(cfg['panels'][0])
        others=[online.api_for(x) for x in cfg['panels'][1:] if x['guid']!=e['target']]
        old_entry=next(x for x in cfg['panels'][1:] if x['guid']==e['target'])
        if cancel:
            old_api=online.api_for(old_entry)
            before=online.capture(cfg)
            require(daily.stable(before['master'])==e['before_master'] and snapshot_map(before)==e['before_peers']
                    and node_metadata(master)==e['node_metadata'],'旧地址或原配置未恢复，不能取消。')
            new=cfg
            replacement=old_api
        else:
            replacement=inv.input_panel('迁移后的同一从面板 HTTPS 地址')
            if replacement is None:
                return False
            region=(input('地区代码（默认 '+old_entry['region']+'）：').strip() or old_entry['region']).upper()
            before=prepared_snapshot(master,others,replacement,e)
            peer=next(x for x in before['peers'] if x['worker'][0]==e['target'])
            new=endpoint_plan(cfg,peer,replacement,region)
            require(new!=cfg,'连接配置没有变化；若原域名及Token未变，可取消维护并核验恢复。')
            row=next(x for x in e['node_metadata'] if x['id']==peer['node'])
            body=nodes.connection(replacement,row['name'],peer['tags'])
            body.update(enable=True,remark=row.get('remark',''))
            nodes.health_probe(nodes.probe(master,'nodes/test',replacement,row['name']))
            direct=nodes.options(replacement.get('inbounds/options'),direct=True)
            nodes.compare_options(direct,nodes.options(nodes.probe(master,'nodes/inbounds',replacement,row['name']),direct=False))
        if input(('确认取消维护并恢复原服务？' if cancel else '确认提交新管理端点？')+'[YES]：').strip()!='YES':
            return False
        if cancel:
            fresh=online.capture(cfg)
            require(daily.stable(fresh['master'])==e['before_master'] and snapshot_map(fresh)==e['before_peers']
                    and node_metadata(master)==e['node_metadata'],'取消前配置变化。')
        else:
            fresh=prepared_snapshot(master,others,replacement,e)
        # A separate immutable confirmation record binds the exact replacement.
        new_e=dict(e,operation='endpoint',new_config=new,preparation_hash=s['fleet_evidence_hash'])
        path=reg.ROOT/s['master']/('fleet-'+secrets.token_hex(12)+'.json')
        boot.save_to(path,new_e,initial=True)
        s=dict(s,phase='fleet-pending',fleet_evidence=str(path),fleet_evidence_hash=boot.digest(new_e))
        s.pop('fleet_proof_hash',None)
        boot.save_to(transition.STATE,s)
        try:
            after=fresh if cancel else endpoint_mutation(master,[*others,replacement],fresh,peer,body,new)
            proof={'schema':1,'evidence_hash':s['fleet_evidence_hash'],
                   'master':daily.stable(after['master']),'peers':snapshot_map(after)}
            boot.save_to(path.with_suffix('.verified.json'),proof,initial=True)
            s['fleet_proof_hash']=boot.digest(proof)
            boot.save_to(transition.STATE,s)
            finish(p,s,new_e,after)
        except BaseException:
            fail(s)
            raise
    print('[成功] 管理端点维护完成；原用户、原订阅能力及代理地址保留。')
    return True


def access_plan(c,source,target,pairs,mode):
    require(mode in ('attach','switch') and source['node']!=target['node']
            and isinstance(pairs,dict) and bool(pairs)
            and len(set(pairs.values()))==len(pairs),'迁移必须选择不同节点及明确的一一映射。')
    require(set(pairs)<=set(source['mapping'].values()) and set(pairs.values())<=set(target['mapping'].values()),
            '迁移入站不属于指定源/目标。')
    a=c['master'][1]
    for old,new in pairs.items():
        require(a[old]['protocol']==a[new]['protocol'] and all(
            a[i].get('enable') is True and a[i].get('excludeFromSub') is False for i in (old,new)),
            '源和目标必须是同协议、已启用且已发布的入站。')
    result={}
    for email,d in sorted(c['au'].items()):
        before=set(daily.links(d))
        source_ids=before&set(pairs)
        if not source_ids:
            continue
        new_ids={pairs[i] for i in source_ids}
        if mode=='switch':
            require(new_ids<=before,'存在用户尚未接通目标；先完成并验证新增授权。')
            after=before-source_ids
        else:
            after=before|new_ids
        if before==after:
            continue
        ids=sorted(after)
        cluster.precheck(c,email,'permissions',{},ids)
        result[email]={'before':sorted(before),'after':ids,'identity':boot.client_digest(d['client']),
                       'client_id':d['client']['id']}
    require(bool(result),'没有需要迁移的账号或全部已处理。')
    return result


def verify_access(c,plan):
    for email,x in plan.items():
        require(email in c['au'],'迁移账号不存在。')
        d=c['au'][email]
        require(daily.links(d)==x['after'] and boot.client_digest(d['client'])==x['identity']
                and d['client']['id']==x['client_id'],'迁移授权、原认证或配额/有效期变化。')
    return True


def migrate_mutation(master,apis,before,plan,*,lab=False,checkpoint=None):
    c=before
    for email,x in sorted(plan.items()):
        d=c['au'][email]
        require(daily.links(d)==x['before'] and boot.client_digest(d['client'])==x['identity']
                and d['client']['id']==x['client_id'],'待迁移账号已变化。')
        cluster.precheck(c,email,'permissions',{},x['after'])
        if checkpoint:
            checkpoint(email,'pending',c)
        c=cluster.mutations(daily.UserAPI(master),c,email,'permissions',{},x['after'],
                lambda o,e,t:cluster.verify_result(master,apis,c,email,o,e,t,lab=lab))
        verify_access(c,{email:x})
        if checkpoint:
            checkpoint(email,'verified',c)
    verify_access(c,plan)
    return c


def migrate_access():
    review=ready()
    p,s,cfg,before,master,apis,_,_=review
    require(len(apis)>=2,'节点迁移至少需要两个已登记从机。')
    print('选择旧源节点：')
    source=select_peer(before)
    print('选择新目标节点：')
    target=select_peer(before)
    require(source['node']!=target['node'],'源目标必须不同。')
    a=before['master'][1]
    available={}
    for i in source['mapping'].values():
        row=a[i]
        candidates=[j for j in target['mapping'].values() if a[j]['protocol']==row['protocol']
                    and a[j]['enable'] is True and a[j]['excludeFromSub'] is False]
        if row['enable'] is True and row['excludeFromSub'] is False and len(candidates)==1:
            available[i]=candidates[0]
            print(str(i)+' → '+str(candidates[0])+' / '+row['protocol'])
    require(bool(available),'没有唯一的同协议已发布目标。')
    ids=boot.pick(input('选择待迁移源入站 ID：').strip(),available)
    pairs={i:available[i] for i in ids}
    mode={'1':'attach','2':'switch'}.get(input('阶段 [1 先增加目标授权/2 验收后撤销源授权]：').strip())
    require(mode is not None,'迁移阶段无效。')
    plan=access_plan(before,source,target,pairs,mode)
    print('将调整 '+str(len(plan))+' 个账号的明确授权；保留 UUID、密码、配额、有效期及订阅 Token。')
    if mode=='attach':
        print('旧授权保留；完成后须在客户端验收新节点实际连接。')
    else:
        print('仅撤销已经有对应目标授权的源入站；请先实际验收新节点，撤销后旧节点不再授权。')
    for email,x in sorted(plan.items()):
        print(email+' | '+','.join(map(str,x['before']))+' → '+','.join(map(str,x['after'])))
    if input('确认备份并执行本阶段？[YES]：').strip()!='YES':
        return False
    def apply(e):
        # Operation-level pending is already durable. A per-user private
        # progress journal is evidence only; no replay on unknown outcomes.
        current=transition.read_state(phases=('fleet-pending',))
        path=pathlib.Path(current['fleet_evidence']).with_suffix('.access.json')
        state={'schema':1,'phase':'pending','confirmed':[],'pending_user':None,'evidence_hash':current['fleet_evidence_hash']}
        boot.save_to(path,state,initial=True)
        def checkpoint(email,phase,c):
            state['pending_user']=email if phase=='pending' else None
            if phase=='verified':
                state['confirmed'].append(email)
            state['snapshot']=online.signature(c)
            boot.save_to(path,state)
        after=migrate_mutation(master,apis,before,plan,checkpoint=checkpoint)
        state['phase']='verified'
        boot.save_to(path,state)
        return after
    return transact(review,'migrate-access',target['worker'][0],cfg,transition.fleet_scopes(s),apply,
                    extra={'access':plan,'mode':mode,'source':source['worker'][0]})


def sync_control():
    # Maintenance sync pause does NOT stop remote proxy connections.
    # Freeze whole-cluster writes and subscription serving until exact resume.
    current=transition.read_state(phases=('ready','fleet-paused'))
    if current['phase']=='fleet-paused':
        return resume_sync(current)
    review=ready()
    p,s,cfg,before,master,apis,old_reload,cs=review
    peer=select_peer(before)
    ident=peer['node']
    print('暂停所选从机同步；独立订阅中心及集中写入暂停。从机已有代理连接可能继续；不保证配额实时同步。')
    if input('确认维护暂停？[YES]：').strip()!='YES':
        return False
    with center.locked(),drafts.lock():
        fresh=ready()
        require(fresh[1]==s and fresh[2]==cfg and cluster.baseline(fresh[3])==cluster.baseline(before),
                '确认期间配置变化。')
        folder=reg.ROOT/s['master']
        cert.private_dir(reg.ROOT)
        cert.private_dir(folder)
        backups=[str(daily.backup_file(daily.UserAPI(a).backup(),folder)) for a in [master,*apis]]
        require(cluster.baseline(online.capture(cfg))==cluster.baseline(before),'备份期间配置变化。')
        e={'schema':1,'operation':'sync','target':peer['worker'][0],'node':ident,'old_config':cfg,'new_config':cfg,
           'old_state':s,'old_reload':old_reload,'old_center_state':cs,'backups':backups,
           'before_master':daily.stable(before['master']),'before_peers':snapshot_map(before),
           'visible':visible_digest(cfg,before),'new_scopes':transition.fleet_scopes(s)}
        path=folder/('fleet-'+secrets.token_hex(12)+'.json')
        boot.save_to(path,e,initial=True)
        s=dict(s,phase='fleet-pending',fleet_evidence=str(path),fleet_evidence_hash=boot.digest(e))
        s.pop('fleet_proof_hash',None)
        boot.save_to(transition.STATE,s)
        try:
            pause_services(dict(cs))
            require(cluster.baseline(online.capture(cfg))==cluster.baseline(before),'暂停前拓扑变化。')
            after=cluster.sync_mutation(master,apis,before,pause=True,node_id=ident)
            require(snapshot_map(after)==e['before_peers'] and daily.stable(after['master'])==e['before_master'],
                    '暂停后配置变化。')
            s['phase']='fleet-paused'
            boot.save_to(transition.STATE,s)
        except BaseException:
            fail(s)
            raise
    print('[成功] 已暂停同步；使用同一命令执行核验恢复。')
    return True


def resume_sync(s):
    with center.locked(),drafts.lock():
        p=transition.local_plan()
        require(transition.read_state(phases=('fleet-paused',))==s,'暂停记录变化。')
        e=read_evidence(s)
        require(e['operation']=='sync' and center.load()==e['old_config'],'暂停配置变化。')
        cfg=e['old_config']
        master=online.api_for(cfg['panels'][0])
        apis=[online.api_for(x) for x in cfg['panels'][1:]]
        stopped()
        def check():
            c=cluster.capture(master,apis,paused=e['node'])
            require(daily.stable(c['master'])==e['before_master'] and snapshot_map(c)==e['before_peers'],
                    '暂停期间配置变化；禁止自动恢复。')
            return c
        check()
        if input('确认恢复同步及原订阅？[YES]：').strip()!='YES':
            return False
        before=check()
        s['phase']='fleet-pending'
        boot.save_to(transition.STATE,s)
        try:
            after=cluster.sync_mutation(master,apis,before,pause=False,node_id=e['node'])
            require(daily.stable(after['master'])==e['before_master'] and snapshot_map(after)==e['before_peers'],
                    '恢复后拓扑不同。')
            proof={'schema':1,'evidence_hash':s['fleet_evidence_hash'],
                   'master':daily.stable(after['master']),'peers':snapshot_map(after)}
            boot.save_to(pathlib.Path(s['fleet_evidence']).with_suffix('.verified.json'),proof,initial=True)
            s['fleet_proof_hash']=boot.digest(proof)
            boot.save_to(transition.STATE,s)
            finish(p,s,e,after)
        except BaseException:
            fail(s)
            raise
    print('[成功] 恢复受管同步、原订阅能力及证书检查。')
    return True


def recover():
    with center.locked(),drafts.lock():
        p=transition.local_plan()
        s=transition.read_state(phases=('fleet-pending','fleet-failed','verifying'))
        e=read_evidence(s)
        path=pathlib.Path(s['fleet_evidence']).with_suffix('.verified.json')
        proof=boot.private_json(path)
        require(proof.get('schema')==1 and proof.get('evidence_hash')==s['fleet_evidence_hash']
                and boot.digest(proof)==s.get('fleet_proof_hash'),
                '没有已确认写后证据；禁止重发变更请求。')
        new=e['new_config']
        require(center.load() in (e['old_config'],new),'订阅配置发生额外变化。')
        require(boot.private_json(reload.STATE)==e['old_reload'],'重载记录不再匹配原证据。')
        def evidence():
            c=online.capture(new)
            require(daily.stable(c['master'])==proof['master'] and snapshot_map(c)==proof['peers'],
                    '实际拓扑与写后证据不同。')
            return c
        evidence()
        if input('仅恢复已确认变更后的订阅与重载服务？[YES]：').strip()!='YES':
            return False
        try:
            pause_services(center.state_for(center.load()))
            finish(p,s,e,evidence())
        except BaseException:
            fail(s)
            raise
    print('[成功] 已恢复服务；未重新执行任何节点写入。')
    return True


UPGRADE=pathlib.Path('/etc/vps-manager/fleet-service-upgrade.json')


def upgrade_record():
    if reload.SCRIPT.parent.name=='1.0.0':
        for path in (UPGRADE,UPGRADE.with_name('fleet-service-upgrade-0.9.0.json')):
            if os.path.lexists(path):
                require(boot.private_json(path).get('phase')=='verified','旧服务迁移尚未确认。')
        return UPGRADE.with_name('fleet-service-upgrade-1.0.0.json')
    if reload.SCRIPT.parent.name=='0.9.0':
        if os.path.lexists(UPGRADE):
            require(boot.private_json(UPGRADE).get('phase')=='verified','旧服务迁移尚未确认。')
        return UPGRADE.with_name('fleet-service-upgrade-0.9.0.json')
    return UPGRADE


def upgrade_plan():
    p=transition.local_plan()
    s,cfg,c=transition.topology()
    if reload.SCRIPT.parent.name=='0.8.0':
        require('fleet' not in s and len(cfg['panels'])==2,'仅迁移 v0.7.0 首次一主一从记录。')
    else:
        transition.validate_fleet(s,cfg,c)
    check_journals(c)
    old=boot.private_json(reload.STATE)
    old_script=pathlib.Path(old['script'])
    current=reload.SCRIPT
    require((str(old_script),str(current)) in {(f'/opt/vps-manager/releases/{a}/cert_reload.py',f'/opt/vps-manager/releases/{b}/cert_reload.py')
            for a,b in (('0.7.0','0.8.0'),('0.8.0','0.9.0'),('0.9.0','1.0.0'))},'仅允许已审查的相邻固定路径迁移。')
    require(old.get('phase')=='armed' and old.get('pending') is None and old.get('plan')==s['binding']
            and old.get('loaded')==reload.snapshots(s['binding']['domains']),'旧重载基线未确认。')
    reload.verify(s['binding'])
    cs=center.state_for(cfg)
    require(cs['phase']=='verified' and center.is_active() and center.is_active(center.RENEW+'.timer'),
            '旧订阅中心未确认运行。')
    folder=center.folder_for(cfg,cs)
    require(center.cert_digest(folder,cfg['domain'])==cs['cert_digest'],'旧订阅证书待更新。')
    center.tls_probe(cfg)
    old_units={**reload.unit_contents(old_script),
               **center.unit_text(folder,script=old_script.with_name('subscription_center.py'))}
    new_units={**reload.unit_contents(current),**center.unit_text(folder)}
    proxy=None
    if p['options'].get('center_proxy'):
        proxy=boot.private_json(public.CENTER_PROXY_STATE)
        require(proxy.get('phase')=='published' and proxy.get('script')==str(old_script.with_name('public_entry.py'))
                and proxy.get('ip')==p['ip'] and proxy.get('domain')==cfg['domain'],'旧反代记录异常。')
        old_proxy=public.center_proxy_units(p['ip'],proxy['script'])
        require(proxy['units_hash']==boot.digest(old_proxy),'旧反代单元摘要不同。')
        old_units.update(old_proxy)
        new_units.update(public.center_proxy_units(p['ip']))
        require(public.proxy_addresses()==sorted(['127.0.0.1:2443',p['ip']+':2443'])
                and cert.ok(['systemctl','is-active',public.CENTER_PROXY+'.socket'])=='active','旧反代监听异常。')
        center.tls_probe(dict(cfg,bind=p['ip']))
    for k,v in old_units.items():
        managed.unit_exact(center.UNITS/k,v)
    for name in (reload.NAME+'.timer',center.NAME+'.service',center.RENEW+'.timer')+((public.CENTER_PROXY+'.socket',) if proxy else ()):
        require(cert.ok(['systemctl','is-active',name])=='active' and cert.ok(['systemctl','is-enabled',name])=='enabled',
                '旧服务未启用或未运行。')
    require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
            '旧重载任务仍在运行。')
    account_bindings(cfg,c)
    return p,s,cfg,c,old,cs,proxy,old_units,new_units


def upgrade():
    cert.root_required()
    record_path=upgrade_record()
    if reload.SCRIPT.parent.name=='1.0.0':
        import ops_update as update
        require(update.current_release().name=='0.9.0','仅支持相邻版本升级。')
        update.read_release(update.RELEASES/'1.0.0')
        update.migration_guard(exclude=record_path)
    require(not os.path.lexists(record_path),'已有服务升级记录；禁止覆盖或自动重试。')
    review=upgrade_plan()
    print('只迁移本工具相邻版本的主机证书检查、独立订阅和可选反代固定单元；不改 x-ui、DNS 或代理用户。')
    if input('确认备份并短暂停止旧服务？[YES]：').strip()!='YES':
        return False
    with cert.locked(),center.locked(),drafts.lock():
        fresh=upgrade_plan()
        require(fresh[1:3]==review[1:3] and cluster.baseline(fresh[3])==cluster.baseline(review[3])
                and fresh[4:]==review[4:] and not os.path.lexists(record_path),'确认期间服务或拓扑变化。')
        p,s,cfg,c,old,cs,proxy,old_units,new_units=fresh
        backup=drafts.backup_database()
        record={'schema':1,'phase':'pending','master':s['master'],'transition':s,'old_reload':old,
                'old_center':cs,'old_proxy':proxy,'old_units':old_units,'new_units':new_units,
                'config_hash':boot.digest(cfg),'topology':cluster.baseline(c),'backup':str(backup)}
        boot.save_to(record_path,record,initial=True)
        s=dict(s,phase='upgrade-pending')
        boot.save_to(transition.STATE,s)
        try:
            if proxy:
                cert.ok(['systemctl','disable','--now',public.CENTER_PROXY+'.socket'])
                cert.ok(['systemctl','stop',public.CENTER_PROXY+'.service'])
                require(public.proxy_addresses()==['127.0.0.1:2443'],'旧反代监听未停止。')
            pause_services(dict(cs))
            for k,v in old_units.items():
                if v!=new_units[k]:
                    managed.replace_unit(center.UNITS/k,v,new_units[k])
            cert.ok(['systemd-analyze','verify',*(str(center.UNITS/k) for k in new_units)])
            cert.ok(['systemctl','daemon-reload'])
            for k,v in new_units.items():
                managed.unit_exact(center.UNITS/k,v)
            require(boot.digest(center.load())==record['config_hash'] and
                    cluster.baseline(online.capture(cfg))==record['topology'],'迁移期间业务配置变化。')
            reload.save(dict(old,script=str(reload.SCRIPT)))
            if proxy:
                boot.save_to(public.CENTER_PROXY_STATE,dict(proxy,phase='stopped',script=str(public.SCRIPT),
                    units_hash=boot.digest(public.center_proxy_units(p['ip']))))
            s['phase']='verifying'
            boot.save_to(transition.STATE,s)
            reload.verify(s['binding'])
            center.activate(cfg,center.state_for(cfg))
            if proxy:
                public.resume_center_proxy()
            if visible_digest(cfg,c).get(p['user']) is not None:
                transition.check_initial_https(p,cfg,c)
            s['phase']='ready'
            boot.save_to(transition.STATE,s)
            cert.ok(['systemctl','enable','--now',reload.NAME+'.timer'])
            require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','重载任务未恢复。')
            record['phase']='verified'
            boot.save_to(record_path,record)
        except BaseException:
            s['phase']='upgrade-failed'
            record['phase']='failed'
            with contextlib.suppress(Exception):
                boot.save_to(transition.STATE,s)
                boot.save_to(record_path,record)
            with contextlib.suppress(Exception):
                cert.ok(['systemctl','disable','--now',reload.NAME+'.timer'])
            with contextlib.suppress(Exception):
                center.call('disable','--now',center.RENEW+'.timer')
            with contextlib.suppress(Exception):
                center.stop_service()
            if proxy:
                with contextlib.suppress(Exception):
                    cert.ok(['systemctl','disable','--now',public.CENTER_PROXY+'.socket'])
                    cert.ok(['systemctl','stop',public.CENTER_PROXY+'.service'])
            print('[中止] 保留旧单元及状态备份；未知升级不自动重试。')
            raise
    print('[成功] 已迁移固定服务路径；未修改实际代理业务配置。')
    return True


def audit():
    cert.root_required()
    s=transition.read_state(phases=('ready','fleet-pending','fleet-failed','fleet-paused','endpoint-prepared','upgrade-pending','upgrade-failed','pending','failed','verifying'))
    print('受管状态：'+s['phase'])
    if s['phase']!='ready':
        print('[警告] 存在维护或未确认变更；禁止普通写入。按对应迁移/恢复命令处理。')
        return False
    cfg=center.load()
    failures=0
    for entry in cfg['panels']:
        try:
            api=online.api_for(entry)
            require(registry.identity(api)==entry['guid'],'面板身份变化。')
            print('[通过] '+entry['region']+' / '+api.host+' / HTTPS API')
        except Exception:
            failures+=1
            print('[失败] '+entry['region']+' / 面板不可用或身份变化；不显示凭据。')
    if failures:
        print('[警告] '+str(failures)+' 台面板未确认，禁止集群写入及新订阅响应；不保证已下载代理配置失效。')
        return False
    _,cfg,c=transition.topology()
    for x in c['peers']:
        print('[通过] 从机 '+str(x['node'])+' / '+x['node_address']+' / '+str(len(x['mapping']))+' 条入站')
    account_bindings(cfg,c)
    check_journals(c)
    print('[通过] '+str(len(c['peers']))+'/7 台从机；订阅账号身份及实际同步范围一致。')
    return True
