"""Guarded master-only user management, up to seven directly registered workers.

A master projection is not a second account or a second quota. Verify the
actual worker membership, including unmanaged inbounds, after every write.
Only independent disposable v3.12.0 SQLite test panels are eligible.
"""
import hashlib
import os
import pathlib
import time

import bootstrap_client as boot
import certificate as cert
import daily_users as daily
import existing_inventory as inv
import inbound_drafts as drafts
import node_registration as reg
import node_planning as nodes
import server_registry as registry

ROOT=pathlib.Path('/var/backups/vps-manager/cluster-users')
FIELDS=('email','subId','enable','totalGB','expiryTime','trafficReset','trafficResetDay','limitIp','limitHwid')
MAX_USERS=20
OPS=('add','edit','enable','disable','permissions','reset','reset-restore','delete')


class ClusterError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise ClusterError(message)


def node_view(master,worker_guid,*,lab=False,paused=False):
    rows=inv.rows(master.get('nodes/list'))
    require(1<=len(rows)<=7 and all(r.get('transitive',False) is False for r in rows),
            '仅支持最多七个直接从面板，无级联。')
    candidates=[r for r in rows if r.get('guid') and
                hashlib.sha256(inv.identifier(r['guid']).encode()).hexdigest()==worker_guid]
    require(len(candidates)==1,'从面板 GUID 缺失或重复。')
    n=candidates[0]
    require(n.get('transitive',False) is False and n.get('enable') is (not paused),
            '从面板同步启用状态与计划不符。')
    if not paused:
        require(n.get('status')=='online' and n.get('configDirty') is False,
                '从面板未在线或配置待同步。')
        age=inv.integer(n.get('heartbeatAgeMillis'))
        require(age<=30000,'从面板心跳超过30秒。')
    require(n.get('scheme')=='https' and
            ((n.get('tlsVerifyMode')=='verify' and n.get('allowPrivateAddress') is False)
             or (lab and n.get('tlsVerifyMode')=='pin' and n.get('allowPrivateAddress') is True)),
            '从面板 TLS 模式不符合要求。')
    require(hashlib.sha256(inv.identifier(n.get('guid')).encode()).hexdigest()==worker_guid,
            '实际从面板 GUID 不一致。')
    tags=n.get('inboundTags')
    require(n.get('inboundSyncMode')=='selected' and isinstance(tags,list) and bool(tags)
            and len(tags)==len(set(tags)) and all(nodes.valid_tag(t) for t in tags),
            '必须采用明确的 selected tag 范围。')
    address=inv.identifier(n.get('address'))
    if not lab:
        require(cert.domain_name(address)==address,'从节点注册地址必须是规范 HTTPS 域名。')
    return inv.integer(n.get('id'),1),sorted(tags),address


def verify_endpoint(row,api,*,lab=False):
    require(row.get('outboundTag') in (None,''),'不支持经出站桥接的节点。')
    require(row.get('port')==api.port and isinstance(row.get('basePath'),str)
            and row['basePath'].rstrip('/')==api.path.rstrip('/'),'节点端口或私有路径与直接连接不符。')
    require(lab or row.get('address')==api.host,'节点域名与直接连接不符。')


def embedded(row):
    return {c['email']:c for c in boot.obj(row['settings'])['clients']}


def policy_match(a,b):
    return all(a.get(k)==b.get(k) for k in FIELDS)


def protocol_auth(row,client):
    p=row['protocol']
    fields={'vless':('id','flow'),'hysteria':('auth',),'tuic':('password',),'trojan':('password',)}[p]
    result={k:client.get(k) for k in fields}
    if p=='tuic':
        result['uuid']=client.get('uuid') or client.get('id')
    return result


def mapping_for(a,b,ident,tags):
    selected={i:r['tag'] for i,r in b[1].items() if r.get('tag') in tags}
    require(len(selected)==len(tags) and set(selected.values())==set(tags),'选中从入站无法唯一定位。')
    remote={i:r for i,r in a[1].items() if r.get('nodeId')==ident}
    mapping=reg.projection_map(remote,selected,b[1],ident)
    require(set(mapping)==set(selected),'远程投影未完整同步。')
    return mapping


def validate_peer(a,b,au,bu,mapping):
    for wi,mi in mapping.items():
        ar,br=a[1][mi],b[1][wi]
        reg.verify_share_addresses(ar,br)
        ac,bc=embedded(ar),embedded(br)
        require(set(ac)==set(bc),'主面板投影与实际从面板用户不一致。')
        for email in ac:
            require(policy_match(ac[email],bc[email])
                    and protocol_auth(ar,ac[email])==protocol_auth(br,bc[email]),
                    '从面板入站认证或策略不一致。')
            require(policy_match(au[email]['client'],bu[email]['client']),'主从用户全局策略不同。')
            require(all(not bu[email]['client'].get(k) or bu[email]['client'].get(k)==au[email]['client'].get(k) for k in daily.AUTH),'主从用户认证字段不同。')
    # A worker-only user may exist, but cannot also be a local-only master
    # identity, nor may any managed user span a worker's excluded inbounds.
    for email,d in bu.items():
        worker_ids=set(daily.links(d))
        managed_ids=worker_ids&set(mapping)
        if not worker_ids:
            # Native detach preserves the worker's client record/traffic. It
            # is not an authorized user if no inbound or external link exists.
            require(email in au,'从面板存在无法归属主账号的无关联记录。')
            parent=au[email]['client']
            child=d['client']
            require(parent.get('subId')==child.get('subId') and
                    all(not child.get(k) or child.get(k)==parent.get(k) for k in daily.AUTH),
                    '无关联记录的认证与主账号不符。')
            require(not set(daily.links(au[email]))&set(mapping.values()),'从面板缺少实际授权。')
            continue
        if email in au:
            require(bool(managed_ids) and worker_ids<=set(mapping),'同名用户或跨选定范围冲突。')
            actual=set(daily.links(au[email]))&set(mapping.values())
            require(actual=={mapping[i] for i in worker_ids},'跨面板实际授权不一致。')
        else:
            require(not managed_ids,'主面板遗漏受管用户。')
    for email,d in au.items():
        remote_ids=set(daily.links(d))&set(mapping.values())
        require(not remote_ids or email in bu,'从面板缺少主面板用户。')


def worker_apis(worker):
    return list(worker) if isinstance(worker,(list,tuple)) else [worker]


def peers(c):
    if 'peers' in c:
        return c['peers']
    return [{'worker':c.get('worker'),'bu':c.get('bu',{}),'mapping':c.get('mapping',{}),
             'node':c.get('node'),'tags':c.get('tags',[]),'node_address':c.get('node_address','')}]


def worker_records(c):
    return [p['bu'] for p in peers(c)]


def remote_ids(c):
    return {i for p in peers(c) for i in p['mapping'].values()}


def capture(master,worker,*,lab=False,paused=False):
    apis=worker_apis(worker)
    require(1<=len(apis)<=7,'必须核验全部直接从面板（最多七台）。')
    a=reg.snap(master,remote=True)
    au=reg.validated_users(master,a)
    initial=inv.rows(master.get('nodes/list'))
    require(len(initial)==len(apis),'必须核验全部直接从面板；拒绝遗漏。')
    expected_ids={inv.integer(r.get('id'),1) for r in initial}
    require(len(expected_ids)==len(initial),'节点 ID 重复。')
    result=[]
    identities={a[0]}
    for api in apis:
        b=reg.snap(api)
        require(b[0] not in identities,'面板实例重复。')
        identities.add(b[0])
        # For a per-node pause only the explicitly selected ID may be disabled.
        candidates=[r for r in initial if r.get('guid') and
                    hashlib.sha256(inv.identifier(r['guid']).encode()).hexdigest()==b[0]]
        require(len(candidates)==1,'从面板与主面板拓扑不一致。')
        ident=inv.integer(candidates[0].get('id'),1)
        verify_endpoint(candidates[0],api,lab=lab)
        is_paused=paused is True or (type(paused) is int and paused==ident)
        require(paused is not True or len(apis)==1,'多节点暂停必须指定节点 ID。')
        ident,tags,address=node_view(master,b[0],lab=lab,paused=is_paused)
        if not lab:
            require(address==api.host,'登记域名与已核验从面板域名不同。')
        mapping=mapping_for(a,b,ident,tags)
        bu=reg.validated_users(api,b,allow_unattached=True)
        validate_peer(a,b,au,bu,mapping)
        result.append({'worker':b,'bu':bu,'mapping':mapping,'node':ident,'tags':tags,'node_address':address})
    result.sort(key=lambda p:p['node'])
    require({p['node'] for p in result}==expected_ids,'从节点覆盖范围不完整。')
    require({i for p in result for i in p['mapping'].values()}==
            {i for i,r in a[1].items() if r.get('nodeId') not in (None,0)},'远程入站未全部核验。')
    # Unmanaged identities may not appear under the same email on other peers.
    for email in {n for p in result for n in p['bu']} - set(au):
        require(sum(email in p['bu'] for p in result)==1,'多个未受管从面板存在同名账号。')
    for field in daily.AUTH:
        owner={}
        for records in [au]+[p['bu'] for p in result]:
            for email,d in records.items():
                value=d['client'].get(field)
                if value:
                    require(value not in owner or owner[value]==email,'跨面板认证或订阅标识冲突。')
                    owner[value]=email
    final=inv.rows(master.get('nodes/list'))
    require({inv.integer(r.get('id'),1) for r in final}==expected_ids,'读取期间节点集合变化。')
    endpoint_fields=('id','guid','name','scheme','address','port','basePath','outboundTag','inboundSyncMode','enable','tlsVerifyMode','allowPrivateAddress')
    require({r['id']:{k:r.get(k) for k in endpoint_fields} for r in initial}==
            {r['id']:{k:r.get(k) for k in endpoint_fields} for r in final},'读取期间节点连接配置变化。')
    for p in result:
        is_paused=paused is True or (type(paused) is int and paused==p['node'])
        require(node_view(master,p['worker'][0],lab=lab,paused=is_paused)==
                (p['node'],p['tags'],p['node_address']),'读取期间节点范围或地址变化。')
    return dict(result[0],master=a,au=au,peers=result)


def baseline(c,exclude=None):
    if len(peers(c))>1:
        return boot.digest({'master':daily.stable(c['master'],exclude=exclude),
                            'peers':[{'worker':daily.stable(p['worker'],exclude=exclude),
                                      'mapping':p['mapping'],'node':p['node'],'tags':p['tags'],
                                      'node_address':p['node_address']} for p in peers(c)]})
    return boot.digest({'master':daily.stable(c['master'],exclude=exclude),
                        'worker':daily.stable(c['worker'],exclude=exclude),
                        'mapping':c['mapping'],'node':c['node'],'tags':c['tags'],'node_address':c['node_address']})


def quota_report(c,email):
    d=c['au'].get(email)
    require(d is not None,'用户不存在。')
    r=d['client']
    limit=inv.integer(r.get('totalGB'))
    used=inv.integer(d.get('usedTraffic'))
    return {'quota_bytes':limit,'master_reported_used_bytes':used,
            'master_reported_remaining_bytes':None if limit==0 else max(0,limit-used),
            'enabled':r.get('enable') is True,
            'master_inbound_ids':daily.links(d),
            'worker_inbound_ids':daily.links(c['bu'][email]) if email in c['bu'] else [],
            'per_worker_inbound_ids':{str(p['node']):daily.links(p['bu'][email]) if email in p['bu'] else [] for p in peers(c)},
            'global_enforcement_verified':False}


def verify_result(master,worker,before,email,op,expected,target,*,lab=False,attempts=45):
    # Only read retries. The master may report success before dirty node push
    # is completed. Never retry a mutation or accept unexpected membership.
    api=daily.UserAPI(master)
    for i in range(attempts):
        try:
            after=capture(master,worker,lab=lab)
        except (ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
            if i+1<attempts:
                time.sleep(1)
                continue
            raise
        if baseline(after,exclude=email)!=baseline(before,exclude=email):
            if lab:
                for role in ('master','worker'):
                    a,b=before[role],after[role]
                    if daily.stable(a,exclude=email)!=daily.stable(b,exclude=email):
                        print('LAB baseline drift: '+role,flush=True)
                        if set(a[1])!=set(b[1]):
                            print('LAB inbound ID set changed',flush=True)
                        for ident in sorted(set(a[1])&set(b[1])):
                            old,new=a[1][ident],b[1][ident]
                            fields=('remark','protocol','port','listen','excludeFromSub','shareAddr',
                                    'shareAddrStrategy','subSortIndex','total','expiryTime','trafficReset',
                                    'trafficResetDay','disableFlow','streamSettings','sniffing','enable')
                            changed=[k for k in fields if old.get(k)!=new.get(k)]
                            x,y=boot.obj(old['settings']),boot.obj(new['settings'])
                            cx={c['email']:{k:v for k,v in c.items() if k!='updated_at'} for c in x['clients'] if c['email']!=email}
                            cy={c['email']:{k:v for k,v in c.items() if k!='updated_at'} for c in y['clients'] if c['email']!=email}
                            if set(cx)!=set(cy):
                                changed.append('membership')
                            for n in set(cx)&set(cy):
                                changed.extend('client.'+k for k in ('created_at','enable','totalGB','expiryTime','id','uuid','password','auth','subId','flow','reset','trafficReset','trafficResetDay') if cx[n].get(k)!=cy[n].get(k))
                                if cx[n]!=cy[n]:
                                    changed.append('client.fields')
                            if {k:v for k,v in x.items() if k!='clients'}!={k:v for k,v in y.items() if k!='clients'}:
                                changed.append('settings.nonclient')
                            if changed:
                                print('LAB changed inbound fields: '+','.join(sorted(set(changed))),flush=True)
                        if set(a[2])-{email}!=set(b[2])-{email}:
                            print('LAB other user set changed',flush=True)
                        for n in (set(a[2])&set(b[2]))-{email}:
                            fields=('id','enable','totalGB','expiryTime','uuid','password','auth','subId','flow','createdAt','inboundIds','trafficReset','trafficResetDay','limitIp','limitHwid','comment','reset')
                            changed=[k for k in fields if a[2][n].get(k)!=b[2][n].get(k)]
                            if changed:
                                print('LAB changed other account fields: '+','.join(changed),flush=True)
            raise ClusterError('其他用户、固定入站或节点映射发生变化。')
        if op=='delete':
            if email not in after['au'] and all(email not in r for r in worker_records(after)):
                return after
            if i+1<attempts:
                time.sleep(1)
                continue
            raise ClusterError('主从账号删除未完整确认。')
        require(email in after['au'],'主面板未找到操作用户。')
        d=after['au'][email]
        require(daily.links(d)==target,'主面板授权与目标不符。')
        record=d['client']
        if op=='add':
            boot.verify_client(expected,record)
        else:
            old=before['au'][email]['client']
            require(all(record.get(k)==old.get(k) for k in daily.AUTH+('id',)),
                    '原有认证信息变化。')
            require(all(record.get(k)==expected.get(k,old.get(k)) for k in daily.POLICY+('enable','limitIp','limitHwid','reset','resetDay','resetWeekday','resetMax')),
                    '用户策略回读不同。')
        if op in ('reset','reset-restore'):
            require(record.get('enable') is (op=='reset-restore'),'重置后的启用状态与计划不同。')
            totals=[inv.integer(d.get('usedTraffic'))]
            totals.extend(inv.integer(r[email].get('usedTraffic')) for r in worker_records(after) if email in r)
            if any(totals):
                if i+1<attempts:
                    time.sleep(1)
                    continue
                raise ClusterError('主从流量未全部归零。')
        # capture already checks exact worker associations and per-protocol credentials.
        return after
    raise ClusterError('同步未确认。')


def precheck(c,email,op,expected,target):
    require(op in OPS and isinstance(target,list) and target==sorted(set(target)) and (bool(target) or op=='delete'),
            '操作或授权范围无效。')
    require(set(target)<=set(c['master'][1]),'存在未知入站。')
    require(op!='add' or (email not in c['au'] and all(email not in r for r in worker_records(c))
                          and len(c['au'])<MAX_USERS and all(len(r)<MAX_USERS for r in worker_records(c))),'账号已存在或用户数量超限。')
    require(op=='add' or email in c['au'],'用户不存在。')
    if op in ('reset','reset-restore','delete'):
        require(expected==({'enable':True} if op=='reset-restore' else {}),'重置或删除不得附带其他策略变更。')
        d=c['au'][email]
        require(d['client'].get('enable') is False,'请先禁用用户并确认主从同步。')
        # Upstream resets may revive a quota-disabled account. Reject
        # exhausted or expired users rather than guess the disable reason.
        if op in ('reset','reset-restore'):
            quota=inv.integer(d['client'].get('totalGB'))
            used=inv.integer(d.get('usedTraffic'))
            expiry=d['client'].get('expiryTime')
            require(type(expiry) is int and (expiry==0 or expiry>int(time.time()*1000)),
                    '到期或相对有效期用户暂不支持重置。')
            if op=='reset-restore':
                require(quota>0 and used>=quota,'仅允许明确耗尽配额的用户执行重置并恢复。')
            else:
                require(quota==0 or used<quota,'配额耗尽用户可能被上游自动启用，请选择重置耗尽配额并恢复。')
            require(target==daily.links(d),'重置不得改变授权。')
            for records in worker_records(c):
                if email in records:
                    require(records[email]['client'].get('enable') is False,'从面板用户未禁用。')
        else:
            require(not target,'删除后的授权必须为空。')
            for records in worker_records(c):
                if email in records:
                    require(bool(daily.links(records[email])),'从面板存在脱离入站的残留账号，暂不自动删除。')
    if op in ('add','permissions'):
        require(all(c['master'][1][i]['enable'] is True for i in target),
                '新增授权只允许已启用的入站。')
    if op=='permissions':
        record=c['au'][email]['client']
        for i in target:
            proto=daily.eligible(c['master'][1][i])
            keys={'vless':('uuid',),'tuic':('uuid','password'),'trojan':('password',),'hysteria':('auth',)}[proto]
            require(all(record.get(k) for k in keys),'缺少目标协议认证。')
            require(proto!='vless' or record.get('flow')==boot.FLOW,'VLESS Flow 不兼容。')
        old_ids=set(daily.links(c['au'][email]))
        require(bool(old_ids&set(target)),'至少保留一个现有授权；避免撤销最后关联后丢失账号。')


def mutations(api,before,email,op,expected,target,verify):
    if op=='add':
        api.write('add',email,{'client':expected,'inboundIds':target})
    elif op=='permissions':
        prev=set(daily.links(before['au'][email]))
        remove=sorted(prev-set(target))
        add=sorted(set(target)-prev)
        if remove:
            api.write('detach',email,{'inboundIds':remove})
            verify('permissions',{},sorted(prev-set(remove)))
        if add:
            api.write('attach',email,{'inboundIds':add})
    elif op in ('reset','reset-restore','delete'):
        api.write('reset' if op=='reset-restore' else op,email,None)
    else:
        api.write('edit',email,expected)
    return verify(op,expected,target)


def reset_counters(c,email):
    return tuple(inv.integer(records[email].get('usedTraffic')) if email in records else None
                 for records in [c['au']]+worker_records(c))


def execute(master,worker,before,email,op,expected,target):
    from cluster_transition import user_guard
    user_guard(master,worker)
    precheck(before,email,op,expected,target)
    with drafts.lock():
        user_guard(master,worker)
        cert.private_dir(ROOT)
        folder=ROOT/before['master'][0]
        cert.private_dir(folder)
        journal=folder/'last-operation.json'
        daily.assert_available(journal)
        daily.assert_available(folder/'sync-control.json')
        daily.assert_available(reg.ROOT/before['master'][0]/'last-registration.json')
        for s in [before['master']]+[p['worker'] for p in peers(before)]:
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        fresh=capture(master,worker)
        require(baseline(fresh)==baseline(before),'确认后配置已变化。')
        precheck(fresh,email,op,expected,target)
        api=daily.UserAPI(master)
        ma=daily.backup_file(api.backup(),folder)
        wb=[daily.backup_file(daily.UserAPI(w).backup(),folder) for w in worker_apis(worker)]
        fresh=capture(master,worker)
        require(baseline(fresh)==baseline(before),'备份期间配置已变化。')
        precheck(fresh,email,op,expected,target)
        if op in ('reset','reset-restore'):
            require(reset_counters(fresh,email)==reset_counters(before,email),'用户流量仍在变化，拒绝重置。')
        state={'phase':'pending','master':before['master'][0],'worker':before['worker'][0],
               'operation':op,'workers':[p['worker'][0] for p in peers(before)],'target_hash':hashlib.sha256(email.encode()).hexdigest(),
               'master_backup':str(ma),'worker_backups':[str(x) for x in wb],
               'plan_hash':boot.digest({'fields':expected,'ids':target})}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        try:
            after=mutations(api,before,email,op,expected,target,
                            lambda o,e,t:verify_result(master,worker,before,email,o,e,t))
            state['phase']='verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 主从写入结果可能不完整；保留 pending，禁止自动重试。请核查全部参与服务器。')
            raise
    print('[通过] 主面板及真实从面板的账号策略和入站关联回读一致。')
    return after


def sync_mutation(master,worker,before,*,pause,lab=False,attempts=60,node_id=None):
    """One fixed write to the master, then read-only exact configuration checks."""
    ident=inv.integer(before['node'] if node_id is None else node_id,1)
    require(node_id is None or ident in {p['node'] for p in peers(before)},'目标节点未核验。')
    daily.decode(daily.response(master,'POST','nodes/setEnable/'+str(ident),{'enable':not pause}))
    for attempt in range(attempts):
        try:
            after=capture(master,worker,lab=lab,paused=(ident if pause and node_id is not None else pause))
        except (ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
            if attempt+1==attempts:
                raise
            time.sleep(1)
            continue
        require(baseline(after)==baseline(before),'暂停/恢复后用户、入站或映射发生变化。')
        return after
    raise ClusterError('节点状态未确认。')


def sync_control_execute(master,worker,before,*,pause,node_id=None):
    reg.guard()
    with drafts.lock():
        cert.private_dir(ROOT)
        folder=ROOT/before['master'][0]
        cert.private_dir(folder)
        journal=folder/'sync-control.json'
        daily.assert_available(folder/'last-operation.json')
        daily.assert_available(reg.ROOT/before['master'][0]/'last-registration.json')
        for s in [before['master']]+[p['worker'] for p in peers(before)]:
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        digest=baseline(before)
        ident=before['node'] if node_id is None else node_id
        matches=[p for p in peers(before) if p['node']==ident]
        require(len(matches)==1,'目标节点未核验。')
        target=matches[0]
        paused_arg=ident if node_id is not None and not pause else not pause
        if pause:
            daily.assert_available(journal)
        else:
            require(os.path.lexists(journal),'没有本工具确认的暂停记录，拒绝自动恢复。')
            prev=boot.private_json(journal)
            require(prev.get('phase')=='paused' and prev.get('plan_hash')==digest
                    and prev.get('master')==before['master'][0] and prev.get('worker')==target['worker'][0]
                    and prev.get('node_id')==ident,'暂停记录不匹配或配置已变化，需人工检查。')
        require(baseline(capture(master,worker,paused=paused_arg))==digest,'确认后配置变化。')
        ma=daily.backup_file(daily.UserAPI(master).backup(),folder)
        wb=[daily.backup_file(daily.UserAPI(w).backup(),folder) for w in worker_apis(worker)]
        require(baseline(capture(master,worker,paused=paused_arg))==digest,'备份期间配置变化。')
        state={'phase':'pending','operation':'pause' if pause else 'resume',
               'master':before['master'][0],'worker':target['worker'][0],
               'node_id':ident,'plan_hash':digest,
               'master_backup':str(ma),'worker_backups':[str(x) for x in wb]}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        try:
            sync_mutation(master,worker,before,pause=pause,node_id=node_id)
            state['phase']='paused' if pause else 'verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 同步状态可能已变化；保留 pending，禁止自动重试。')
            raise
    print('[通过] 主从同步已'+('暂停；从节点已有代理服务可能继续运行。' if pause else '恢复；配置回读一致。'))


def node_sync_control():
    import cluster_transition as transition
    if transition.present():
        from managed_fleet import sync_control
        return sync_control()
    print('【主从同步暂停/恢复】仅独立可重装测试面板；不停止从节点代理服务。')
    pair=select_cluster()
    if pair is None:
        return
    master,worker=pair
    rows=inv.rows(master.get('nodes/list'))
    require(rows and all(type(r.get('enable')) is bool for r in rows),'节点启停状态异常。')
    disabled=[r for r in rows if not r['enable']]
    require(len(disabled)<=1,'存在多个暂停节点，需人工核对。')
    if disabled:
        ident=inv.integer(disabled[0]['id'],1)
        pause=False
    else:
        for r in rows:
            print(str(r['id'])+' | '+inv.identifier(r['name']))
        ident=boot.bounded_int(input('目标节点 ID：').strip(),1,2147483647)
        require(ident in {r['id'] for r in rows},'目标节点不存在。')
        pause=True
    before=capture(master,worker,paused=ident if not pause else False)
    reg.guard()
    print('操作：'+('暂停同步' if pause else '恢复同步')+'；节点 ID：'+str(ident))
    print('暂停期间无法保证全局配额/权限实时同步；从节点代理连接可能继续。')
    print('仅恢复本工具暂停且配置未变的节点；全部面板备份，禁止并行编辑。')
    if input('确认执行？[YES]：').strip()=='YES':
        sync_control_execute(master,worker,before,pause=pause,node_id=ident)


def lifecycle_journal(before,worker,op,ident,write,verify):
    """Run an explicitly scoped lifecycle operation, with one write and full snapshots."""
    reg.guard()
    with drafts.lock():
        cert.private_dir(ROOT)
        folder=ROOT/before['master'][0]
        cert.private_dir(folder)
        journal=folder/'last-operation.json'
        for path in (journal,folder/'sync-control.json',reg.ROOT/before['master'][0]/'last-registration.json'):
            daily.assert_available(path)
        for s in [before['master']]+[p['worker'] for p in peers(before)]:
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        backups=[daily.backup_file(daily.UserAPI(api).backup(),folder) for api in worker_apis(worker)]
        state={'phase':'pending','operation':op,'node_id':ident,
               'master':before['master'][0],'backups':[str(x) for x in backups],
               'plan_hash':baseline(before)}
        # verify() with no argument is the read-only preflight, including master backup.
        verify(state)
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        write()
        verify(None)
        state['phase']='verified'
        boot.save_to(journal,state)
    print('[通过] 节点操作回读一致。')


def rename_node(master,worker,before,ident,name,*,lab_body=None,attempts=60):
    target=next((p for p in peers(before) if p['node']==ident),None)
    require(target is not None,'目标节点未核验。')
    require(__import__('re').fullmatch(registry.LABEL,name) is not None,'节点名称无效。')
    rows=inv.rows(master.get('nodes/list'))
    row=next(r for r in rows if r['id']==ident)
    require(not any(r.get('name')==name and r['id']!=ident for r in rows),'节点名称重复。')
    require(row.get('outboundTag') in (None,''),'不自动修改有出站桥接的节点。')
    # Preserve endpoint, token, exact tags and TLS. Do not change selection.
    api=next(w for w in worker_apis(worker) if reg.snap(w)[0]==target['worker'][0])
    body=nodes.connection(api,name,target['tags']) if lab_body is None else dict(lab_body,name=name)
    body.update(enable=True,remark=row.get('remark',''))
    body.pop('apiToken',None)  # upstream retains existing token if omitted
    body['clearApiToken']=False
    require(body.get('address')==row.get('address') and body.get('port')==row.get('port')
            and body.get('basePath')==row.get('basePath'),'登记端点不一致，拒绝重命名。')
    def write():
        daily.decode(daily.response(master,'POST','nodes/update/'+str(ident),body))
    def check_after():
        for i in range(attempts):
            try:
                after=capture(master,worker,lab=lab_body is not None)
            except (ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
                if i+1==attempts:
                    raise
                time.sleep(1)
                continue
            require(baseline(after)==baseline(before),'重命名后入站或用户变化。')
            current=inv.rows(master.get('nodes/list'))
            require({r['id']:r.get('name') for r in current}==
                    {r['id']:name if r['id']==ident else r.get('name') for r in rows},
                    '节点名称回读不一致。')
            return after
        raise ClusterError('重命名未确认。')
    if lab_body is not None:
        write()
        return check_after()
    def verify(state):
        if state is None:
            check_after()
        else:
            require(baseline(capture(master,worker))==baseline(before),'确认后配置变化。')
            path=daily.backup_file(daily.UserAPI(master).backup(),ROOT/before['master'][0])
            state['master_backup']=str(path)
            require(baseline(capture(master,worker))==baseline(before),'备份期间配置变化。')
    lifecycle_journal(before,worker,'rename',ident,write,verify)


def node_rename():
    import cluster_transition as transition
    if transition.present():
        from managed_fleet import change_worker
        return change_worker('rename')
    pair=select_cluster()
    if pair is None:
        return
    master,worker=pair
    before=capture(master,worker)
    for row in inv.rows(master.get('nodes/list')):
        print(str(row['id'])+' | '+inv.identifier(row['name']))
    ident=boot.bounded_int(input('节点 ID：').strip(),1,2147483647)
    name=input('新节点名称：').strip()
    print('只修改管理名称；不修改同步范围、连接端点、凭据及用户权限。')
    if input('确认重命名？[YES]：').strip()=='YES':
        rename_node(master,worker,before,ident,name)


def removal_plan(master,workers,ident,*,lab=False):
    a=reg.snap(master,remote=True)
    rows=inv.rows(master.get('nodes/list'))
    require(len(rows)==len(workers) and 1<=len(rows)<=7,'必须核验全部直接节点。')
    require(all(r.get('transitive',False) is False for r in rows),'不支持级联。')
    matches=[r for r in rows if r.get('id')==ident]
    require(len(matches)==1 and type(matches[0].get('enable')) is bool,'目标节点状态异常。')
    target=matches[0]
    require(not any(r.get('nodeId')==ident for r in a[1].values()),'节点仍有关联入站；拒绝删除真实入站。')
    snapshots={}
    for api in workers:
        b=reg.snap(api)
        require(b[0]!=a[0] and b[0] not in snapshots,'面板身份重复。')
        node,tags,address=node_view(master,b[0],lab=lab,paused=not target['enable'] and hashlib.sha256(inv.identifier(target['guid']).encode()).hexdigest()==b[0])
        verify_endpoint(next(r for r in rows if r['id']==node),api,lab=lab)
        if node==ident:
            require(not b[1] and not b[2],'目标从面板仍有入站或用户；拒绝自动移除。')
        snapshots[b[0]]=(node,b)
    require({n for n,_ in snapshots.values()}=={r['id'] for r in rows},'节点覆盖不完整。')
    require(all(r.get('nodeId') in (None,0) or r['nodeId'] in {n for n,_ in snapshots.values()} for r in a[1].values()),'存在悬空入站。')
    return a,snapshots,sorted(r['id'] for r in rows),target['enable']


def remove_empty_mutation(master,workers,ident,before,*,lab=False):
    require(removal_digest(removal_plan(master,workers,ident,lab=lab))==removal_digest(before),'空节点配置发生变化。')
    a,snaps,ids,enabled=before

    if enabled:
        daily.decode(daily.response(master,'POST','nodes/setEnable/'+str(ident),{'enable':False}))
        require(removal_digest(removal_plan(master,workers,ident,lab=lab))==removal_digest((a,snaps,ids,False)),
                '暂停后配置或节点发生变化；停止删除。')
    daily.decode(daily.response(master,'POST','nodes/del/'+str(ident)))
    require(sorted(r['id'] for r in inv.rows(master.get('nodes/list')))==[i for i in ids if i!=ident],'删除节点回读不一致。')
    require(daily.stable(reg.snap(master,remote=True))==daily.stable(a),'删除影响主面板入站或用户。')
    for api in workers:
        b=reg.snap(api)
        require(b[0] in snaps and daily.stable(b)==daily.stable(snaps[b[0]][1]),'删除影响从面板配置。')


def removal_digest(plan):
    a,snaps,ids,enabled=plan
    return boot.digest({'master':daily.stable(a),'peers':{g:[n,daily.stable(b)] for g,(n,b) in snaps.items()},'ids':ids,'enabled':enabled})


def remove_empty(master,workers,ident,*,lab=False):
    before=removal_plan(master,workers,ident,lab=lab)
    a,snaps,ids,enabled=before
    if lab:
        remove_empty_mutation(master,workers,ident,before,lab=True)
        return
    reg.guard()
    with drafts.lock():
        folder=ROOT/a[0]
        cert.private_dir(ROOT)
        cert.private_dir(folder)
        journal=folder/'last-operation.json'
        sync=folder/'sync-control.json'
        for path in (journal,reg.ROOT/a[0]/'last-registration.json'):
            daily.assert_available(path)
        if os.path.lexists(sync):
            record=boot.private_json(sync)
            if record.get('phase')=='paused':
                require(not enabled and record.get('node_id')==ident and record.get('master')==a[0]
                        and record.get('worker') in snaps and snaps[record['worker']][0]==ident,
                        '暂停记录不属于目标空节点。')
            else:
                daily.assert_available(sync)
        for b in [a]+[b for _,b in snaps.values()]:
            daily.assert_available(daily.ROOT/b[0]/'last-operation.json')
        backups=[daily.backup_file(daily.UserAPI(api).backup(),folder) for api in [master,*workers]]
        require(removal_digest(removal_plan(master,workers,ident))==removal_digest(before),'备份期间拓扑变化。')
        state={'phase':'pending','operation':'remove-empty-node','node_id':ident,
               'plan_hash':removal_digest(before),'backups':[str(x) for x in backups]}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        remove_empty_mutation(master,workers,ident,before)
        if os.path.lexists(sync) and boot.private_json(sync).get('phase')=='paused':
            boot.save_to(sync,{'phase':'verified','operation':'removed-empty-node','node_id':ident})
        state['phase']='verified'
        boot.save_to(journal,state)
    print('[通过] 已移除空节点登记；未删除任何实际入站或账号。')


def decommission_plan(before,ident):
    target=next((p for p in peers(before) if p['node']==ident),None)
    require(target is not None,'目标节点未核验。')
    require(bool(target['mapping']) and set(target['mapping'])==set(target['worker'][1])
            and not target['worker'][2],'退役只允许所有实际入站均已受管且从面板无用户。')
    for wi,mi in target['mapping'].items():
        for row in (target['worker'][1][wi],before['master'][1][mi]):
            require(not embedded(row) and row.get('excludeFromSub') is True
                    and row.get('enable') is False,'退役前须已停用、未发布且没有用户的入站。')
            require(inv.integer(row.get('up'))==0 and inv.integer(row.get('down'))==0,
                    '存在历史流量；本工具不自动删除。')
    return target


def decommission_mutation(master,workers,before,ident,*,lab=False,attempts=60):
    target=decommission_plan(before,ident)
    api=next(w for w in workers if reg.snap(w)[0]==target['worker'][0])
    a=before['master']
    expected_a=(a[0],dict(a[1]),a[2])
    expected_workers={p['worker'][0]:(p['worker'][0],dict(p['worker'][1]),p['worker'][2]) for p in peers(before)}
    ids={p['node'] for p in peers(before)}
    def verify():
        for i in range(attempts):
            try:
                actual=reg.snap(master,remote=True)
                matches=daily.stable(actual)==daily.stable(expected_a)
                for w in workers:
                    b=reg.snap(w)
                    matches=matches and b[0] in expected_workers and daily.stable(b)==daily.stable(expected_workers[b[0]])
                matches=matches and {r['id'] for r in inv.rows(master.get('nodes/list'))}==ids
                if matches:
                    return
            except (nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
                pass
            if i+1<attempts:
                time.sleep(1)
        raise ClusterError('退役回读不一致；可能部分删除，禁止自动重试。')
    for wi,mi in sorted(target['mapping'].items()):
        verify()
        node_view(master,target['worker'][0],lab=lab)
        # Master deletion can commit even if the real remote delete failed.
        # Check both physical rows before attempting the next mutation.
        daily.decode(daily.response(master,'POST','inbounds/del/'+str(mi)))
        del expected_a[1][mi]
        del expected_workers[target['worker'][0]][1][wi]
        verify()
        for i in range(attempts):
            try:
                node_view(master,target['worker'][0],lab=lab)
                break
            except (ClusterError,nodes.NodeError,inv.InventoryError):
                if i+1==attempts:
                    raise
                time.sleep(1)
    empty=removal_plan(master,workers,ident,lab=lab)
    remove_empty_mutation(master,workers,ident,empty,lab=lab)


def decommission(master,workers,before,ident,*,lab=False):
    workers=worker_apis(workers)
    decommission_plan(before,ident)
    if lab:
        return decommission_mutation(master,workers,before,ident,lab=True)
    def write():
        decommission_mutation(master,workers,before,ident)
    def verify(state):
        if state is not None:
            require(baseline(capture(master,workers))==baseline(before),'确认后配置变化。')
            state['master_backup']=str(daily.backup_file(daily.UserAPI(master).backup(),ROOT/before['master'][0]))
            require(baseline(capture(master,workers))==baseline(before),'备份期间配置变化。')
            decommission_plan(capture(master,workers),ident)
    lifecycle_journal(before,workers,'decommission',ident,write,verify)


def node_decommission():
    import cluster_transition as transition
    if transition.present():
        from managed_fleet import change_worker
        return change_worker('retire')
    pair=select_cluster()
    if pair is None:
        return
    master,workers=pair
    before=capture(master,workers)
    for p in peers(before):
        print(str(p['node'])+' | '+p['node_address'])
    ident=boot.bounded_int(input('退役节点 ID：').strip(),1,2147483647)
    target=decommission_plan(before,ident)
    print('【不可逆测试退役】删除主从两端以下入站：'+','.join(map(str,target['mapping'].values())))
    print('上游还会清理对应路由、Host、订阅负载均衡引用；不保留远端代理服务。')
    print('仅已停用、未发布、无账号、无历史流量的完整受管空闲测试节点可退役。')
    if input('确认备份全部面板并删除？[输入 DECOMMISSION]：').strip()=='DECOMMISSION':
        decommission(master,workers,before,ident)


def scope_expansion_plan(before,ident,new_tags):
    target=next((p for p in peers(before) if p['node']==ident),None)
    require(target is not None,'目标节点未核验。')
    old=set(target['tags'])
    require(isinstance(new_tags,list) and len(new_tags)==len(set(new_tags)) and
            all(nodes.valid_tag(t) for t in new_tags) and old<set(new_tags),
            '只允许增加明确选择的入站，禁止隐式缩减或全量同步。')
    rows={r['tag']:r for r in target['worker'][1].values()}
    require(set(new_tags)<=set(rows),'新增入站 tag 不存在。')
    for tag in set(new_tags)-old:
        row=rows[tag]
        require(reg.share_strategy(row)==('node','') and not embedded(row),
                '仅允许新纳入无用户、node 分享策略的入站；已有用户或自定义地址需另行迁移。')
    return target


def expand_scope(master,workers,before,ident,tags,*,lab_body=None,attempts=60):
    target=scope_expansion_plan(before,ident,tags)
    rows=inv.rows(master.get('nodes/list'))
    row=next(r for r in rows if r['id']==ident)
    require(row.get('outboundTag') in (None,''),'不自动修改有出站桥接的节点。')
    api=next(w for w in worker_apis(workers) if reg.snap(w)[0]==target['worker'][0])
    body=nodes.connection(api,row['name'],tags) if lab_body is None else dict(lab_body,inboundTags=tags)
    body.update(enable=True,remark=row.get('remark',''))
    body.pop('apiToken',None)
    body['clearApiToken']=False
    require(body.get('address')==row.get('address') and body.get('port')==row.get('port')
            and body.get('basePath')==row.get('basePath'),'登记端点不一致。')
    def write():
        daily.decode(daily.response(master,'POST','nodes/update/'+str(ident),body))
    def check_after():
        for i in range(attempts):
            try:
                after=capture(master,workers,lab=lab_body is not None)
            except (ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
                if i+1==attempts:
                    raise
                time.sleep(1)
                continue
            new=next(p for p in peers(after) if p['node']==ident)
            if set(new['tags'])!=set(tags):
                if i+1==attempts:
                    raise ClusterError('新增范围未生效。')
                time.sleep(1)
                continue
            require(all(new['mapping'].get(k)==v for k,v in target['mapping'].items()),'现有入站映射变化。')
            a=after['master']
            old=before['master']
            require(set(old[1])<=set(a[1]),'现有入站丢失。')
            extra=set(a[1])-set(old[1])
            require(extra==set(new['mapping'].values())-set(target['mapping'].values())
                    and all(not embedded(a[1][i]) for i in extra),'新投影含意外用户或范围。')
            require(daily.stable((a[0],{i:a[1][i] for i in old[1]},a[2]))==daily.stable(old),'已有主面板配置变化。')
            for p in peers(before):
                q=next(x for x in peers(after) if x['node']==p['node'])
                require(daily.stable(q['worker'])==daily.stable(p['worker']),'从面板配置变化。')
                if p['node']!=ident:
                    require(q['mapping']==p['mapping'] and q['tags']==p['tags'] and
                            q['node_address']==p['node_address'],'其他节点范围变化。')
            return after
        raise ClusterError('新增范围未确认。')
    if lab_body is not None:
        write()
        return check_after()
    def verify(state):
        if state is None:
            check_after()
        else:
            require(baseline(capture(master,workers))==baseline(before),'确认后配置变化。')
            state['master_backup']=str(daily.backup_file(daily.UserAPI(master).backup(),ROOT/before['master'][0]))
            require(baseline(capture(master,workers))==baseline(before),'备份期间配置变化。')
    lifecycle_journal(before,workers,'expand-scope',ident,write,verify)


def node_expand():
    import cluster_transition as transition
    if transition.present():
        from managed_fleet import change_worker
        return change_worker('scope')
    pair=select_cluster()
    if pair is None:
        return
    master,workers=pair
    before=capture(master,workers)
    for p in peers(before):
        print(str(p['node'])+' | '+p['node_address'])
    ident=boot.bounded_int(input('目标节点 ID：').strip(),1,2147483647)
    p=next((p for p in peers(before) if p['node']==ident),None)
    require(p is not None,'目标节点不存在。')
    choices=sorted(r['tag'] for r in p['worker'][1].values() if r['tag'] not in p['tags'] and
                   reg.share_strategy(r)==('node','') and not embedded(r))
    if not choices:
        print('没有满足安全条件的新增入站。')
        return
    for i,tag in enumerate(choices,1):
        print(str(i)+'. '+tag)
    tags=sorted(p['tags']+nodes.selection(input('新增入站编号：'),choices))
    scope_expansion_plan(before,ident,tags)
    print('只新增所选无用户入站，保留旧授权；不会自动给用户增加权限。')
    if input('确认扩大同步范围？[YES]：').strip()=='YES':
        expand_scope(master,workers,before,ident,tags)


def node_remove():
    pair=select_cluster()
    if pair is None:
        return
    master,worker=pair
    for row in inv.rows(master.get('nodes/list')):
        print(str(row['id'])+' | '+inv.identifier(row['name']))
    ident=boot.bounded_int(input('待移除空节点 ID：').strip(),1,2147483647)
    workers=worker_apis(worker)
    removal_plan(master,workers,ident)
    print('只允许移除无主面板关联且从面板无入站和用户的空节点；如仍启用则先暂停。上游删除节点会清理其统计基线。')
    if input('确认移除？[YES]：').strip()=='YES':
        remove_empty(master,workers,ident)


def authorization_groups(c):
    """Deterministic batch choices for the exact captured cluster only."""
    rows=c['master'][1]
    remote=remote_ids(c)
    groups={}
    scopes=[('全部',set(rows)),('主节点',set(rows)-remote),('从节点',remote)]
    if len(peers(c))>1:
        scopes.extend(('从节点 '+str(p['node']),set(p['mapping'].values())) for p in peers(c))
    for site,scope in scopes:
        eligible=sorted(i for i in scope if rows[i].get('enable') is True)
        if eligible:
            groups[site]=eligible
        for protocol in sorted(daily.SUPPORTED):
            ids=[i for i in eligible if rows[i].get('protocol')==protocol]
            if ids:
                groups[site+' / '+protocol]=ids
    return groups


def select_authorization(c,*,ask=None):
    ask=input if ask is None else ask
    groups=authorization_groups(c)
    choices=list(groups)
    print('【授权范围】以下批量选项仅包含当前已启用入站，不会授权未来新增节点。')
    for i,name in enumerate(choices,1):
        print(str(i)+'. '+name+' | 入站 ID：'+','.join(map(str,groups[name])))
    print('0. 自定义精确入站 ID')
    value=ask('选择授权范围：').strip()
    if value=='0':
        enabled={i:r for i,r in c['master'][1].items() if r.get('enable') is True}
        return boot.pick(ask('完整入站 ID（逗号分隔）：'),enabled)
    require(value in {str(i) for i in range(1,len(choices)+1)},'授权范围选择无效。')
    return groups[choices[int(value)-1]]


def select_pair():
    master=registry.select_api('主面板')
    if master is None:
        return None
    worker=registry.select_api('已关联从面板')
    if worker is None:
        return None
    return master,worker


def select_cluster():
    import cluster_transition as transition
    if transition.present():
        return transition.connected()
    master=registry.select_api('主面板')
    if master is None:
        return None
    rows=inv.rows(master.get('nodes/list'))
    require(1<=len(rows)<=7 and all(r.get('transitive',False) is False for r in rows),
            '仅支持一至七个直接从面板。')
    result=[]
    for i in range(len(rows)):
        api=registry.select_api('从面板 '+str(i+1)+'/'+str(len(rows)))
        if api is None:
            return None
        result.append(api)
    return master,result[0] if len(result)==1 else result


def cluster_users():
    from cluster_transition import present, connected
    print('【主从集中用户管理】独立测试环境；只向主面板提交写入。')
    pair=connected() if present() else select_cluster()
    if pair is None:
        return
    master,worker=pair
    while True:
        before=capture(master,worker)
        print('\n1. 用户列表\n2. 新增用户及授权\n3. 修改共享配额及有效期\n4. 启用/禁用\n5. 修改精确授权\n6. 查看用户主面板流量统计\n7. 导出统一订阅配置\n8. 重置已停用用户流量（测试）\n9. 删除已停用用户（测试）\n10. 重置耗尽配额并恢复（测试）\n0. 返回')
        choice=input('请选择：').strip()
        if choice=='0':
            return
        if choice=='1':
            daily.show_users(daily.UserAPI(master))
            continue
        if choice=='7':
            from unified_profile import export_profile
            export_profile(master,worker,before)
            continue
        if choice not in ('2','3','4','5','6','8','9','10'):
            print('无效选项。')
            continue
        email=boot.name(input('用户标识：').strip())
        if choice=='6':
            import json
            print(json.dumps(quota_report(before,email),ensure_ascii=False,indent=2))
            print('仅采用主面板计数，禁止叠加从面板全局投影。共享配额依赖同步；实际部署必须另行验收。')
            continue
        from cluster_transition import user_guard
        user_guard(master,worker)
        for i,row in sorted(before['master'][1].items()):
            print(str(i)+' | '+('从节点 '+str(row['nodeId']) if row.get('nodeId') else '主节点')+' | '+row['protocol']+' | '+str(row['port']))
        if choice=='2':
            op='add'
            target=select_authorization(before)
            protocols=[daily.eligible(before['master'][1][i]) for i in target]
            quota,days,reset,day=daily.policy_input()
            expected=boot.payload(email,target,protocols,quota,days,reset,day)['client']
        else:
            require(email in before['au'],'用户不存在。')
            target=daily.links(before['au'][email])
            if choice=='3':
                op='edit'
                quota,days,reset,day=daily.policy_input()
                expected={'totalGB':quota*1024**3,'expiryTime':int(time.time()*1000)+days*86400000 if days else 0,
                          'trafficReset':reset,'trafficResetDay':day}
            elif choice=='4':
                option=input('1 启用 / 2 禁用：').strip()
                require(option in ('1','2'),'无效选项。')
                op='enable' if option=='1' else 'disable'
                expected={'enable':option=='1'}
            elif choice in ('8','9','10'):
                op={'8':'reset','9':'delete','10':'reset-restore'}[choice]
                expected={'enable':True} if op=='reset-restore' else {}
                if op=='delete':
                    target=[]
                print('此操作不可通过自动回退恢复历史流量或账号。')
                if op=='reset-restore':
                    print('明确恢复已耗尽配额用户；即使此前由管理员手动禁用，也将重新启用。')
                else:
                    print('确认已停用用户且客户端已断开；普通重置保持禁用，删除移除全部受管账号。')
            else:
                op='permissions'
                expected={}
                target=select_authorization(before)
        precheck(before,email,op,expected,target)
        print('操作：'+op+'；授权入站：'+','.join(map(str,target))+'。')
        if choice in ('2','3'):
            print('主面板共享配额 GiB：'+str(quota)+'；有效天数：'+str(days)+'；周期：'+reset)
        print('只在可重装测试面板执行；主从备份、实际回读，非原子同步。禁止并行编辑。')
        if input('确认执行？[YES]：').strip()=='YES':
            execute(master,worker,before,email,op,expected,target)
