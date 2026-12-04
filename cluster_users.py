"""Guarded master-only user management, one directly registered worker.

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
OPS=('add','edit','enable','disable','permissions','reset','delete')


class ClusterError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise ClusterError(message)


def node_view(master,worker_guid,*,lab=False,paused=False):
    rows=inv.rows(master.get('nodes/list'))
    require(len(rows)==1,'本版仅支持一个直接从面板，无级联。')
    n=rows[0]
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
    remote={i:r for i,r in a[1].items() if r.get('nodeId') not in (None,0)}
    mapping=reg.projection_map(remote,selected,b[1],ident)
    require(set(mapping)==set(selected),'远程投影未完整同步。')
    return mapping


def capture(master,worker,*,lab=False,paused=False):
    a=reg.snap(master,remote=True)
    b=reg.snap(worker)
    require(a[0]!=b[0],'同一面板不能作为主从。')
    ident,tags,address=node_view(master,b[0],lab=lab,paused=paused)
    if not lab:
        require(address==worker.host,'主面板登记的从节点域名与已核验的从面板连接域名不同。')
    mapping=mapping_for(a,b,ident,tags)
    au=reg.validated_users(master,a)
    bu=reg.validated_users(worker,b,allow_unattached=True)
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
    # Reject credential reuse between distinct identities, even on excluded inbounds.
    for field in daily.AUTH:
        owner={}
        for records in (au,bu):
            for email,d in records.items():
                value=d['client'].get(field)
                if value:
                    require(value not in owner or owner[value]==email,'跨面板认证或订阅标识冲突。')
                    owner[value]=email
    require(node_view(master,b[0],lab=lab,paused=paused)==(ident,tags,address),'读取期间节点范围或地址变化。')
    return {'master':a,'worker':b,'au':au,'bu':bu,'mapping':mapping,'node':ident,'tags':tags,'node_address':address}


def baseline(c,exclude=None):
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
            if email not in after['au'] and email not in after['bu']:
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
        if op=='reset':
            require(record.get('enable') is False,'重置意外启用了用户。')
            totals=[inv.integer(d.get('usedTraffic'))]
            if email in after['bu']:
                totals.append(inv.integer(after['bu'][email].get('usedTraffic')))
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
    require(op!='add' or (email not in c['au'] and email not in c['bu']
                          and len(c['au'])<MAX_USERS and len(c['bu'])<MAX_USERS),'账号已存在或用户数量超限。')
    require(op=='add' or email in c['au'],'用户不存在。')
    if op in ('reset','delete'):
        require(expected=={},'重置或删除不得附带策略变更。')
        d=c['au'][email]
        require(d['client'].get('enable') is False,'请先禁用用户并确认主从同步。')
        # Upstream resets may revive a quota-disabled account. Reject
        # exhausted or expired users rather than guess the disable reason.
        if op=='reset':
            quota=inv.integer(d['client'].get('totalGB'))
            used=inv.integer(d.get('usedTraffic'))
            expiry=d['client'].get('expiryTime')
            require(type(expiry) is int and (expiry==0 or expiry>int(time.time()*1000)),
                    '到期或相对有效期用户暂不支持重置。')
            require(quota==0 or used<quota,'配额耗尽用户可能被上游自动启用，暂不支持此操作。')
            require(target==daily.links(d),'重置不得改变授权。')
            if email in c['bu']:
                require(c['bu'][email]['client'].get('enable') is False,'从面板用户未禁用。')
        else:
            require(not target,'删除后的授权必须为空。')
            if email in c['bu']:
                require(bool(daily.links(c['bu'][email])),'从面板存在脱离入站的残留账号，暂不自动删除。')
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
    elif op in ('reset','delete'):
        api.write(op,email,None)
    else:
        api.write('edit',email,expected)
    return verify(op,expected,target)


def reset_counters(c,email):
    return tuple(inv.integer(records[email].get('usedTraffic')) if email in records else None
                 for records in (c['au'],c['bu']))


def execute(master,worker,before,email,op,expected,target):
    reg.guard()
    precheck(before,email,op,expected,target)
    with drafts.lock():
        cert.private_dir(ROOT)
        folder=ROOT/before['master'][0]
        cert.private_dir(folder)
        journal=folder/'last-operation.json'
        daily.assert_available(journal)
        daily.assert_available(folder/'sync-control.json')
        daily.assert_available(reg.ROOT/before['master'][0]/'last-registration.json')
        for s in (before['master'],before['worker']):
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        fresh=capture(master,worker)
        require(baseline(fresh)==baseline(before),'确认后配置已变化。')
        precheck(fresh,email,op,expected,target)
        api=daily.UserAPI(master)
        ma=daily.backup_file(api.backup(),folder)
        wb=daily.backup_file(daily.UserAPI(worker).backup(),folder)
        fresh=capture(master,worker)
        require(baseline(fresh)==baseline(before),'备份期间配置已变化。')
        precheck(fresh,email,op,expected,target)
        if op=='reset':
            require(reset_counters(fresh,email)==reset_counters(before,email),'用户流量仍在变化，拒绝重置。')
        state={'phase':'pending','master':before['master'][0],'worker':before['worker'][0],
               'operation':op,'target_hash':hashlib.sha256(email.encode()).hexdigest(),
               'master_backup':str(ma),'worker_backup':str(wb),
               'plan_hash':boot.digest({'fields':expected,'ids':target})}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        try:
            after=mutations(api,before,email,op,expected,target,
                            lambda o,e,t:verify_result(master,worker,before,email,o,e,t))
            state['phase']='verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 主从写入结果可能不完整；保留 pending，禁止自动重试。请核查两台服务器。')
            raise
    print('[通过] 主面板及真实从面板的账号策略和入站关联回读一致。')
    return after


def sync_mutation(master,worker,before,*,pause,lab=False,attempts=60):
    """One fixed write to the master, then read-only exact configuration checks."""
    ident=inv.integer(before['node'],1)
    daily.decode(daily.response(master,'POST','nodes/setEnable/'+str(ident),{'enable':not pause}))
    for attempt in range(attempts):
        try:
            after=capture(master,worker,lab=lab,paused=pause)
        except (ClusterError,nodes.NodeError,daily.UserError,inv.InventoryError,boot.ClientError):
            if attempt+1==attempts:
                raise
            time.sleep(1)
            continue
        require(baseline(after)==baseline(before),'暂停/恢复后用户、入站或映射发生变化。')
        return after
    raise ClusterError('节点状态未确认。')


def sync_control_execute(master,worker,before,*,pause):
    reg.guard()
    with drafts.lock():
        cert.private_dir(ROOT)
        folder=ROOT/before['master'][0]
        cert.private_dir(folder)
        journal=folder/'sync-control.json'
        daily.assert_available(folder/'last-operation.json')
        daily.assert_available(reg.ROOT/before['master'][0]/'last-registration.json')
        for s in (before['master'],before['worker']):
            daily.assert_available(daily.ROOT/s[0]/'last-operation.json')
        digest=baseline(before)
        if pause:
            daily.assert_available(journal)
        else:
            require(os.path.lexists(journal),'没有本工具确认的暂停记录，拒绝自动恢复。')
            prev=boot.private_json(journal)
            require(prev.get('phase')=='paused' and prev.get('plan_hash')==digest
                    and prev.get('master')==before['master'][0] and prev.get('worker')==before['worker'][0]
                    and prev.get('node_id')==before['node'],'暂停记录不匹配或配置已变化，需人工检查。')
        require(baseline(capture(master,worker,paused=not pause))==digest,'确认后配置变化。')
        ma=daily.backup_file(daily.UserAPI(master).backup(),folder)
        wb=daily.backup_file(daily.UserAPI(worker).backup(),folder)
        require(baseline(capture(master,worker,paused=not pause))==digest,'备份期间配置变化。')
        state={'phase':'pending','operation':'pause' if pause else 'resume',
               'master':before['master'][0],'worker':before['worker'][0],
               'node_id':before['node'],'plan_hash':digest,
               'master_backup':str(ma),'worker_backup':str(wb)}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        try:
            sync_mutation(master,worker,before,pause=pause)
            state['phase']='paused' if pause else 'verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 同步状态可能已变化；保留 pending，禁止自动重试。')
            raise
    print('[通过] 主从同步已'+('暂停；从节点已有代理服务可能继续运行。' if pause else '恢复；配置回读一致。'))


def node_sync_control():
    print('【主从同步暂停/恢复】仅独立可重装测试面板；不停止从节点代理服务。')
    pair=select_pair()
    if pair is None:
        return
    master,worker=pair
    rows=inv.rows(master.get('nodes/list'))
    require(len(rows)==1 and type(rows[0].get('enable')) is bool,'仅支持一个直接从节点。')
    pause=rows[0]['enable']
    before=capture(master,worker,paused=not pause)
    reg.guard()
    print('操作：'+('暂停同步' if pause else '恢复同步')+'；节点 ID：'+str(before['node']))
    print('暂停期间无法保证全局配额/权限实时同步；从节点代理连接可能继续。')
    print('仅恢复本工具暂停且配置未变的节点；双方备份，禁止并行编辑。')
    if input('确认执行？[YES]：').strip()=='YES':
        sync_control_execute(master,worker,before,pause=pause)


def authorization_groups(c):
    """Deterministic batch choices for the exact captured cluster only."""
    rows=c['master'][1]
    remote=set(c['mapping'].values())
    groups={}
    for site,scope in (('全部',set(rows)),('主节点',set(rows)-remote),('从节点',remote)):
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


def cluster_users():
    print('【主从集中用户管理】独立测试环境；只向主面板提交写入。')
    pair=select_pair()
    if pair is None:
        return
    master,worker=pair
    while True:
        before=capture(master,worker)
        print('\n1. 用户列表\n2. 新增用户及授权\n3. 修改共享配额及有效期\n4. 启用/禁用\n5. 修改精确授权\n6. 查看用户主面板流量统计\n7. 导出统一订阅配置\n8. 重置已停用用户流量（测试）\n9. 删除已停用用户（测试）\n0. 返回')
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
        if choice not in ('2','3','4','5','6','8','9'):
            print('无效选项。')
            continue
        email=boot.name(input('用户标识：').strip())
        if choice=='6':
            import json
            print(json.dumps(quota_report(before,email),ensure_ascii=False,indent=2))
            print('仅采用主面板计数，禁止叠加从面板全局投影。共享配额依赖同步；Trojan 隔离测试已通过实际超额停用，断网和其他协议仍需验收。')
            continue
        reg.guard()
        for i,row in sorted(before['master'][1].items()):
            print(str(i)+' | '+('从节点' if row.get('nodeId') else '主节点')+' | '+row['protocol']+' | '+str(row['port']))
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
            elif choice in ('8','9'):
                op='reset' if choice=='8' else 'delete'
                expected={}
                if op=='delete':
                    target=[]
                print('此操作不可通过自动回退恢复历史流量或账号。')
                print('确认已停用用户且客户端已断开；重置保持禁用，删除移除两端账号。')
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
