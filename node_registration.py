"""Explicitly enabled node registration on independent disposable test panels.

No disabled-create assumption. No remote user mutations, no auto-delete or
automatic rollback. A real upstream contract lab exercises selected import.
"""
import hashlib
import os
import pathlib
import time

import bootstrap_client as boot
import certificate as cert
import daily_users as users
import existing_inventory as inv
import inbound_drafts as drafts
import node_planning as nodes
import panel_install

ROOT=pathlib.Path('/var/backups/vps-manager/node-registration')
MAX_USERS=20


def require(value,message):
    if not value:
        raise nodes.NodeError(message)


def snap(api,*,remote=False):
    return users.snapshot(users.UserAPI(api),read_remote=remote,allow_empty=True)


def validated_users(api,snapshot,*,allow_unattached=False):
    require(len(snapshot[2])<=MAX_USERS,'超过独立测试面板用户数量上限。')
    records={}
    for email in sorted(snapshot[2]):
        detail=users.detail(users.UserAPI(api),email,snapshot)
        require(allow_unattached or bool(users.links(detail)),'存在无关联客户端；请先人工核对。')
        users.membership(snapshot,email,detail)
        records[email]=detail
    return records


def share_strategy(row):
    strategy=row.get('shareAddrStrategy')
    address=row.get('shareAddr')
    require(strategy in ('node','listen','custom') and isinstance(address,str),
            '分享地址策略字段缺失或不受支持。')
    if strategy=='custom':
        cert.domain_name(address)
    return strategy,address


def verify_share_addresses(master_row,worker_row):
    require(share_strategy(master_row)==share_strategy(worker_row),
            '主从入站分享地址策略不一致；上游集中写入可能覆盖从节点域名。请先在主面板核对并恢复原分享地址策略。')


def prepare(master,worker,tags,existing=None,*,migrate_custom=False):
    a=snap(master,remote=True) if existing is not None else snap(master)
    b=snap(worker)
    require(a[0]!=b[0],'主从面板实例相同。')
    previous=[] if existing is None else existing['peers']
    if existing is not None:
        require(users.stable(a)==users.stable(existing['master']),'主面板与已核验拓扑不一致。')
        require(len(previous)<7 and b[0] not in {p['worker'][0] for p in previous},'从面板数量超限或已存在。')
    require(not set(a[2])&set(b[2]) and not any(set(p['bu'])&set(b[2]) for p in previous),
            '存在同名用户；不自动合并。')
    require(bool(tags) and len(tags)==len(set(tags)) and all(nodes.valid_tag(t) for t in tags),'同步范围无效。')
    # The same user must not be split between selected and excluded inbounds.
    # Inbound ID is local to its owning panel; never compare IDs across panels.
    tag_to_id={}
    for i,row in b[1].items():
        tag=row.get('tag')
        require(nodes.valid_tag(tag) and tag not in tag_to_id,'从面板入站 tag 重复或无效。')
        tag_to_id[tag]=i
    require(set(tags)<=set(tag_to_id),'选择的 tag 已不存在。')
    selected={tag_to_id[t]:t for t in tags}
    # v3.12.0 creates the central projection with node/empty. A later
    # client mutation can push that value back into the worker. Never adopt
    # a custom or listen strategy silently.
    require(all(share_strategy(b[1][i])==('node','') or
                (migrate_custom and share_strategy(b[1][i])[0]=='custom') for i in selected),
            '只允许 node/空，或明确启用自定义域名保留迁移；listen 暂不支持。')
    a_users=validated_users(master,a)
    b_users=validated_users(worker,b)
    for field in users.AUTH:
        left={d['client'].get(field) for d in a_users.values()}-{None,''}
        for p in previous:
            left|={d['client'].get(field) for d in p['bu'].values()}-{None,''}
        right={d['client'].get(field) for d in b_users.values()}-{None,''}
        require(not left&right,'不同面板存在相同认证或订阅标识；禁止自动关联。')
    imported={}
    for email,detail in b_users.items():
        ids=set(users.links(detail))
        if ids&set(selected):
            require(ids<=set(selected),'同一用户同时关联选中及未选入站；暂不自动拆分。')
            imported[email]={'ids':sorted(ids),'hash':boot.client_digest(detail['client'])}
    require(len(a_users)+len(imported)<=MAX_USERS,'同步后的用户数量超限。')
    return {'master':a,'worker':b,'selected':selected,'imported':imported,
            'existing_nodes':sorted(p['node'] for p in previous),'migrate_custom':migrate_custom,
            'existing_baseline':None if existing is None else __import__('cluster_users').baseline(existing),
            'digest':boot.digest({'master':users.stable(a),'worker':users.stable(b),
                                  'selected':selected,'imported':imported,'migrate_custom':migrate_custom,
                                  'existing':None if existing is None else __import__('cluster_users').baseline(existing)})}


def matching_node(master,ident,name,tags,worker_guid,*,allow_lab=False,existing_nodes=()):
    rows=inv.rows(master.get('nodes/list'))
    require(len(rows)==1+len(existing_nodes) and {r.get('id') for r in rows}==set(existing_nodes)|{ident},'主面板出现计划外节点。')
    row=next(r for r in rows if r.get('id')==ident)
    require(row.get('name')==name and row.get('enable') is True
            and row.get('inboundSyncMode')=='selected'
            and isinstance(row.get('inboundTags'),list) and set(row['inboundTags'])==set(tags)
            and row.get('scheme')=='https' and
            ((row.get('tlsVerifyMode')=='verify' and row.get('allowPrivateAddress') is False)
             or (allow_lab and row.get('tlsVerifyMode')=='pin' and row.get('allowPrivateAddress') is True)),
            '节点回读与明确授权的同步范围不同。')
    guid=row.get('guid')
    if not guid:
        return False
    require(hashlib.sha256(inv.identifier(guid).encode()).hexdigest()==worker_guid,'实际同步面板实例与从面板不符。')
    return row.get('status')=='online'


def projection_map(rows,selected,worker_rows,ident):
    mapping={}
    for i,r in rows.items():
        require(r.get('nodeId')==ident,'出现其他节点的远程入站。')
        tag=r.get('tag')
        matches=[wi for wi,t in selected.items() if tag in (t,'n'+str(ident)+'-'+t)]
        require(len(matches)==1 and matches[0] not in mapping,'出现未选或不明确的远程入站。')
        wi=matches[0]
        expected=worker_rows[wi]
        require(all(r.get(k)==expected.get(k) for k in ('protocol','port','enable')),
                '远程入站协议、端口或启用状态不同。')
        mapping[wi]=i
    return mapping


def verify_sync(master,worker,plan,ident,name,*,attempts=60,allow_lab=False):
    a,b=plan['master'],plan['worker']
    selected=plan['selected']
    expected_names=set(a[2])|set(plan['imported'])
    for attempt in range(attempts):
        online=matching_node(master,ident,name,list(selected.values()),b[0],allow_lab=allow_lab,existing_nodes=plan.get('existing_nodes',()))
        # Lightweight queries first; incomplete snapshot during sync is not yet success.
        options=inv.rows(master.get('inbounds/options'))
        remote={r['id']:r for r in options if r.get('nodeId')==ident}
        mapping=projection_map(remote,selected,b[1],ident)
        reported={r['email'] for r in inv.rows(master.get('clients/list'))}
        require(reported<=expected_names,'主面板导入了未经选定范围的用户。')
        if online and set(mapping)==set(selected) and reported==expected_names:
            actual=snap(master,remote=True)
            require(actual[0]==a[0],'主面板实例变化。')
            local={i:r for i,r in actual[1].items() if r.get('nodeId')!=ident}
            original={email:r for email,r in actual[2].items() if email in a[2]}
            require(users.stable((a[0],local,original))==users.stable(a),'已有主面板用户或本地入站发生变化。')
            actual_remote={i:r for i,r in actual[1].items() if r.get('nodeId')==ident}
            actual_map=projection_map(actual_remote,selected,b[1],ident)
            require(actual_map==mapping,'同步期间入站映射变化。')
            for wi,mi in actual_map.items():
                if plan.get('migrate_custom') and share_strategy(b[1][wi])[0]=='custom':
                    require(share_strategy(actual[1][mi]) in (('node',''),share_strategy(b[1][wi])),
                            '未知分享地址投影，拒绝迁移。')
                else:
                    verify_share_addresses(actual[1][mi],b[1][wi])
            require(set(actual[2])==expected_names,'同步期间用户集合变化。')
            for email,expect in plan['imported'].items():
                d=users.detail(users.UserAPI(master),email,actual)
                require(users.links(d)==sorted(mapping[i] for i in expect['ids']),'导入用户的实际入站授权不同。')
                require(boot.client_digest(d['client'])==expect['hash'],'导入用户的认证或策略不同。')
                users.membership(actual,email,d)
            require(users.stable(snap(worker))==users.stable(b),'从面板现有配置发生变化。')
            return
        if attempt+1<attempts:
            time.sleep(1)
    raise nodes.NodeError('同步在检查期限内未达到完整预期；禁止自动重试注册。')


def align_custom(master,worker,plan,ident,*,attempts=60):
    """Align only the new central projection to the existing worker custom domain.
    Native full-inbound update is unavoidable; strictly compare all other fields.
    """
    if not plan.get('migrate_custom'):
        return
    original=plan['worker']
    before=snap(master,remote=True)
    remote={i:r for i,r in before[1].items() if r.get('nodeId')==ident}
    mapping=projection_map(remote,plan['selected'],original[1],ident)
    require(set(mapping)==set(plan['selected']),'自定义地址迁移投影不完整。')
    current=before
    for wi,mi in sorted(mapping.items()):
        desired=share_strategy(original[1][wi])
        if desired[0]!='custom':
            continue
        row=current[1][mi]
        if share_strategy(row)==desired:
            continue
        require(share_strategy(row)==('node',''),'自定义迁移只接受默认 node/空投影。')
        require(users.stable(snap(worker))==users.stable(original),'迁移前从面板配置变化。')
        fields=('remark','protocol','port','listen','excludeFromSub','subSortIndex','total','expiryTime',
                'trafficReset','trafficResetDay','disableFlow','settings','streamSettings','sniffing',
                'enable','tag','preserveClientTraffic')
        require(all(k in row for k in fields if k!='preserveClientTraffic'),'入站更新字段不完整。')
        body={k:row[k] for k in fields if k in row}
        for k in ('settings','streamSettings','sniffing'):
            if isinstance(body[k],dict):
                import json
                body[k]=json.dumps(body[k],separators=(',',':'))
        body.update(shareAddrStrategy=desired[0],shareAddr=desired[1])
        expected=(current[0],dict(current[1]),current[2])
        expected[1][mi]=dict(row,shareAddrStrategy=desired[0],shareAddr=desired[1])
        users.decode(users.response(master,'POST','inbounds/update/'+str(mi),body))
        for i in range(attempts):
            try:
                after=snap(master,remote=True)
                wb=snap(worker)
                if users.stable(after)==users.stable(expected) and users.stable(wb)==users.stable(original):
                    current=after
                    break
            except (nodes.NodeError,users.UserError,inv.InventoryError,boot.ClientError):
                pass
            if i+1==attempts:
                raise nodes.NodeError('自定义域名迁移回读失败；禁止自动重试或覆盖。')
            time.sleep(1)
    for wi,mi in mapping.items():
        verify_share_addresses(current[1][mi],original[1][wi])


def guard():
    cert.root_required()
    from managed_panel import STATE as managed_state
    from subscription import STATE as substate
    from cert_reload import STATE as reloadstate
    require(not any(os.path.lexists(p) for p in (boot.STATE,managed_state,substate,reloadstate,panel_install.RESULT)),
            '本机有单机受管自动化状态，暂不允许在此执行主从注册。')


def send(master,worker,name,tags):
    # Never rely on a false boolean in upstream Create. A registration is
    # deliberately enabled and may sync immediately.
    body=nodes.connection(worker,name,tags)
    require(bool(body['inboundTags']),'拒绝空同步范围。')
    body['enable']=True
    return users.decode(users.response(master,'POST','nodes/add',body))


def pause_if_known(master,ident,name,tags,worker_guid):
    # Best effort only. No search by name and no retry after unknown add.
    if ident is None:
        return
    rows=inv.rows(master.get('nodes/list'))
    match=[r for r in rows if r.get('id')==ident and r.get('name')==name
           and r.get('inboundSyncMode')=='selected' and isinstance(r.get('inboundTags'),list)
           and set(r['inboundTags'])==set(tags)]
    if len(match)!=1:
        return
    row=match[0]
    if row.get('guid') and hashlib.sha256(inv.identifier(row['guid']).encode()).hexdigest()!=worker_guid:
        return
    users.decode(users.response(master,'POST','nodes/setEnable/'+str(ident),{'enable':False}))
    after=[r for r in inv.rows(master.get('nodes/list')) if r.get('id')==ident]
    require(len(after)==1 and after[0].get('enable') is False,'暂停同步未确认。')
    print('[保护] 已确认暂停新节点同步；已导入配置仍存在，需人工检查。')


def execute(master,worker,name,tags,plan,existing_apis=None,*,transition=False):
    if transition=='fleet':
        from managed_fleet import registration_guard
    elif transition is True:
        from cluster_transition import registration_guard
        require(not existing_apis,'首次迁移仅允许一个从机。')
    else:
        require(transition is False,'未知迁移模式。')
        guard()
        registration_guard=None
    if registration_guard:
        registration_guard(master,worker,name,tags,plan)
    with drafts.lock():
        if registration_guard:
            registration_guard(master,worker,name,tags,plan)
        cert.private_dir(ROOT)
        folder=ROOT/plan['master'][0]
        cert.private_dir(folder)
        journal=folder/'last-registration.json'
        users.assert_available(journal)
        import cluster_users as cluster
        def fresh():
            old=cluster.capture(master,existing_apis) if existing_apis else None
            return prepare(master,worker,tags,existing=old,migrate_custom=plan.get('migrate_custom',False))
        cluster_folder=cluster.ROOT/plan['master'][0]
        for path in (cluster_folder/'last-operation.json',cluster_folder/'sync-control.json'):
            users.assert_available(path)
        for snap_ in [plan['master'],plan['worker']]+[p['worker'] for p in (cluster.capture(master,existing_apis)['peers'] if existing_apis else [])]:
            users.assert_available(users.ROOT/snap_[0]/'last-operation.json')
        require(fresh()['digest']==plan['digest'],'确认后面板配置发生变化。')
        # Back up each authenticated panel through its own API, never the
        # administrator's unrelated local SQLite file.
        ma=users.backup_file(users.UserAPI(master).backup(),folder)
        wb=users.backup_file(users.UserAPI(worker).backup(),folder)
        old_peers=cluster.capture(master,existing_apis)['peers'] if existing_apis else []
        old_backups=[users.backup_file(users.UserAPI(w).backup(),folder) for w in (existing_apis or [])]
        require(fresh()['digest']==plan['digest'],'备份期间面板配置变化。')
        state={'phase':'pending','master':plan['master'][0],'worker':plan['worker'][0],
               'name':name,'tags':list(tags),'plan_hash':plan['digest'],
               'master_backup':str(ma),'worker_backup':str(wb),'existing_backups':[str(x) for x in old_backups],'node_id':None}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        ident=None
        try:
            view=send(master,worker,name,tags)
            require(isinstance(view,dict),'节点创建结果未知。')
            ident=inv.integer(view.get('id'),1)
            state['node_id']=ident
            boot.save_to(journal,state)
            verify_sync(master,worker,plan,ident,name)
            align_custom(master,worker,plan,ident)
            for attempt in range(60):
                try:
                    checked=cluster.capture(master,[*(existing_apis or []),worker])
                    break
                except (cluster.ClusterError,nodes.NodeError,users.UserError,inv.InventoryError,boot.ClientError):
                    if attempt==59:
                        raise
                    time.sleep(1)
            if existing_apis:
                retained={p['worker'][0]:p for p in checked['peers'] if p['node']!=ident}
                require(set(retained)=={p['worker'][0] for p in old_peers},'原节点集合变化。')
                for p in old_peers:
                    require(users.stable(retained[p['worker'][0]]['worker'])==users.stable(p['worker']), '原从面板配置变化。')
            state['phase']='verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 注册可能部分生效；禁止自动重试、删除或恢复数据库。')
            try:
                pause_if_known(master,ident,name,tags,plan['worker'][0])
            except Exception:
                print('[警告] 无法确认同步暂停；请通过主面板检查。')
            raise
    print('[通过] 实际节点、指定入站及导入用户关联回读一致。真实代理认证、跨节点配额及订阅仍需验收。')


def register(master,worker,name,tags):
    guard()
    migration=input('是否保留现有 custom 分享域名并同步到主面板投影？[YES/默认否]：').strip()=='YES'
    plan=prepare(master,worker,tags,migrate_custom=migration)
    print('【隔离测试注册】注册后立即启用同步。真实 v3.12.0 测试已证实 enable=false 也可能启用。')
    print('选定入站：'+str(len(plan['selected']))+'；可能导入用户：'+str(len(plan['imported']))+'。')
    print('双方数据库备份；不合并同名用户，不接管旧单机自动化状态。')
    print('仅可重装、完全独立测试主从面板；确认从面板 HTTPS 入口已受控，不修改现有生产 VPS。')
    if input('确认注册并立即同步？[输入 YES]：').strip()!='YES':
        print('[取消]')
        return
    execute(master,worker,name,tags,plan)


def register_additional():
    import cluster_users as cluster
    import cluster_transition as transition
    if transition.present():
        from managed_fleet import add_worker
        return add_worker()
    guard()
    pair=cluster.select_cluster()
    if pair is None:
        return
    master,existing=pair
    apis=cluster.worker_apis(existing)
    before=cluster.capture(master,apis)
    worker=cluster.registry.select_api('新从面板')
    if worker is None:
        return
    name=input('新从节点名称：').strip()
    nodes.connection(worker,name)
    print('将向已核验的主面板发送新从面板 Token 进行不保存的 HTTPS 探测。')
    if input('确认探测？[YES]：').strip()!='YES':
        return
    nodes.health_probe(nodes.probe(master,'nodes/test',worker,name))
    options=nodes.options(worker.get('inbounds/options'),direct=True)
    tags=nodes.compare_options(options,nodes.options(nodes.probe(master,'nodes/inbounds',worker,name),direct=False))
    for i,tag in enumerate(tags,1):
        print(str(i)+'. '+tag+' / '+options[tag][0])
    selected=nodes.selection(input('同步入站编号（英文逗号分隔）：'),tags)
    migration=input('是否保留现有 custom 分享域名并同步到主面板投影？[YES/默认否]：').strip()=='YES'
    plan=prepare(master,worker,selected,existing=before,migrate_custom=migration)
    print('将添加独立测试从节点，保留所有现有节点及授权；备份全部面板。')
    if input('确认注册？[YES]：').strip()=='YES':
        execute(master,worker,name,selected,plan,existing_apis=apis)
