"""仅为本工具初始化的本地测试面板协调证书变更与服务重启。"""
import hashlib
import os
import pathlib
import re
import sys
import time

import bootstrap_client as boot
import certificate as cert
import inbound_drafts as drafts
import panel_install as panel
import subscription as sub
import system_init

STATE=pathlib.Path('/etc/vps-manager/cert-reload.json')
UNITDIR=pathlib.Path('/etc/systemd/system')
NAME='vps-manager-cert-reload'
SCRIPT=pathlib.Path(__file__).resolve()


class ReloadError(Exception):
    pass


def folder(domain):
    return cert.CONFIG/'live'/cert.domain_name(domain)


def pair(domain):
    d=folder(domain)
    return str(d/'fullchain.pem'),str(d/'privkey.pem')


def require_pair(actual,domain):
    if tuple(actual)!=pair(domain):
        raise ReloadError('证书绑定路径与本工具管理目录不一致。')


def catalog(*,allow_migrating=False):
    import worker_entry as worker
    import cluster_transition as transition
    if os.path.lexists(transition.STATE):
        return transition.catalog()
    if os.path.lexists(worker.STATE):
        return worker_catalog()
    info=drafts.private_record()
    api=drafts.API(info,allow_settings=True)
    state=boot.private_json(boot.STATE)
    preview=boot.private_json(sub.STATE)
    if (state.get('phase')!='activated' or state.get('pending') is not None
        or state.get('enabled')!=state.get('ids') or preview.get('phase')!='local-preview'):
        raise ReloadError('仅支持已完成初始用户及本地订阅预览的测试面板。')
    import managed_panel as managed
    multi=managed.present()
    if multi:
        snap,_=managed.inspect(allow_migrating=allow_migrating)
        rows=snap[1]
        ids=[i for i,r in rows.items() if r['enable']]
        client_hash=None
    else:
        rows=boot.draft_catalog(api,allow_published=True)
        ids=state['ids']
        boot.one_client(api,state['email'])
        record=boot.attached(api,state['email'],ids)
        client_hash=boot.client_digest(record)
        if client_hash!=state.get('client_hash') or record.get('enable') is not True:
            raise ReloadError('初始用户已改变或禁用。')
        boot.check_membership(rows,record,ids)
    settings=sub.read_settings(api)
    keys=preview.get('settings_keys')
    if (not isinstance(keys,list) or any(k not in settings for k in keys)
        or boot.digest({k:settings[k] for k in keys})!=preview.get('settings_hash')):
        raise ReloadError('订阅设置已经改变。')
    panel_domain=cert.domain_name(info['domain'])
    sub_domain=cert.domain_name(preview['domain'])
    if (settings.get('webListen')!='127.0.0.1' or settings.get('webPort')!=2053
        or str(settings.get('webBasePath','')).strip('/')!=info['base_path']
        or settings.get('subListen')!='127.0.0.1' or settings.get('subPort')!=2096
        or settings.get('subEnable') is not True or settings.get('subDomain')!=sub_domain):
        raise ReloadError('面板或订阅监听不再符合本地测试模式。')
    require_pair((settings.get('webCertFile'),settings.get('webKeyFile')),panel_domain)
    require_pair((settings.get('subCertFile'),settings.get('subKeyFile')),sub_domain)
    domains={panel_domain,sub_domain}
    ports=set()
    for i,row in rows.items():
        if not multi and (row['enable']!=(i in ids) or (i not in ids and not row['excludeFromSub'])
            or boot.config_hash(dict(row,excludeFromSub=True))!=state['inbound_hashes'].get(str(i))):
            raise ReloadError('入站配置与已验证记录不一致。')
        if not row['enable']:
            continue
        protocol=row['protocol']
        ports.add(boot.PROTOCOLS[protocol])
        if protocol=='vless':
            continue
        domain=cert.domain_name(row['shareAddr'])
        if protocol=='tuic':
            server=boot.obj(row['settings'])['server']
            require_pair((server.get('certificate'),server.get('private_key')),domain)
        else:
            tls=boot.obj(row['streamSettings'])['tlsSettings']
            files=tls['certificates']
            if not isinstance(files,list) or len(files)!=1:
                raise ReloadError('TLS 证书配置不唯一。')
            require_pair((files[0].get('certificateFile'),files[0].get('keyFile')),domain)
        domains.add(domain)
    return {'panel':panel_domain,'subscription':sub_domain,'domains':sorted(domains),
            'ports':[list(x) for x in sorted(ports)],
            'binding_hash':boot.digest({'settings':settings,'rows':managed.topology(rows) if multi else {str(i):boot.config_hash(r) for i,r in rows.items()},
                                        'client':client_hash})}


def worker_plan():
    import deploy_wizard as wizard
    state=wizard.read_state()
    p=state['plan']
    if p['role']!='node' or not p['options'].get('worker_reload') or not wizard.worker_peer(p):
        raise ReloadError('从机未明确授权自动重载。')
    return p


def worker_snapshot(p):
    import existing_inventory as inv
    import node_registration as reg
    import daily_users as daily
    import worker_entry as worker
    info=drafts.private_record()
    if info['domain']!=p['domains']['panel']:
        raise ReloadError('从机面板域名与计划不符。')
    state=boot.private_json(worker.STATE)
    if state.get('phase')!='verified':
        raise ReloadError('从机管理入口尚未完整确认。')
    worker.verify(p)
    worker.check_private_subscription(info)
    api=inv.ReadAPI('https://'+info['domain']+':2053/'+info['base_path'],info['api_token'],True)
    snap=reg.snap(api)
    if snap[0]!=state['guid']:
        raise ReloadError('从机实例标识变化。')
    daily.assert_available(daily.ROOT/snap[0]/'last-operation.json')
    reg.validated_users(api,snap,allow_unattached=True)
    return snap


def worker_binding(p,snap,settings,info):
    # Bind static inbound configuration, never freeze legitimate user membership
    # or the enabled/published bits. Each restart separately verifies actual
    # full membership and configuration before and after.
    rows=snap[1]
    node=p['domains']['node']
    panel_domain=p['domains']['panel']
    expected={x[0]:(p['prefix']+'-'+x[1],x[3]) for x in drafts.SPECS}
    if len(rows)!=4 or {r.get('protocol') for r in rows.values()}!=set(expected):
        raise ReloadError('从机四协议目录不完整。')
    master=p['role']=='master'
    if (settings.get('webListen')!='127.0.0.1' or settings.get('webPort')!=2053
        or str(settings.get('webBasePath','')).strip('/')!=info['base_path']
        or settings.get('subEnable') is not master or settings.get('subListen')!='127.0.0.1'):
        raise ReloadError('本机面板或订阅监听配置变化。')
    if master:
        domain=p['domains']['subscription']
        if settings.get('subPort')!=2096 or settings.get('subDomain')!=domain:
            raise ReloadError('主机原生回环订阅绑定变化。')
        require_pair((settings.get('subCertFile'),settings.get('subKeyFile')),domain)
    require_pair((settings.get('webCertFile'),settings.get('webKeyFile')),panel_domain)
    result={}
    tags=set()
    for i,row in rows.items():
        proto=row['protocol']
        if (row.get('nodeId') not in (None,0) or (row.get('remark'),row.get('port'))!=expected[proto]
            or row.get('shareAddrStrategy')!='custom' or row.get('shareAddr')!=node
            or type(row.get('enable')) is not bool or type(row.get('excludeFromSub')) is not bool
            or not isinstance(row.get('tag'),str) or not row['tag'] or row['tag'] in tags):
            raise ReloadError('从机入站静态配置变化。')
        tags.add(row['tag'])
        values=dict(boot.obj(row['settings']))
        if not isinstance(values.get('clients'),list):
            raise ReloadError('从机客户端配置异常。')
        values['clients']=[]
        clean=dict(row,settings=values,excludeFromSub=True)
        if proto=='tuic':
            server=values['server']
            require_pair((server.get('certificate'),server.get('private_key')),node)
        elif proto!='vless':
            files=boot.obj(row['streamSettings'])['tlsSettings']['certificates']
            if not isinstance(files,list) or len(files)!=1:
                raise ReloadError('从机 TLS 证书配置不唯一。')
            require_pair((files[0].get('certificateFile'),files[0].get('keyFile')),node)
        result[str(i)]={'hash':boot.config_hash(clean),'tag':row['tag']}
    domains={panel_domain,node}
    if master:
        domains.add(p['domains']['subscription'])
    return {'role':'cluster-master' if master else 'node','panel':panel_domain,
            'subscription':p['domains']['subscription'] if master else None,'domains':sorted(domains),
            'ports':[],'binding_hash':boot.digest({'guid':snap[0],'rows':result,'settings':settings})}


def worker_catalog():
    p=worker_plan()
    info=drafts.private_record()
    snap=worker_snapshot(p)
    settings=sub.read_settings(drafts.API(info,allow_settings=True))
    return worker_binding(p,snap,settings,info)


def worker_runtime(plan):
    import daily_users as daily
    p=worker_plan()
    snap=worker_snapshot(p)
    info=drafts.private_record()
    settings=sub.read_settings(drafts.API(info,allow_settings=True))
    if worker_binding(p,snap,settings,info)!=plan:
        raise ReloadError('从机证书绑定或静态拓扑发生变化。')
    ports={boot.PROTOCOLS[r['protocol']] for r in snap[1].values() if r['enable']}
    return daily.stable(snap),ports


def snapshots(domains):
    result={}
    for domain in domains:
        d=folder(domain)
        lineage=cert.CONFIG/'renewal'/(domain+'.conf')
        if not lineage.is_file() or lineage.is_symlink():
            raise ReloadError('存在非本工具管理的证书。')
        # Fullchain digest detects renewed leaf or chain. Never read private key contents into records.
        path=d/'fullchain.pem'
        before=hashlib.sha256(path.read_bytes()).hexdigest()
        if not cert.inspect_pair(d,domain)['valid']:
            raise ReloadError('绑定证书无效，禁止重启。')
        after=hashlib.sha256(path.read_bytes()).hexdigest()
        if before!=after:
            raise ReloadError('证书在检查时发生变化，停止。')
        result[domain]=after
    return result


def verify(plan):
    if panel.cmd(['systemctl','is-active','x-ui'])!='active':
        raise ReloadError('x-ui 未运行。')
    panel.tls_probe(plan['panel'],folder(plan['panel']))
    if plan.get('role')=='node':
        _,needed=worker_runtime(plan)
    elif plan.get('role')=='cluster-master':
        import cluster_transition as transition
        _,needed=transition.runtime(plan)
        panel.listeners_check()
        sub.verify_local_tls(plan['subscription'],folder(plan['subscription']))
    else:
        panel.listeners_check()
        sub.verify_local_tls(plan['subscription'],folder(plan['subscription']))
        needed={tuple(x) for x in plan['ports']}
    for n in range(15):
        if needed<=boot.listeners():
            return
        if n<14:
            time.sleep(1)
    raise ReloadError('授权入站端口未全部恢复。')


def save(state,initial=False):
    boot.save_to(STATE,state,initial)


def reconcile(state,plan):
    if state.get('phase')!='armed':
        raise ReloadError('自动重启已暂停；请查看状态并人工验收。')
    if state.get('plan')!=plan:
        raise ReloadError('证书绑定或面板配置变化，停止自动重启。')
    current=snapshots(plan['domains'])
    if current==state.get('loaded'):
        print('[跳过] 绑定证书未变化，不重启服务。')
        return
    runtime_fn=worker_runtime if plan.get('role')=='node' else None
    if plan.get('role')=='cluster-master':
        from cluster_transition import runtime as runtime_fn
    runtime=runtime_fn(plan) if runtime_fn else None
    # Persist pending before requesting a restart. Unknown result is never automatically retried.
    state.update(phase='pending',pending=current)
    save(state)
    try:
        panel.cmd(['systemctl','restart','x-ui'],timeout=60)
        verify(plan)
        if runtime is not None and runtime_fn(plan)!=runtime:
            raise ReloadError('重启期间主从用户授权或入站状态变化；停止自动重试。')
        if catalog()!=plan or snapshots(plan['domains'])!=current:
            raise ReloadError('重启期间配置或证书再次变化。')
        state.update(phase='armed',loaded=current,pending=None)
        save(state)
    except BaseException:
        state['phase']='failed'
        save(state)
        raise
    print('[成功] 证书变化后仅重启一次；面板 TLS、适用订阅 TLS 及启用入站端口已验证。')
    print('[提示] UDP QUIC 证书、真实协议认证和外部访问仍需客户端验证。')


def unit_contents(script):
    if not re.fullmatch(r'/opt/vps-manager/releases/[0-9]+\.[0-9]+\.[0-9]+/cert_reload\.py',str(script)):
        raise ReloadError('需要使用已安装固定版本路径。')
    service=('[Unit]\nDescription=VPS Manager certificate reload reconciliation\n'
             'After=network-online.target x-ui.service vps-manager-cert-renew.service\n'
             'Wants=network-online.target\n\n[Service]\nType=oneshot\nUMask=0077\n'
             'TimeoutStartSec=240\nExecStart=/usr/bin/python3 '+str(script)+' --reconcile\n')
    timer=('[Unit]\nDescription=VPS Manager certificate change check\n\n[Timer]\n'
           'OnActiveSec=15min\nOnUnitInactiveSec=15min\nAccuracySec=1min\n'
           '\n[Install]\nWantedBy=timers.target\n')
    return {NAME+'.service':service,NAME+'.timer':timer}


def reload_enable(*, ask=None):
    ask = input if ask is None else ask
    cert.root_required()
    units=unit_contents(SCRIPT)
    if os.path.lexists(STATE) or any(os.path.lexists(UNITDIR/k) for k in units):
        raise ReloadError('已有自动重载记录或服务；不覆盖。')
    print('【启用证书变更自动重启】仅新装隔离测试面板。')
    print('每约 15 分钟检查绑定证书；变化时重启 x-ui，可能中断所有节点。现有续签任务保持不变。')
    print('先验证当前面板、适用订阅和端口；仅支持本工具初始化的主机或受限从机。')
    if ask('确认启用？[YES]：').strip()!='YES':
        print('[取消]')
        return
    with cert.locked(), drafts.lock():
        if os.path.lexists(STATE) or any(os.path.lexists(UNITDIR/k) for k in units):
            raise ReloadError('已有配置，停止。')
        plan=catalog()
        loaded=snapshots(plan['domains'])
        verify(plan)
        if snapshots(plan['domains'])!=loaded or catalog()!=plan:
            raise ReloadError('基线检查期间配置发生变化。')
        save({'phase':'armed','plan':plan,'loaded':loaded,'pending':None,'script':str(SCRIPT)},initial=True)
        for k,v in units.items():
            system_init.create_exact(UNITDIR/k,v)
        cert.ok(['systemd-analyze','verify',*(str(UNITDIR/k) for k in units)])
        cert.ok(['systemctl','daemon-reload'])
        cert.ok(['systemctl','enable','--now',NAME+'.timer'])
        if cert.ok(['systemctl','is-active',NAME+'.timer'])!='active':
            raise ReloadError('自动重载定时器未激活。')
    print('[成功] 已启用独立检查定时器；没有立即重启 x-ui。')
    return True


def reload_status():
    cert.root_required()
    if not os.path.lexists(STATE):
        print('[提示] 未配置证书自动重载。')
        return
    state=boot.private_json(STATE)
    print('自动重载阶段：'+str(state.get('phase','unknown')))
    rc,out=cert.call(['systemctl','is-active',NAME+'.timer'])
    print('定时器：'+('active' if rc==0 and out=='active' else '未激活'))
    current=snapshots(state['plan']['domains'])
    print('绑定证书文件：'+('与基线一致' if current==state.get('loaded') else '有变更待检查'))
    print('日志：journalctl -u '+NAME+'.service')
    print('文件摘要不等于实际运行证书；pending/failed 需人工处理。')


def reload_disable():
    cert.root_required()
    if not os.path.lexists(STATE):
        raise ReloadError('无本工具重载记录。')
    state=boot.private_json(STATE)
    units=unit_contents(state['script'])
    if input('停止自动检查任务（不重启 x-ui、不撤销已续签证书）？[YES]：').strip()!='YES':
        print('[取消]')
        return
    # Stop scheduling before taking locks; never interrupt a running x-ui restart.
    for k,v in units.items():
        if not (UNITDIR/k).is_file() or system_init.read_regular(UNITDIR/k)!=v:
            raise ReloadError('单元文件缺失或已变化，需人工处理。')
    cert.ok(['systemctl','disable','--now',NAME+'.timer'])
    with cert.locked(), drafts.lock():
        rc,out=cert.call(['systemctl','is-active',NAME+'.service'])
        if out not in ('inactive','failed'):
            raise ReloadError('检查任务仍在运行或状态未知，保留记录。')
        # Keep units and state for inspection; automatic re-enable is deliberately unsupported.
        state=boot.private_json(STATE)
        state['phase']='disabled'
        save(state)
    print('[成功] 已停止自动检查，保留历史记录和单元文件；不修改证书或服务。')


def scheduled():
    with cert.locked(), drafts.lock():
        state=boot.private_json(STATE)
        if state.get('script')!=str(SCRIPT):
            raise ReloadError('固定版本路径不匹配。')
        if state.get('phase')!='armed':
            print('[暂停] 自动重启未授权或前次失败；需人工处理。')
            return
        rc,out=cert.call(['systemctl','is-active',cert.UNIT+'.service'])
        if out not in ('inactive','failed'):
            print('[跳过] 续签正在运行或状态未知。')
            return
        reconcile(state,catalog())


if __name__=='__main__':
    try:
        if sys.argv[1:]!=['--reconcile']:
            raise ReloadError('无效参数。')
        scheduled()
    except Exception:
        print('[失败] 证书检查或重载失败；检查私有记录及服务状态。未自动重试重启。',file=sys.stderr)
        sys.exit(1)
