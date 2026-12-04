"""Opt-in conversion of this tool's local bootstrap panel to multi-user mode.

Static topology and certificate bindings remain pinned. Membership is verified
against the actual client directory and embedded inbound records on each read.
No automatic adoption of unrelated panels or new inbounds.
"""
import hashlib
import json
import os
import pathlib
import re
import stat
import tempfile
import time

import bootstrap_client as boot
import certificate as cert
import existing_inventory as inv
import inbound_drafts as drafts
import panel_install as panel
import system_init

STATE=pathlib.Path('/etc/vps-manager/managed-users.json')
MAX_USERS=10


class ManagedError(Exception):
    pass


def require(ok,msg):
    if not ok:
        raise ManagedError(msg)


def present():
    return os.path.lexists(STATE)


def local_api():
    from daily_users import UserAPI
    info=drafts.private_record()
    return UserAPI(inv.ReadAPI('https://'+info['domain']+':2053/'+info['base_path'],
                               info['api_token'],loopback=True))


def is_local(api):
    info=drafts.private_record()
    a=api.api
    return (a.host,a.port,a.path,a.dial_host)==(info['domain'],2053,'/'+info['base_path'],'127.0.0.1')


def topology(rows):
    result={}
    for i,r in rows.items():
        require(type(r.get('enable')) is bool and type(r.get('excludeFromSub')) is bool,'入站发布状态异常。')
        clean=dict(r)
        settings=dict(boot.obj(r['settings']))
        settings['clients']=[]
        clean['settings']=settings
        result[str(i)]={'hash':boot.config_hash(clean),'enabled':r['enable'],
                        'published':not r['excludeFromSub']}
    return result


def allowed(state):
    return {int(i) for i,row in state['topology'].items() if row['enabled'] and row['published']}


def state_ready(*,allow_migrating=False):
    s=boot.private_json(STATE)
    phases=('ready','migrating') if allow_migrating else ('ready',)
    require(s.get('schema')==1 and s.get('phase') in phases,'多用户迁移状态未确认；禁止继续写入。')
    require(isinstance(s.get('guid'),str) and re.fullmatch(r'[0-9a-f]{64}',s['guid']) is not None,
            '面板实例标识异常。')
    require(isinstance(s.get('topology'),dict) and len(s['topology'])==4,'入站基线异常。')
    return s


def inspect(api=None,*,allow_pending=False,allow_migrating=False):
    from daily_users import snapshot, detail, membership, ROOT, assert_available
    s=state_ready(allow_migrating=allow_migrating)
    api=local_api() if api is None else api
    require(is_local(api),'已启用本机多用户管理；不允许使用该状态操作其他面板。')
    snap=snapshot(api)
    require(snap[0]==s['guid'] and topology(snap[1])==s['topology'],'面板实例或固定入站基线变化。')
    require(len(snap[2])<=MAX_USERS,'超出本版多用户验收上限。')
    if not allow_pending:
        assert_available(ROOT/snap[0]/'last-operation.json')
    users=[]
    for email in sorted(snap[2]):
        d=detail(api,email,snap)
        ids=d['inboundIds'] or []
        require(set(ids)<=allowed(s),'客户端关联了未发布或禁用的入站。')
        membership(snap,email,d)
        r=d['client']
        require(re.fullmatch(r'[0-9a-f]{32}',r['subId']) is not None,'Sub ID 不符合随机十六进制格式。')
        require(type(r.get('enable')) is bool,'客户端启用状态异常。')
        users.append((d,r))
    return snap,users


def settings_context(api):
    import subscription as sub
    info=drafts.private_record()
    s=boot.private_json(sub.STATE)
    require(s.get('phase')=='local-preview','本地订阅未完成。')
    settings=sub.read_settings(drafts.API(info,allow_settings=True))
    keys=s.get('settings_keys')
    require(isinstance(keys,list) and all(isinstance(k,str) and k in settings for k in keys)
            and boot.digest({k:settings[k] for k in keys})==s.get('settings_hash'),'订阅配置偏离原有基线。')
    require(settings.get('subListen')=='127.0.0.1' and settings.get('subPort')==sub.PORT
            and settings.get('subDomain')==s['domain'] and settings.get('subEnable') is True
            and settings.get('subClashEnable') is True,'本地订阅监听配置异常。')
    template=json.loads(settings['subClashRules'])
    require(boot.digest(template)==s['template_hash'],'订阅模板变化。')
    return s['domain'],template


def bundle(*,allow_pending=False,allow_migrating=False):
    import subscription as sub
    api=local_api()
    snap,users=inspect(api,allow_pending=allow_pending,allow_migrating=allow_migrating)
    domain,template=settings_context(api)
    sub.verify_local_tls(domain,cert.CONFIG/'live'/domain)
    result=[]
    for d,r in users:
        ids=d['inboundIds'] or []
        expected=sub.expected_proxies(snap[1],r,ids)
        # An inactive account may still receive its own old credentials in
        # upstream subscription output. Authentication is a separate test.
        expiry=r.get('expiryTime')
        quota=r.get('totalGB')
        used=d.get('usedTraffic')
        require(type(expiry) is int and type(quota) is int and quota>=0 and type(used) is int and used>=0,
                '客户端配额或流量状态未知。')
        inactive=not r['enable'] or (expiry>0 and expiry<=int(time.time()*1000)) or (quota>0 and used>=quota)
        result.append((r['subId'],expected,inactive or not ids))
    return domain,result,template


def unit_exact(path,content):
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
            and system_init.read_regular(path)==content,'系统服务文件不是已知原始配置。')
    require(cert.ok(['systemctl','show','-p','FragmentPath','--value',path.name])==str(path),
            '系统服务加载路径不一致。')
    require(cert.ok(['systemctl','show','-p','DropInPaths','--value',path.name])=='',
            '系统服务存在额外配置，拒绝迁移。')


def service_state(path,old,new,old_phase,unitdir,old_units,new_units,trigger):
    if not os.path.lexists(path):
        require(not any(os.path.lexists(unitdir/k) for k in new_units),'有单元文件但无本工具状态。')
        for k in new_units:
            require(cert.call(['systemctl','show','-p','LoadState','--value',k])[1]=='not-found',
                    '发现未知系统服务。')
        return None
    require(old.get('phase')==old_phase,'旧服务处于停用、失败或未知状态，需人工处理。')
    for k,v in old_units.items():
        unit_exact(unitdir/k,v)
    require(cert.ok(['systemctl','is-enabled',trigger])=='enabled'
            and cert.ok(['systemctl','is-active',trigger])=='active','旧服务未处于预期启用状态。')
    return {'path':path,'old':old,'new':new,'dir':unitdir,'old_units':old_units,'new_units':new_units,'trigger':trigger}


def migration_plan():
    import cert_reload as reload
    import public_entry as public
    import subscription as sub
    from daily_users import snapshot, ROOT, assert_available
    require(not present(),'已有多用户迁移记录。')
    domain,subid,expected,template=sub.verified_context()
    sub.verify_document(sub.fetch_yaml(domain,subid),expected,template)
    old_catalog=reload.catalog()
    reload.verify(old_catalog)
    snap=snapshot(local_api())
    require(len(snap[2])==1,'迁移必须从已验证的首个用户开始。')
    assert_available(ROOT/snap[0]/'last-operation.json')
    record={'schema':1,'phase':'migrating','guid':snap[0],'topology':topology(snap[1])}
    configs=[]
    if os.path.lexists(reload.STATE):
        old=boot.private_json(reload.STATE)
        require(old.get('plan')==old_catalog and old.get('pending') is None
                and old.get('loaded')==reload.snapshots(old_catalog['domains']),'旧证书重载基线未确认或证书待重载。')
        new=dict(old,script=str(reload.SCRIPT))
        r=service_state(reload.STATE,old,new,'armed',reload.UNITDIR,
                        reload.unit_contents(old['script']),reload.unit_contents(reload.SCRIPT),reload.NAME+'.timer')
        require(cert.call(['systemctl','is-active',reload.NAME+'.service'])[1] in ('inactive','failed'),
                '证书检查任务正在执行或状态未知。')
    else:
        r=service_state(reload.STATE,{}, {},'armed',reload.UNITDIR,{},
                        reload.unit_contents(reload.SCRIPT),reload.NAME+'.timer')
    if r:
        configs.append(r)
    if os.path.lexists(public.STATE):
        old=boot.private_json(public.STATE)
        require(old.get('domain')==domain,'旧公网入口域名异常。')
        ip=public.public_ip(old['ip'])
        old_units=public.units(ip,old['script'])
        require(old.get('units_hash')==boot.digest(old_units),'旧公网入口单元摘要异常。')
        new_units=public.units(ip)
        new=dict(old,script=str(public.SCRIPT),units_hash=boot.digest(new_units))
        p=service_state(public.STATE,old,new,'published',public.DIR,old_units,new_units,public.NAME+'.socket')
        public.check_firewall()
        public.interface_check(ip)
        public.dns_check(domain,ip)
        public.verify_endpoint(ip,sub.subscription_bundle())
        configs.append(p)
    else:
        service_state(public.STATE,{}, {},'published',public.DIR,{},public.units('1.1.1.1'),public.NAME+'.socket')
    return record,configs


def replace_unit(path,old,new):
    require(system_init.read_regular(path)==old,'迁移期间单元文件发生变化。')
    fd,tmp=tempfile.mkstemp(prefix='.vps-manager-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o644)
            f.write(new)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        pathlib.Path(tmp).unlink(missing_ok=True)


def save(record,initial=False):
    boot.save_to(STATE,record,initial=initial)


def migrate():
    import cert_reload as reload
    import public_entry as public
    import subscription as sub
    cert.root_required()
    print('仅接管本工具已验证的本机测试面板；不重启 x-ui，不更改用户或入站。')
    print('旧公网入口会短暂停止，证书检查定时器暂停；单元文件必须与原版本完全一致。')
    if input('确认迁移至多用户模式（仅隔离测试机）？[YES]：').strip()!='YES':
        print('[取消]')
        return False
    with cert.locked(),drafts.lock():
        record,configs=migration_plan()
        backup=drafts.backup_database()
        record['backup']=str(backup)
        # Private recovery manifest contains state and old unit contents, not credentials.
        recovery=backup.with_suffix('.migration.json')
        panel.write_private(recovery,{'services':[{'state_path':str(c['path']),'state':c['old'],
                                                   'units':c['old_units']} for c in configs]})
        record['recovery']=str(recovery)
        save(record,initial=True)
        try:
            for c in configs:
                cert.ok(['systemctl','stop',c['trigger']])
                if c['trigger']==public.NAME+'.socket':
                    cert.ok(['systemctl','stop',public.NAME+'.service'])
                require(cert.call(['systemctl','is-active',c['trigger']])[1]=='inactive','服务未完全停止。')
            for c in configs:
                for k,v in c['new_units'].items():
                    if v!=c['old_units'][k]:
                        replace_unit(c['dir']/k,c['old_units'][k],v)
            if configs:
                cert.ok(['systemd-analyze','verify',*(str(c['dir']/k) for c in configs for k in c['new_units'])])
                cert.ok(['systemctl','daemon-reload'])
            inspect(allow_migrating=True)
            for c in configs:
                if c['path']==reload.STATE:
                    c['new']['plan']=reload.catalog(allow_migrating=True)
                    require(c['new']['loaded']==reload.snapshots(c['new']['plan']['domains']),'迁移期间证书变化。')
                    reload.verify(c['new']['plan'])
                boot.save_to(c['path'],c['new'])
            sub.verify_bundle(bundle(allow_migrating=True))
            # Commit only after all new unit/state pairs are written and checked.
            record['phase']='ready'
            save(record)
            for c in configs:
                cert.ok(['systemctl','start',c['trigger']])
                require(cert.ok(['systemctl','is-active',c['trigger']])=='active','迁移后服务未恢复。')
                if c['path']==public.STATE:
                    public.verify_endpoint(c['new']['ip'],sub.subscription_bundle())
        except BaseException:
            record['phase']='failed'
            save(record)
            for c in configs:
                # Never restart or roll back unknown changes automatically.
                cert.call(['systemctl','stop',c['trigger']])
                if c['trigger']==public.NAME+'.socket':
                    cert.call(['systemctl','stop',public.NAME+'.service'])
            print('[中止] 迁移可能部分生效；保留 SQLite 快照及旧单元记录。需人工恢复。')
            raise
    print('[成功] 本机多用户模式启用；原入站、证书和订阅配置保持不变。')
    return True


def suspend_public():
    # Best effort on uncertain user write. A pending journal still prevents
    # managed socket startup checks and certificate reload.
    import public_entry as public
    if os.path.lexists(public.STATE):
        s=boot.private_json(public.STATE)
        if s.get('phase')=='published' and s.get('script')==str(public.SCRIPT):
            plan=public.units(s['ip'])
            require(s.get('units_hash')==boot.digest(plan),'公网入口摘要异常。')
            for k,v in plan.items():
                unit_exact(public.DIR/k,v)
            cert.ok(['systemctl','stop',public.NAME+'.socket'])
            cert.ok(['systemctl','stop',public.NAME+'.service'])


def services_ready():
    """Prevent a write after interrupted migration or a stopped public socket."""
    import cert_reload as reload
    import public_entry as public
    for path,trigger,phase in ((reload.STATE,reload.NAME+'.timer','armed'),
                               (public.STATE,public.NAME+'.socket','published')):
        if os.path.lexists(path):
            s=boot.private_json(path)
            if s.get('phase')=='disabled':
                continue
            require(s.get('phase')==phase,'自动服务状态未知或未确认。')
            require(cert.call(['systemctl','is-active',trigger])[1]=='active',
                    '自动服务未恢复；禁止继续用户写入。')
            if path==reload.STATE:
                require(s.get('script')==str(reload.SCRIPT),'证书服务版本不同；需先升级迁移。')
                contents=reload.unit_contents(s['script'])
                directory=reload.UNITDIR
            else:
                require(s.get('script')==str(public.SCRIPT),'公网入口版本不同；需先升级迁移。')
                contents=public.units(s['ip'])
                require(s.get('units_hash')==boot.digest(contents),'公网入口摘要异常。')
                directory=public.DIR
            for k,v in contents.items():
                unit_exact(directory/k,v)
