"""Guarded single-panel daily user management, development/test only.

Separate write capability, authenticated database snapshot, pending journal,
strict configuration readback. No automatic registration or cross-panel writes.
"""
import contextlib
import hashlib
import http.client
import json
import os
import pathlib
import re
import sqlite3
import tempfile
import time

import bootstrap_client as boot
import certificate
import existing_inventory as inv
import inbound_drafts as drafts
import server_registry

ROOT=pathlib.Path('/var/backups/vps-manager/client-operations')
MAX_DB=128*1024*1024
OPS=('add','edit','enable','disable','permissions','delete','reset')
POLICY=('totalGB','expiryTime','trafficReset','trafficResetDay','comment')
AUTH=('uuid','password','auth','subId')
SUPPORTED={'vless','hysteria','tuic','trojan'}


class UserError(Exception):
    pass


def require(ok,msg):
    if not ok:
        raise UserError(msg)


def response(api,method,path,body=None,limit=inv.MAX_RESPONSE):
    # Internal helper: the caller is the fixed allowlisted adapter below.
    conn=inv.DirectHTTPS(api.host,api.port,dial_host=api.dial_host,timeout=60,context=api.context)
    try:
        conn.request(method,api.path+'/panel/api/'+path,
                     body=None if body is None else json.dumps(body).encode(),
                     headers={'Authorization':'Bearer '+api.token,'Content-Type':'application/json','Accept':'application/json'})
        r=conn.getresponse()
        require(r.status==200,'面板 HTTP '+str(r.status)+'；不跟随重定向。')
        raw=r.read(limit+1)
        require(len(raw)<=limit,'响应超过安全上限。')
        return raw
    except (OSError,http.client.HTTPException,ValueError,RecursionError):
        raise UserError('API 请求失败或结果未知；不显示原始响应。') from None
    finally:
        conn.close()


def decode(raw,*,read=False):
    try:
        result=json.loads(raw)
    except (ValueError,RecursionError):
        raise UserError('面板响应格式异常。') from None
    require(isinstance(result,dict) and result.get('success') is True,'面板未确认成功；可能部分写入。')
    require(not read or 'obj' in result,'面板读取缺少 obj。')
    return result.get('obj')


class UserAPI:
    def __init__(self,api):
        self.api=api

    def read(self,kind,email=None):
        if kind in inv.ENDPOINTS and email is None:
            return self.api.get(kind)
        if kind=='inbounds/list' and email is None:
            path=kind
        elif kind=='detail':
            path='clients/get/'+boot.name(email)
        else:
            raise UserError('未授权读取接口。')
        return decode(response(self.api,'GET',path),read=True)

    def write(self,op,email,body):
        email=boot.name(email)
        if op=='add':
            require(isinstance(body,dict) and set(body)=={'client','inboundIds'} and body['client'].get('email')==email,'新增请求无效。')
            path='clients/add'
        elif op=='edit':
            require(isinstance(body,dict) and body and set(body)<=set(POLICY)|{'enable'},'修改字段不允许。')
            path='clients/update/'+email
        elif op in ('attach','detach'):
            require(isinstance(body,dict) and set(body)=={'inboundIds'} and isinstance(body['inboundIds'],list)
                    and body['inboundIds'] and len(set(body['inboundIds']))==len(body['inboundIds'])
                    and all(type(i) is int and i>0 for i in body['inboundIds']),'授权请求无效。')
            path='clients/'+email+'/'+op
        elif op in ('delete','reset'):
            require(body is None,'操作参数异常。')
            path=('clients/del/' if op=='delete' else 'clients/resetTraffic/')+email
        else:
            raise UserError('未授权写入接口。')
        return decode(response(self.api,'POST',path,body))

    def backup(self):
        return response(self.api,'GET','server/getDb',limit=MAX_DB)


def guid(api):
    status=api.read('server/status')
    inv.version(status)
    return hashlib.sha256(inv.identifier(status.get('panelGuid')).encode()).hexdigest()


def records(api):
    result={}
    ids=set()
    for row in inv.rows(api.read('clients/list')):
        name=inv.identifier(row.get('email'))
        uid=inv.integer(row.get('id'),1)
        require(name not in result and uid not in ids,'重复客户端。')
        ids.add(uid)
        result[name]=row
    return result


def links(row):
    ids=row.get('inboundIds')
    if ids is None and 'inboundIds' in row:
        ids=[]
    require(isinstance(ids,list) and all(type(i) is int and i>0 for i in ids)
            and len(ids)==len(set(ids)),'客户端关联异常。')
    return sorted(ids)


def snapshot(api,*,read_remote=False,allow_empty=False):
    ident=guid(api)
    nodes=inv.rows(api.read('nodes/list'))
    require(read_remote or not nodes,'已有主从节点；本版不支持此类面板写入。')
    inbounds={}
    memberships={}
    for row in inv.rows(api.read('inbounds/list')):
        i=inv.integer(row.get('id'),1)
        require(i not in inbounds and (read_remote or row.get('nodeId') in (None,0)),'重复或远程入站。')
        require(row.get('protocol') in SUPPORTED,'测试面板含未支持协议。')
        require(type(row.get('enable')) is bool,'入站状态异常。')
        clients=boot.obj(row.get('settings')).get('clients')
        require(isinstance(clients,list) and all(isinstance(c,dict) for c in clients),'入站客户端配置异常。')
        names=[inv.identifier(c.get('email')) for c in clients]
        require(len(names)==len(set(names)),'入站客户端标识重复。')
        for name in names:
            memberships.setdefault(name,[]).append(i)
        inbounds[i]=row
    require((allow_empty or len(inbounds)>0) and len(inbounds)<=64,'测试面板入站数量超限。')
    users=records(api)
    for name,row in users.items():
        ids=links(row)
        require(set(ids)<=set(inbounds),'发现未知入站引用。')
        actual=memberships.get(name,[])
        require(sorted(actual)==ids,'客户端目录与实际入站关联不一致。')
    for row in inbounds.values():
        require(all(c['email'] in users for c in boot.obj(row['settings'])['clients']),'发现目录外的入站客户端。')
    require(guid(api)==ident,'读取期间面板实例变化。')
    return ident,inbounds,users


def stable(snap,exclude=None):
    ident,inbounds,users=snap
    rows={}
    for i,r in inbounds.items():
        clean=dict(r)
        settings=dict(boot.obj(r['settings']))
        settings['clients']=[{k:v for k,v in c.items() if k!='updated_at'}
                             for c in settings['clients'] if c['email']!=exclude]
        clean['settings']=settings
        rows[str(i)]={'hash':boot.config_hash(clean),'enable':r['enable'],
                      'tag':r.get('tag'),'preserveClientTraffic':r.get('preserveClientTraffic')}
    # Ignore usage and last-seen counters; preserve configuration and exact associations.
    clients={n:{k:v for k,v in r.items() if k not in ('traffic','usedTraffic','lastOnline','lastSubFetch','updatedAt','online')}
             for n,r in users.items() if n!=exclude}
    return boot.digest({'guid':ident,'inbounds':rows,'clients':clients})


def detail(api,email,snap):
    require(email in snap[2],'客户端不存在。')
    d=api.read('detail',email)
    require(isinstance(d,dict) and isinstance(d.get('client'),dict),'客户端详情异常。')
    r=d['client']
    require(r.get('email')==email and r.get('id')==snap[2][email].get('id')
            and links(d)==links(snap[2][email]),'客户端详情与列表不同。')
    require(d.get('externalLinks') in (None,[]),'有外部订阅或链接，不能保证权限边界。')
    require(not r.get('group') and not r.get('clientHostRuleIds'),'有用户组或自定义主机规则，需专门评估。')
    require(isinstance(r.get('subId'),str) and r['subId'] and all(
        v.get('subId')!=r['subId'] for n,v in snap[2].items() if n!=email),'订阅 ID 缺失或被其他用户共享。')
    for k in AUTH:
        if r.get(k):
            require(isinstance(r[k],str) and all(v.get(k)!=r[k] for n,v in snap[2].items() if n!=email),'用户认证字段与其他用户冲突。')
    return d


def eligible(row):
    if row['protocol']=='vless':
        stream=boot.obj(row.get('streamSettings'))
        require(stream.get('security')=='reality' and stream.get('network') in ('tcp','raw'),
                'VLESS 仅支持 RAW/TCP REALITY Vision 测试模板。')
    return row['protocol']


def membership(snap,email,d):
    r=d['client']
    ids=links(d)
    for i in ids:
        row=snap[1][i]
        c=next(x for x in boot.obj(row['settings'])['clients'] if x['email']==email)
        for k in ('email','subId','enable','totalGB','expiryTime'):
            require(c.get(k)==r.get(k),'入站用户字段回读不同：'+k)
        proto=eligible(row)
        fields={'vless':('uuid',),'tuic':('uuid','password'),'trojan':('password',),'hysteria':('auth',)}[proto]
        require(all(isinstance(r.get(k),str) and r[k] for k in fields),'实际协议认证缺失。')
        if proto=='vless':
            require(c.get('id')==r.get('uuid') and c.get('flow')==boot.FLOW,'VLESS 认证或 Flow 不符。')
        if proto=='tuic':
            require((c.get('uuid') or c.get('id'))==r.get('uuid') and c.get('password')==r.get('password'),'TUIC 认证不符。')
        if proto=='trojan':
            require(c.get('password')==r.get('password'),'Trojan 认证不符。')
        if proto=='hysteria':
            require(c.get('auth')==r.get('auth'),'Hysteria2 认证不符。')


def policy_input():
    quota=boot.bounded_int(input('总流量 GiB（0 不限）：').strip(),0,1000000)
    days=boot.bounded_int(input('自现在起有效天数（0 永久）：').strip(),0,36500)
    reset=input('流量周期 never/daily/weekly/monthly（默认 never）：').strip() or 'never'
    day=boot.bounded_int(input('每月重置日 1～28：').strip(),1,28) if reset=='monthly' else 1
    require(reset in boot.RESETS and (quota or reset=='never'),'重置参数不合法。')
    return quota,days,reset,day


def show_inbounds(snap):
    for i,row in sorted(snap[1].items()):
        print(str(i)+' | '+row['protocol']+' | '+str(row['port'])+' | '+('启用' if row['enable'] else '禁用'))


def show_users(api):
    ident=guid(api)
    users=records(api)
    print('用户标识 | 状态 | 配额(GiB) | 关联入站 | 有效期')
    for name,row in sorted(users.items()):
        quota=inv.integer(row.get('totalGB'))
        expiry=inv.integer(row.get('expiryTime'),-2**63)
        state='永久' if expiry==0 else '相对/未知' if expiry<0 else '已过期' if expiry<=int(time.time()*1000) else '未到期'
        print(name+' | '+('启用' if row.get('enable') is True else '禁用')+' | '+('不限' if quota==0 else str(round(quota/1024**3,3)))+' | '+','.join(map(str,links(row)))+' | '+state)
    require(guid(api)==ident,'读取期间面板变化。')
    print('仅为配置状态，不代表实际代理认证或全局配额。')


def backup_file(raw,folder):
    require(isinstance(raw,bytes) and raw.startswith(b'SQLite format 3\x00') and len(raw)<=MAX_DB,
            '备份不是受支持的 SQLite 快照（不支持 PostgreSQL）。')
    fd,path=tempfile.mkstemp(prefix='before-user-',suffix='.db',dir=folder)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        with contextlib.closing(sqlite3.connect(pathlib.Path(path).as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
            db.execute('PRAGMA trusted_schema=OFF')
            require(db.execute('PRAGMA quick_check').fetchall()==[('ok',)],'SQLite 备份校验失败。')
            names={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            require({'clients','inbounds'}<=names,'备份缺少面板表。')
        return pathlib.Path(path)
    except BaseException:
        pathlib.Path(path).unlink(missing_ok=True)
        raise


def guard_environment(api=None):
    certificate.root_required()
    import managed_panel as managed
    if managed.present():
        require(api is not None,'必须选择本机受管面板。')
        managed.inspect(api)
        managed.services_ready()
        return True
    # The old boot/renew/public preview scripts expect exactly one bootstrap client.
    from subscription import STATE as substate
    from cert_reload import STATE as reloadstate
    from panel_install import RESULT
    if any(os.path.lexists(p) for p in (boot.STATE,substate,reloadstate,RESULT)):
        raise UserError('本机存在旧自动部署状态；为避免破坏订阅及续签，不允许常规用户写入。')


def journal_folder(ident):
    require(re.fullmatch(r'[0-9a-f]{64}',ident) is not None,'面板标识异常。')
    certificate.private_dir(ROOT)
    folder=ROOT/ident
    certificate.private_dir(folder)
    return folder


def assert_available(path):
    if os.path.lexists(path):
        previous=boot.private_json(path)
        require(previous.get('phase')=='verified','有未确认用户写入；禁止继续写入，请人工检查备份及记录。')


def verify_change(api,before,email,op,expected,target,old):
    after=snapshot(api)
    require(stable(after,exclude=email)==stable(before,exclude=email),'其他用户或入站配置发生变化。')
    if op=='delete':
        require(email not in after[2],'删除未完整生效。')
        return after
    d=detail(api,email,after)
    require(links(d)==target,'实际关联与目标不符。')
    membership(after,email,d)
    r=d['client']
    if op=='add':
        boot.verify_client(expected,r)
    else:
        previous=old['client']
        for k in AUTH:
            require(r.get(k)==previous.get(k),'现有认证信息发生变化。')
        require(r.get('id')==previous.get('id'),'客户端 ID 变化。')
        for k in POLICY+('enable','limitIp','limitHwid','reset','resetDay','resetWeekday','resetMax'):
            require(r.get(k)==expected.get(k,previous.get(k)),'用户字段回读不同：'+k)
        if op=='reset':
            require(d.get('usedTraffic')==0,'重置后计数非零；可能仍有活跃流量。')
    return after


def apply(api,before,email,op,expected,target,old=None):
    managed_mode=guard_environment(api)
    require(op in OPS,'未知用户操作。')
    locks=contextlib.ExitStack()
    with locks:
        if managed_mode is True:
            locks.enter_context(certificate.locked())
        locks.enter_context(drafts.lock())
        if managed_mode is True:
            guard_environment(api)
        folder=journal_folder(before[0])
        journal=folder/'last-operation.json'
        assert_available(journal)
        current=snapshot(api)
        require(stable(current)==stable(before),'计划确认后配置已变化。')
        if old is not None:
            current_detail=detail(api,email,current)
            require(current_detail['client']==old['client'] and links(current_detail)==links(old),'目标客户端发生变化。')
        if op=='reset':
            require(current_detail['client'].get('enable') is False,'重置前必须停用用户。')
            quota=current_detail['client'].get('totalGB')
            used=current_detail.get('usedTraffic')
            require(type(used) is int and type(quota) is int and (quota==0 or used<quota),
                    '可能是自动配额停用的用户；上游重置可能重新启用，请在测试面板人工处理。')
        backup=backup_file(api.backup(),folder)
        require(stable(snapshot(api))==stable(current),'备份期间配置发生变化；未写入。')
        state={'phase':'pending','operation':op,'target_hash':hashlib.sha256(email.encode()).hexdigest(),
               'backup':str(backup),'plan_hash':boot.digest({'fields':expected,'ids':target}),
               'at':int(time.time())}
        boot.save_to(journal,state,initial=not os.path.lexists(journal))
        try:
            if op=='add':
                api.write('add',email,{'client':expected,'inboundIds':target})
            elif op in ('edit','enable','disable'):
                api.write('edit',email,expected)
            elif op=='permissions':
                prev=set(links(old))
                remove=sorted(prev-set(target))
                add=sorted(set(target)-prev)
                if remove:
                    api.write('detach',email,{'inboundIds':remove})
                    interim=verify_change(api,before,email,'permissions',{},sorted(prev-set(remove)),old)
                if add:
                    api.write('attach',email,{'inboundIds':add})
            else:
                api.write(op,email,None)
            verify_change(api,before,email,op,expected,target,old)
            if managed_mode is True:
                import subscription as sub
                sub.verify_bundle(sub.subscription_bundle(allow_pending=True))
            state['phase']='verified'
            boot.save_to(journal,state)
        except BaseException:
            print('[中止] 可能部分写入；保留 pending、数据库快照，不自动重试或回滚。')
            if managed_mode is True:
                import managed_panel as managed
                try:
                    managed.suspend_public()
                except Exception:
                    print('[警告] 无法确认公网入口已停止，请使用控制台检查。')
            raise
    print('[完成] API 配置及实际入站关联回读通过；真实连接仍需验证。备份含凭据，请妥善保管。')


def plan_operation(api,op):
    managed_mode=guard_environment(api)
    before=snapshot(api)
    show_inbounds(before)
    email=boot.name(input('用户标识：').strip())
    old=None
    if op=='add':
        require(email not in before[2],'用户已存在。')
        target=boot.pick(input('允许入站 ID（逗号分隔）：'),before[1])
        protocols=[eligible(before[1][i]) for i in target]
        quota,days,reset,day=policy_input()
        expected=boot.payload(email,target,protocols,quota,days,reset,day)['client']
    else:
        old=detail(api,email,before)
        membership(before,email,old)
        target=links(old)
        expected={}
        if op=='edit':
            quota,days,reset,day=policy_input()
            expected={'totalGB':quota*1024**3,'expiryTime':int(time.time()*1000)+days*86400000 if days else 0,
                      'trafficReset':reset,'trafficResetDay':day}
            comment=input('备注（留空保持原备注）：').strip()
            require(len(comment)<=200 and not any(ord(c)<32 or ord(c)==127 for c in comment),'备注无效。')
            if comment:
                expected['comment']=comment
        elif op in ('enable','disable'):
            expected={'enable':op=='enable'}
        elif op=='permissions':
            target=boot.pick(input('新的完整授权入站 ID（逗号分隔）：'),before[1])
            r=old['client']
            for i in target:
                p=eligible(before[1][i])
                fields={'vless':('uuid',),'tuic':('uuid','password'),'trojan':('password',),'hysteria':('auth',)}[p]
                require(all(isinstance(r.get(k),str) and r[k] for k in fields),'缺少目标协议凭据；暂不自动生成或轮换已有用户凭据。')
                require(p!='vless' or r.get('flow')==boot.FLOW,'现有用户无 Vision Flow，暂不自动调整。')
        elif op=='delete':
            target=[]
        elif op=='reset':
            require(old['client'].get('enable') is False,'请先停用用户，再执行重置。')
    if managed_mode is True:
        import managed_panel as managed
        require(set(target)<=managed.allowed(managed.state_ready()),'仅允许已启用并发布的入站。')
        require(op!='add' or len(before[2])<managed.MAX_USERS,'超出多用户验收上限。')
    print('操作：'+op+'；目标用户：'+email+'；最终授权 ID：'+','.join(map(str,target)))
    if op in ('add','edit'):
        print('配额 GiB：'+str(quota)+'；有效天数：'+str(days)+'；周期：'+reset+' / '+str(day))
    if op=='edit':
        print('有效期自当前时刻起重新计算，不改变凭据。')
    if op=='permissions':
        print('先撤销不再授权的入站，再追加新授权；跨请求非原子。')
    print('仅独立、可重装的 SQLite 测试面板；备份后写入。受管模式仅允许原有已发布入站。')
    if input('确认此面板满足上述条件，并执行操作？[YES]：').strip()!='YES':
        print('[取消]')
        return
    apply(api,before,email,op,expected,target,old)


def subscription_address(api):
    import managed_panel as managed
    import subscription as sub
    import public_entry as public
    require(managed.present() and managed.is_local(api),'仅支持本机已迁移订阅。')
    snap,records=managed.inspect(api)
    email=boot.name(input('用户标识：').strip())
    d=detail(api,email,snap)
    require(d['client']['enable'] is True,'用户已停用。')
    bundle=sub.subscription_bundle()
    domain,entries,template=bundle
    target=[x for x in entries if x[0]==d['client']['subId']]
    require(len(target)==1 and target[0][1] and not target[0][2],'用户暂无可用订阅或已过期/耗尽。')
    if os.path.lexists(public.STATE):
        s=boot.private_json(public.STATE)
        require(s.get('phase')=='published','公网订阅未发布。')
        public.verify_endpoint(s['ip'],bundle)
    else:
        raise UserError('仅本地预览，尚未发布公网订阅。')
    if input('将在终端显示私有订阅地址，请勿转发。确认显示？[YES]：').strip()=='YES':
        print('https://'+domain+':2096/mihomo/'+target[0][0])


def users():
    import managed_panel as managed
    from panel_install import RESULT
    print('【日常用户管理】仅测试面板写入。')
    use_local=False
    if os.path.lexists(RESULT):
        mode=input('目标 [1 本机受管面板/2 登记或临时面板（只读）]（默认 1）：').strip() or '1'
        require(mode in ('1','2'),'无效面板选项。')
        use_local=mode=='1'
    if use_local:
        if managed.present():
            api=managed.local_api()
        else:
            print('检测到本机初始化面板；需先转换旧单用户状态。')
            if not managed.migrate():
                return
            api=managed.local_api()
    else:
        panel=server_registry.select_api('目标面板')
        if panel is None:
            return
        api=UserAPI(panel)
    guid(api)
    while True:
        print('\n1. 用户列表\n2. 新增用户及授权\n3. 修改配额、有效期、备注\n4. 启用/禁用用户\n5. 修改入站授权\n6. 重置单用户流量\n7. 删除用户\n8. 获取已发布用户订阅地址\n0. 返回')
        choice=input('请选择：').strip()
        if choice=='0':
            return
        if choice=='1':
            show_users(api)
            continue
        if choice=='8':
            subscription_address(api)
            continue
        if choice=='4':
            switch=input('1 启用 / 2 禁用：').strip()
            require(switch in ('1','2'),'无效选项。')
            op='enable' if switch=='1' else 'disable'
        else:
            op={'2':'add','3':'edit','5':'permissions','6':'reset','7':'delete'}.get(choice)
        if not op:
            print('无效选项。')
            continue
        plan_operation(api,op)
