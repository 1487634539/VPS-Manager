"""初始客户端与入站启用：只适用于本工具管理的空测试面板。"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import tempfile
import time
import uuid

import certificate
import inbound_drafts as drafts
import panel_install
import preflight

STATE=pathlib.Path('/etc/vps-manager/bootstrap-client.json')
PROTOCOLS={s[0]:(s[2],s[3]) for s in drafts.SPECS}
FLOW='xtls-rprx-vision'
RESETS={'never','daily','weekly','monthly'}


class ClientError(Exception):
    pass


def name(value):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',value):
        raise ClientError('用户标识须为 1～40 位字母、数字、下划线或连字符。')
    return value


def bounded_int(value,low,high):
    if not re.fullmatch(r'[0-9]{1,9}',value):
        raise ClientError('请输入合法整数。')
    n=int(value)
    if not low<=n<=high:
        raise ClientError('参数超出允许范围。')
    return n


def pick(value,available):
    if not value.strip():
        raise ClientError('必须明确选择入站 ID，不能默认授权全部。')
    result=[bounded_int(x.strip(),1,999999999) for x in value.split(',')]
    if len(result)!=len(set(result)) or not set(result)<=set(available):
        raise ClientError('入站 ID 无效或重复。')
    return sorted(result)


def payload(email,ids,protocols,gib,days,reset,day,now=None):
    name(email)
    if not ids or len(set(ids))!=len(ids) or any(type(i) is not int or i<=0 for i in ids):
        raise ClientError('入站 ID 不合法。')
    if not set(protocols)<=set(PROTOCOLS) or not protocols:
        raise ClientError('未知协议。')
    if type(gib) is not int or not 0<=gib<=1000000 or type(days) is not int or not 0<=days<=36500:
        raise ClientError('配额或有效期不合法。')
    if reset not in RESETS or type(day) is not int or not 1<=day<=28:
        raise ClientError('重置周期或重置日不合法。')
    if reset!='monthly' and day!=1:
        raise ClientError('非月度重置日必须为 1。')
    if gib==0 and reset!='never':
        raise ClientError('不限流量无需配置重置周期。')
    now=time.time() if now is None else now
    # v3.12.0 API totalGB 实际单位是字节，不是 GB。
    client={'email':email,'enable':True,'totalGB':gib*1024**3,
            'expiryTime':int(now*1000)+days*86400000 if days else 0,
            'subId':secrets.token_hex(16),'limitIp':0,'limitHwid':0,'tgId':0,
            'reset':0,'resetDay':0,'resetWeekday':0,'resetMax':0,
            'trafficReset':reset,'trafficResetDay':day,'comment':'VPS-Manager bootstrap',
            'flow':FLOW if 'vless' in protocols else ''}
    if set(protocols)&{'vless','tuic'}:
        client['id']=str(uuid.uuid4())
    if set(protocols)&{'trojan','tuic'}:
        client['password']=secrets.token_hex(24)
    if 'hysteria' in protocols:
        client['auth']=secrets.token_hex(24)
    return {'client':client,'inboundIds':sorted(ids)}


def private_json(path):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077:
        raise ClientError('私有状态文件权限异常。')
    try:
        obj=json.loads(path.read_text())
    except (ValueError,OSError):
        raise ClientError('私有状态文件读取失败。') from None
    if not isinstance(obj,dict):
        raise ClientError('私有状态文件结构异常。')
    return obj


def save(data,initial=False):
    return save_to(STATE,data,initial)


def save_to(path,data,initial=False):
    if initial:
        panel_install.write_private(path,data)
        return
    fd,temp=tempfile.mkstemp(prefix='.bootstrap-client-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(data,f,ensure_ascii=False,indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        pathlib.Path(temp).unlink(missing_ok=True)


def obj(value):
    if isinstance(value,str) and value:
        try:
            value=json.loads(value)
        except ValueError:
            raise ClientError('嵌套配置 JSON 不合法。') from None
    if not isinstance(value,dict):
        raise ClientError('嵌套配置结构不合法。')
    return value


def digest(value):
    raw=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def config_hash(row):
    # 启用状态单独核对；运行计数不参与。保留配置与凭据的摘要，不重复存储秘密。
    fields=('id','remark','protocol','port','listen','excludeFromSub','shareAddr',
            'shareAddrStrategy','subSortIndex','total','expiryTime','trafficReset',
            'trafficResetDay','disableFlow','settings','streamSettings','sniffing','preserveClientTraffic','tag')
    data={k:row.get(k) for k in fields}
    for k in ('settings','streamSettings','sniffing'):
        v=data[k]
        if isinstance(v,str) and v:
            data[k]=obj(v)
    return digest(data)


def client_digest(record):
    keys=('email','uuid','password','auth','subId','enable','totalGB','expiryTime',
          'flow','limitIp','limitHwid','trafficReset','trafficResetDay','reset',
          'resetDay','resetWeekday','resetMax')
    return digest({k:record.get(k) for k in keys})


def check_version(api):
    status=api.call('server/status')
    if not isinstance(status,dict) or status.get('panelVersion') not in ('3.12.0','v3.12.0'):
        raise ClientError('实际面板版本不兼容。')
    if drafts.list_rows(api.call('nodes/list')):
        raise ClientError('发现远端节点，本版本不允许写入。')


def draft_catalog(api,allow_published=False):
    check_version(api)
    journal=private_json(drafts.JOURNAL)
    if journal.get('phase')!='drafts-created' or journal.get('pending') is not None:
        raise ClientError('四协议准备尚未完整完成。')
    confirmed=journal.get('confirmed')
    if not isinstance(confirmed,list) or len(confirmed)!=4 or any(not isinstance(x,dict) for x in confirmed):
        raise ClientError('四协议记录结构异常。')
    ids=[x.get('id') for x in confirmed]
    if any(type(i) is not int or i<=0 for i in ids) or len(set(ids))!=4:
        raise ClientError('四协议 ID 异常。')
    rows=drafts.list_rows(api.call('inbounds/list'))
    if len(rows)!=4 or {r.get('id') for r in rows}!=set(ids):
        raise ClientError('当前入站与初始化记录不同，禁止写入。')
    catalog={}
    for entry in confirmed:
        i=entry['id']
        row=api.call('inbounds/get/'+str(i))
        if not isinstance(row,dict) or row.get('id')!=i or row.get('nodeId') not in (None,0):
            raise ClientError('入站非本地或回读异常。')
        protocol=row.get('protocol')
        if protocol not in PROTOCOLS or row.get('port')!=PROTOCOLS[protocol][1]:
            raise ClientError('入站协议或端口与模板不同。')
        if (row.get('remark')!=entry.get('remark') or type(row.get('excludeFromSub')) is not bool or (not allow_published and row.get('excludeFromSub') is not True)
            or type(row.get('enable')) is not bool or row.get('total')!=0 or row.get('expiryTime')!=0):
            raise ClientError('入站关键字段已变化，停止。')
        if not isinstance(obj(row.get('settings')).get('clients'),list):
            raise ClientError('客户端数组缺失。')
        catalog[i]=row
    if {r['protocol'] for r in catalog.values()}!=set(PROTOCOLS):
        raise ClientError('四协议目录不完整。')
    return catalog


def empty_catalog(api):
    catalog=draft_catalog(api)
    if drafts.list_rows(api.call('clients/list')):
        raise ClientError('已有客户端，本版本仅创建首个用户。')
    for row in catalog.values():
        if row['enable'] or obj(row['settings'])['clients']:
            raise ClientError('存在已启用入站或客户端。')
    return catalog


def attached(api,email,ids):
    response=api.call('clients/get/'+name(email))
    if not isinstance(response,dict) or not isinstance(response.get('client'),dict):
        raise ClientError('客户端详情结构异常。')
    actual_ids=response.get('inboundIds')
    if (not isinstance(actual_ids,list) or any(type(i) is not int for i in actual_ids)
        or len(actual_ids)!=len(ids) or sorted(actual_ids)!=sorted(ids)):
        raise ClientError('客户端实际授权入站与计划不一致。')
    if response.get('externalLinks') not in (None,[]):
        raise ClientError('初始客户端不应关联外部订阅。')
    return response['client']


def verify_client(expected,actual):
    for k in ('email','subId','enable','totalGB','expiryTime','limitIp','limitHwid',
              'trafficReset','trafficResetDay','reset','resetDay','resetWeekday','resetMax'):
        if k not in actual or not drafts.subset(expected[k],actual[k]):
            raise ClientError('客户端字段回读不一致：'+k)
    for k in ('id','password','auth','flow'):
        if k in expected and expected[k]!=actual.get('uuid' if k=='id' else k,''):
            raise ClientError('客户端认证字段回读不一致：'+k)


def check_membership(catalog,record,ids):
    for i,row in catalog.items():
        clients=obj(row['settings'])['clients']
        if i not in ids:
            if clients:
                raise ClientError('未授权入站存在客户端。')
            continue
        if len(clients)!=1 or not isinstance(clients[0],dict):
            raise ClientError('授权入站客户端数量异常。')
        c=clients[0]
        for k in ('email','subId','enable','totalGB','expiryTime'):
            if c.get(k)!=record.get(k):
                raise ClientError('入站客户端字段不一致：'+k)
        protocol=row['protocol']
        if protocol=='vless' and (c.get('id')!=record.get('uuid') or c.get('flow')!=FLOW):
            raise ClientError('VLESS 认证或 Vision Flow 回读失败。')
        if protocol=='tuic' and ((c.get('uuid') or c.get('id'))!=record.get('uuid') or c.get('password')!=record.get('password')):
            raise ClientError('TUIC 认证回读失败。')
        if protocol=='trojan' and c.get('password')!=record.get('password'):
            raise ClientError('Trojan 认证回读失败。')
        if protocol=='hysteria' and c.get('auth')!=record.get('auth'):
            raise ClientError('Hysteria2 认证回读失败。')


def one_client(api,email):
    rows=drafts.list_rows(api.call('clients/list'))
    if len(rows)!=1 or rows[0].get('email')!=email:
        raise ClientError('检测到其他客户端或目标客户端不存在。')


def create_initial(api,body,before):
    client=body['client']
    state={'phase':'creating','email':client['email'],'ids':body['inboundIds'],
           'backup':str(drafts.backup_database()),'pending':'clients/add'}
    save(state,initial=True)
    api.call('clients/add','POST',body)
    one_client(api,client['email'])
    actual=attached(api,client['email'],body['inboundIds'])
    verify_client(client,actual)
    rows=draft_catalog(api)
    for i,row in rows.items():
        # 忽略新写入的客户端，只核对其余入站配置没有变化。
        clean=dict(row)
        settings=dict(obj(row['settings']))
        settings['clients']=[]
        clean['settings']=settings
        if row['enable'] or config_hash(clean)!=config_hash(before[i]):
            raise ClientError('创建用户期间其他入站配置发生变化。')
    check_membership(rows,actual,body['inboundIds'])
    state.update(phase='client-created',pending=None,client_hash=client_digest(actual),
                 inbound_hashes={str(i):config_hash(r) for i,r in rows.items()},enabled=[])
    save(state)
    print('[成功] 初始客户端及精确入站授权已回读；入站仍禁用，订阅仍排除。')


def show_catalog(rows):
    for i,row in sorted(rows.items()):
        print(str(i)+' | '+row['remark']+' | '+row['protocol']+' | '+str(row['port']))


def manual():
    print('半自动：客户端 → 添加客户端；填写独立标识，选择且仅选择获授权入站。')
    print('使用随机 UUID、密码、Auth、Sub ID；VLESS 选择 Vision，其余按协议。')
    print('流量 0 不限，有效期 0 永久；按需设置独立重置周期。保存后逐条核对实际关联。')
    print('确认认证和证书正确后才启用所选入站；其他入站保持禁用，暂不发布订阅。')
    print('完整步骤见 docs/初始用户及入站启用.md。手动配置不会自动生成本工具状态记录。')


def client_create(*, ask=None):
    ask = input if ask is None else ask
    choice=ask('模式 [1 半自动指引/2 自动创建初始用户]（默认 1）：').strip() or '1'
    if choice=='1':
        manual()
        return
    if choice!='2':
        raise ClientError('无效模式。')
    api=drafts.API(drafts.private_record())
    if os.path.lexists(STATE):
        raise ClientError('已有初始客户端操作记录，禁止重试。')
    before=empty_catalog(api)
    show_catalog(before)
    ids=pick(ask('授权入站 ID（英文逗号分隔）：'),before)
    email=name(ask('用户标识：').strip())
    gib=bounded_int(ask('总流量 GiB（0 不限）：').strip(),0,1000000)
    days=bounded_int(ask('有效天数（0 永久）：').strip(),0,36500)
    reset=ask('流量重置 [never/daily/weekly/monthly]（默认 never）：').strip() or 'never'
    day=bounded_int(ask('每月重置日 [1～28]：').strip(),1,28) if reset=='monthly' else 1
    body=payload(email,ids,[before[i]['protocol'] for i in ids],gib,days,reset,day)
    print('【计划】用户 '+email+'；授权 ID '+','.join(map(str,ids))+'；配额 '+str(gib)+' GiB；有效 '+str(days)+' 天；重置 '+reset+'。0 表示不限。')
    print('只在可重装测试 VPS 使用；禁止并行面板修改。不会启用入站。')
    if ask('备份并创建初始客户端？[YES]：').strip()!='YES':
        print('[取消] 未写入。')
        return
    with drafts.lock():
        if os.path.lexists(STATE):
            raise ClientError('已有初始客户端操作记录。')
        current=empty_catalog(api)
        if {i:config_hash(r) for i,r in current.items()}!={i:config_hash(r) for i,r in before.items()}:
            raise ClientError('入站配置已变化，重新检查。')
        try:
            create_initial(api,body,current)
        except BaseException:
            print('[中止] 可能部分写入，检查私有状态与 SQLite 快照；不自动重试或删除。')
            raise
    return True


def ready(api,state,enabled):
    rows=draft_catalog(api)
    ids=state.get('ids')
    if (not isinstance(ids,list) or not ids or any(type(i) is not int for i in ids)
        or len(ids)!=len(set(ids)) or not set(ids)<=set(rows) or not set(enabled)<=set(ids)):
        raise ClientError('授权记录异常。')
    one_client(api,state['email'])
    record=attached(api,state['email'],ids)
    if client_digest(record)!=state.get('client_hash') or record.get('enable') is not True:
        raise ClientError('客户端配置已变化或已禁用。')
    expiry=record.get('expiryTime')
    if type(expiry) is not int or (expiry!=0 and expiry<=int(time.time()*1000)):
        raise ClientError('客户端有效期已过或不合法。')
    check_membership(rows,record,ids)
    for i,row in rows.items():
        if row['enable']!=(i in enabled) or config_hash(row)!=state.get('inbound_hashes',{}).get(str(i)):
            raise ClientError('入站配置或启用状态与已验证记录不一致。')
    return rows


def listeners():
    good,raw=preflight.command(['ss','-H','-lntu'])
    if not good:
        raise ClientError('无法读取 TCP/UDP 监听。')
    try:
        return preflight.parse_ports(raw)
    except ValueError:
        raise ClientError('监听列表格式异常。') from None


def wait_listener(port,attempts=15):
    for n in range(attempts):
        if port in listeners():
            return
        if n+1<attempts:
            time.sleep(1)
    raise ClientError('目标端口未出现监听；配置可能已启用，需人工排查。')


def activate(api,state):
    rows=ready(api,state,[])
    targets={PROTOCOLS[rows[i]['protocol']] for i in state['ids']}
    if targets & listeners():
        raise ClientError('目标端口已有监听。')
    state.update(phase='activating',pending=None,activation_backup=str(drafts.backup_database()))
    save(state)
    enabled=[]
    for i in state['ids']:
        rows=ready(api,state,enabled)
        port=PROTOCOLS[rows[i]['protocol']]
        if port in listeners():
            raise ClientError('启用前发现端口冲突。')
        if rows[i]['protocol']!='vless':
            domain=certificate.domain_name(rows[i]['shareAddr'])
            if not certificate.inspect_pair(certificate.CONFIG/'live'/domain,domain)['valid']:
                raise ClientError('节点证书已无效。')
        state['pending']=i
        save(state)
        api.call('inbounds/setEnable/'+str(i),'POST',{'enable':True})
        enabled.append(i)
        ready(api,state,enabled)
        wait_listener(port)
        state['enabled']=list(enabled)
        state['pending']=None
        save(state)
        print('[通过] 入站 '+str(i)+' 配置启用并检测到目标协议端口监听。')
    state['phase']='activated'
    save(state)
    print('[完成] 仅所选入站已启用；仍排除订阅。监听存在不证明认证或实际连接成功。')


def inbound_activate(*, ask=None):
    ask = input if ask is None else ask
    if ask('模式 [1 半自动指引/2 启用已授权入站]（默认 1）：').strip()!='2':
        manual()
        return
    api=drafts.API(drafts.private_record())
    state=private_json(STATE)
    if state.get('phase')!='client-created' or state.get('pending') is not None or state.get('enabled')!=[]:
        raise ClientError('初始用户未完成或已有启用操作；禁止重试。')
    rows=ready(api,state,[])
    show_catalog({i:rows[i] for i in state['ids']})
    print('将启用上述入站，其他入站保持禁用。可能触发 Xray 重载；仅用于测试机。')
    print('请先确认防火墙、云安全组、目标证书和 REALITY 目标。不会发布订阅。')
    if ask('备份并启用？[YES]：').strip()!='YES':
        print('[取消] 未写入。')
        return
    with drafts.lock():
        if private_json(STATE)!=state:
            raise ClientError('操作状态已变化。')
        try:
            activate(api,state)
        except BaseException:
            print('[中止] 可能已有部分入站启用；查看记录和备份，人工处理，不自动回滚或重试。')
            raise
    return True
