"""Read-only discovery of existing VPS and two independently managed 3X-UI panels."""
import getpass
import hashlib
import http.client
import json
import re
import socket
import ssl
import sys
import urllib.parse

import preflight
import certificate

VERSION='3.12.0'
ENDPOINTS=('server/status','inbounds/options','nodes/list','clients/list')
MAX_RESPONSE=16*1024*1024
MAX_ROWS=100000
PROTOCOLS={'vless','vmess','trojan','hysteria','tuic','shadowsocks','socks',
           'http','mixed','wireguard','amneziawg','dokodemo-door','mtproto'}


class InventoryError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise InventoryError(message)


def endpoint(url):
    try:
        u=urllib.parse.urlsplit(url)
        require(u.scheme=='https' and u.hostname and not u.username and not u.password
                and not u.query and not u.fragment,'仅允许 HTTPS 面板地址，不含登录凭据、查询或片段。')
        require(not any(c.isspace() or ord(c)<32 or ord(c)==127 for c in url),
                '面板地址含非法字符。')
        host=certificate.domain_name(u.hostname)
        port=u.port if u.port is not None else 443
        require(1<=port<=65535,'面板端口无效。')
        path=u.path.rstrip('/')
        require(len(path)<=256 and (not path or re.fullmatch(r'(?:/[A-Za-z0-9_-]+)+',path)),
                '面板路径只接受字母、数字、下划线和连字符。')
        return host,port,path
    except (ValueError,certificate.CertError):
        raise InventoryError('面板地址格式不正确。') from None


class DirectHTTPS(http.client.HTTPSConnection):
    def __init__(self,host,port,*,dial_host,**kwargs):
        super().__init__(host,port,**kwargs)
        self.dial_host=dial_host

    def connect(self):
        sock=socket.create_connection((self.dial_host,self.port),self.timeout)
        try:
            self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class ReadAPI:
    def __init__(self,url,token,loopback=False):
        self.host,self.port,self.path=endpoint(url)
        require(isinstance(token,str) and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',token),
                'API Token 格式异常。')
        self.token=token
        self.dial_host='127.0.0.1' if loopback else self.host
        self.context=ssl.create_default_context()

    def get(self,action):
        require(action in ENDPOINTS,'只允许已审查的 GET 查询接口。')
        conn=DirectHTTPS(self.host,self.port,dial_host=self.dial_host,
                         timeout=25,context=self.context)
        try:
            conn.request('GET',self.path+'/panel/api/'+action,
                         headers={'Authorization':'Bearer '+self.token,'Accept':'application/json'})
            r=conn.getresponse()
            require(r.status==200,'API HTTP '+str(r.status)+'；不跟随跳转。')
            raw=r.read(MAX_RESPONSE+1)
            require(len(raw)<=MAX_RESPONSE,'API 响应过大，停止。')
            data=json.loads(raw)
        except (OSError,http.client.HTTPException,ValueError,RecursionError):
            raise InventoryError('HTTPS API 连接、证书验证或解析失败；不显示原始响应。') from None
        finally:
            conn.close()
        require(isinstance(data,dict) and data.get('success') is True and 'obj' in data,
                'API 返回失败或未知结构；不显示原始响应。')
        return data['obj']


def rows(obj):
    require(isinstance(obj,list) and len(obj)<=MAX_ROWS and all(isinstance(x,dict) for x in obj),
            'API 列表结构不兼容。')
    return obj


def integer(value,minimum=0,maximum=2**63-1):
    require(type(value) is int and minimum<=value<=maximum,'API 数值字段异常。')
    return value


def identifier(value):
    require(isinstance(value,str) and 0<len(value)<=256 and
            not any(ord(c)<32 or ord(c)==127 for c in value),'API 标识字段异常。')
    return value


def version(status):
    require(isinstance(status,dict),'服务状态结构异常。')
    v=status.get('panelVersion')
    require(v in (VERSION,'v'+VERSION),
            '面板版本不是本版审查的 v3.12.0；停止后续查询，不自动升级。')
    return VERSION


def summarize(status,inbound_rows,node_rows,client_rows):
    """Return a redacted summary and transient identifier/quota index for comparison."""
    version(status)
    guid=identifier(status.get('panelGuid'))
    guid_hash=hashlib.sha256(guid.encode()).hexdigest()
    inbound={}
    tags=set()
    duplicate_local_tags=0
    for row in rows(inbound_rows):
        i=integer(row.get('id'),1)
        require(i not in inbound,'面板返回重复入站 ID。')
        port=integer(row.get('port'),1,65535)
        proto=row.get('protocol')
        require(isinstance(proto,str) and 0<len(proto)<=64,'入站协议字段异常。')
        tag=identifier(row.get('tag'))
        node=row.get('nodeId')
        if node is not None:
            integer(node)
        require(type(row.get('enable')) is bool,'入站启用状态字段异常。')
        local=node in (0,None)
        if local and tag in tags:
            duplicate_local_tags+=1
        if local:
            tags.add(tag)
        inbound[i]={'id':i,'protocol':proto if proto in PROTOCOLS else 'other',
                    'port':port,'local':local,'enabled':row['enable'],'clients':0}
    seen=set()
    remote_guids=set()
    remote_count=0
    offline=0
    insecure=0
    for row in rows(node_rows):
        n=integer(row.get('id'))
        transitive=row.get('transitive',False)
        require(type(transitive) is bool,'节点层级字段异常。')
        if not transitive:
            require(n>0 and n not in seen,'直接节点 ID 重复或无效。')
            seen.add(n)
        remote_count+=1
        if row.get('status')!='online':
            offline+=1
        if row.get('scheme')!='https' or row.get('tlsVerifyMode') not in ('verify','pin','mtls'):
            insecure+=1
        if row.get('guid'):
            remote_guids.add(hashlib.sha256(identifier(row['guid']).encode()).hexdigest())
    identities={}
    user_ids=set()
    orphan=0
    disabled=0
    unlimited=0
    missing_traffic=0
    expired_or_depleted=0
    unknown_refs=0
    for row in rows(client_rows):
        uid=integer(row.get('id'),1)
        email=identifier(row.get('email'))
        require(uid not in user_ids and email not in identities,'重复客户端标识或 ID。')
        user_ids.add(uid)
        ids=row.get('inboundIds')
        # Go may encode a nil attachment slice as null.
        if ids is None and 'inboundIds' in row:
            ids=[]
        require(isinstance(ids,list) and all(type(x) is int and x>0 for x in ids)
                and len(ids)==len(set(ids)),'客户端入站关联结构异常。')
        quota=integer(row.get('totalGB'))
        expiry=integer(row.get('expiryTime'),-2**63)
        enabled=row.get('enable')
        require(type(enabled) is bool,'客户端启用状态字段异常。')
        identities[email]=(quota,expiry,enabled)
        if not ids:
            orphan+=1
        for i in ids:
            if i not in inbound:
                unknown_refs+=1
            else:
                inbound[i]['clients']+=1
        disabled+=not enabled
        unlimited+=quota==0
        traffic=row.get('traffic')
        if traffic is None:
            missing_traffic+=1
        else:
            require(isinstance(traffic,dict),'流量统计结构异常。')
            # Already overlaid global counters on some panels. Never sum across panels.
            up=integer(traffic.get('up'))
            down=integer(traffic.get('down'))
            if quota and up+down>=quota:
                expired_or_depleted+=1
    summary={'version':VERSION,'inbounds':sorted(inbound.values(),key=lambda x:x['id']),
             'local_inbounds':sum(x['local'] for x in inbound.values()),
             'remote_inbounds':sum(not x['local'] for x in inbound.values()),
             'remote_nodes':remote_count,'offline_or_unknown_nodes':offline,
             'insecure_node_transport':insecure,'duplicate_local_tags':duplicate_local_tags,
             'client_count':len(identities),'disabled_clients':disabled,'unlimited_clients':unlimited,
             'unattached_clients':orphan,'unknown_inbound_references':unknown_refs,
             'missing_traffic_records':missing_traffic,'quota_at_or_over_limit':expired_or_depleted}
    return summary,identities,guid_hash,remote_guids


def snapshot(api):
    status=api.get('server/status')
    version(status)  # fail before requesting client/credential-bearing responses on unreviewed versions
    inbound=api.get('inbounds/options')
    nodes=api.get('nodes/list')
    clients=api.get('clients/list')
    return summarize(status,inbound,nodes,clients)


def compare(a,b):
    sa,ia,ga,ra=a
    sb,ib,gb,rb=b
    overlap=set(ia)&set(ib)
    blockers=[]
    if ga==gb:
        blockers.append('两个地址返回同一面板 GUID，禁止当作两个独立服务器。')
    if gb in ra or ga in rb:
        blockers.append('至少一侧已发现另一侧节点，需检查已有关联。')
    if sa['remote_nodes'] or sb['remote_nodes']:
        blockers.append('已有节点拓扑；不应直接按两个独立面板接入。')
    if overlap:
        blockers.append('存在同名客户端；不能自动认定为同一用户或合并认证。')
    for summary in (sa,sb):
        if summary['unknown_inbound_references'] or summary['duplicate_local_tags']:
            blockers.append('存在异常入站引用或重复本地 tag，需要先核对。')
            break
    return {'same_panel':ga==gb,'existing_relationship':gb in ra or ga in rb,
            'overlapping_client_identifiers':len(overlap),
            'overlapping_policy_differences':sum(ia[k]!=ib[k] for k in overlap),
            'blockers':blockers,
            'assessment':'manual-review' if blockers else 'candidate-only'}


def local_report(data):
    installed=[k for k,v in data['services'].items() if v in ('loaded','masked')]
    unknown=[k for k,v in data['services'].items() if v=='unknown']
    evidence='3x-ui' if 'x-ui' in installed or '/etc/x-ui/x-ui.db' in data['paths'] else (
        'other-proxy' if installed or data['paths'] else 'not-detected')
    return {'os':{k:data['os'].get(k) for k in ('ID','VERSION_ID')},
            'free_mib':data['free_bytes']//1024**2,'systemd':data['systemd'],
            'installed_service_units':sorted(installed),'unknown_service_units':sorted(unknown),
            'known_config_paths':sorted(data['paths']),
            'listening_ports':None if data['ports'] is None else
                [{'transport':p,'port':n} for p,n in sorted(data['ports'])],
            'environment':evidence,'new_install_blockers':preflight.assess(data,'master')}


def existing_scan():
    print('【已有 VPS 本机盘点】只读，不安装、不重启、不读取代理配置内容。')
    print(json.dumps(local_report(preflight.collect()),ensure_ascii=False,indent=2))
    print('[说明] 仅识别已知服务单元及路径，未识别不代表没有运行其他代理。')
    print('有 3X-UI 时可继续 panel-inventory；sing-box/h-ui 等需另行迁移评估。')


def input_panel(label):
    require(sys.stdin.isatty(),'需要交互式终端输入面板认证信息。')
    mode=input(label+'连接 [1 HTTPS 直连/2 本机回环或 SSH 转发]（默认 1）：').strip() or '1'
    require(mode in ('1','2'),'无效连接模式。')
    url=getpass.getpass(label+'完整 HTTPS 面板地址（含实际端口及私有路径，不回显）：').strip()
    host,port,_=endpoint(url)
    print('目标 TLS 域名：'+host+'；端口：'+str(port)+'；'+('连接 127.0.0.1' if mode=='2' else '直接连接域名'))
    if input('确认仅向该面板发送认证并执行 GET 查询？[YES]：').strip()!='YES':
        return None
    token=getpass.getpass(label+'API Token（不保存、不回显）：').strip()
    return ReadAPI(url,token,loopback=mode=='2')


def panel_inventory():
    print('【3X-UI 只读盘点】仅 v3.12.0；不修改服务器。')
    api=input_panel('当前面板')
    if api is None:
        print('[取消]')
        return
    result=snapshot(api)
    print(json.dumps(result[0],ensure_ascii=False,indent=2))
    print('[完成] 不显示用户标识、凭据、节点地址或原始响应；统计为当前 API 报告，不证明实际认证和配额执行。')


def compare_panels():
    print('【两台 3X-UI 接入兼容性检查】当前仅检查，不注册节点。')
    master=input_panel('拟主服务器')
    if master is None:
        print('[取消]')
        return
    a=snapshot(master)
    worker=input_panel('拟从服务器')
    if worker is None:
        print('[取消]')
        return
    b=snapshot(worker)
    result=compare(a,b)
    print(json.dumps({'master':a[0],'worker':b[0],'comparison':result},ensure_ascii=False,indent=2))
    print('[完成] 未注册主从、未合并用户、未累计跨服务器流量。')
    print('candidate-only 仅表示此项只读预检未发现所列冲突；不能直接授权写入。')
