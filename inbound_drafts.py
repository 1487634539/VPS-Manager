"""3X-UI v3.12.0 本地入站准备：仅创建禁用、无用户、未发布的入站。"""
import contextlib
import fcntl
import http.client
import json
import os
import pathlib
import re
import socket
import sqlite3
import ssl
import stat
import tempfile

import certificate
import panel_install
import preflight

STATE_DIR=pathlib.Path('/etc/vps-manager')
JOURNAL=STATE_DIR/'inbound-drafts.json'
BACKUP_DIR=pathlib.Path('/var/backups/vps-manager')
MAX_RESPONSE=16*1024**2
SPECS=(('vless','Reality','tcp',443),('hysteria','Hy2','udp',443),
       ('tuic','TUIC','udp',8443),('trojan','Trojan','tcp',8443))


class InboundError(Exception):
    pass


def validate_prefix(prefix):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',prefix):
        raise InboundError('节点名称前缀须为 1～40 位字母、数字、下划线或连字符。')
    return prefix


def keypair(obj):
    if not isinstance(obj,dict):
        raise InboundError('REALITY 密钥生成响应异常。')
    keys=(obj.get('privateKey'),obj.get('publicKey'))
    if not all(isinstance(x,str) and re.fullmatch(r'[A-Za-z0-9_-]{43}',x) for x in keys):
        raise InboundError('REALITY 密钥格式不符合 X25519 Base64URL。')
    return keys


def tls_settings(domain,folder,quic):
    return {'serverName':domain,'minVersion':'1.3' if quic else '1.2',
            'maxVersion':'1.3','alpn':['h3'] if quic else ['h2','http/1.1'],
            'certificates':[{'certificateFile':str(folder/'fullchain.pem'),
                             'keyFile':str(folder/'privkey.pem'),
                             'usage':'encipherment','oneTimeLoading':False}],
            'settings':{'fingerprint':''}}


def payloads(prefix,domain,target,folder,keys,short_id):
    prefix=validate_prefix(prefix)
    domain=certificate.domain_name(domain)
    target=certificate.domain_name(target)
    if target==domain:
        raise InboundError('REALITY 目标不可与本节点域名相同。')
    private,public=keypair({'privateKey':keys[0],'publicKey':keys[1]})
    if not re.fullmatch(r'[0-9a-f]{16}',short_id):
        raise InboundError('Short ID 格式异常。')
    result=[]
    for i,(protocol,suffix,transport,port) in enumerate(SPECS,1):
        settings={'clients':[]}
        stream={}
        if protocol=='vless':
            settings.update(decryption='none',encryption='none')
            stream={'network':'tcp','security':'reality','tcpSettings':{},
                    'realitySettings':{'show':False,'xver':0,'target':target+':443',
                    'serverNames':[target],'privateKey':private,'shortIds':[short_id],
                    'maxTimediff':0,'minClientVer':'','maxClientVer':'',
                    'settings':{'publicKey':public,'fingerprint':'chrome',
                                'serverName':'','spiderX':'/'}}}
        elif protocol=='hysteria':
            settings['version']=2
            stream={'network':'hysteria','security':'tls',
                    'hysteriaSettings':{'version':2,'udpIdleTimeout':60},
                    'tlsSettings':tls_settings(domain,folder,True)}
        elif protocol=='tuic':
            settings['server']={'certificate':str(folder/'fullchain.pem'),
                 'private_key':str(folder/'privkey.pem'),'sni':domain,
                 'congestion_control':'bbr','alpn':['h3'],'udp_relay_mode':'native',
                 'zero_rtt_handshake':False,'log_level':'info','max_idle_time':15,
                 'authentication_timeout':3,'max_udp_relay_packet_size':1500}
        else:
            stream={'network':'tcp','security':'tls','tcpSettings':{},
                    'tlsSettings':tls_settings(domain,folder,False)}
        result.append({'remark':prefix+'-'+suffix,'protocol':protocol,'port':port,
                       'listen':'','enable':False,'excludeFromSub':True,
                       'up':0,'down':0,'total':0,'expiryTime':0,'trafficReset':'never',
                       'trafficResetDay':1,'subSortIndex':i,'shareAddrStrategy':'custom',
                       'shareAddr':domain,'disableFlow':False,'settings':settings,
                       'streamSettings':stream if stream else '',
                       'sniffing':{'enabled':False} if protocol!='tuic' else ''})
    return result


class LocalHTTPS(http.client.HTTPSConnection):
    """只连接 127.0.0.1；证书及 SNI 仍使用真正域名。"""
    def connect(self):
        sock=socket.create_connection(('127.0.0.1',self.port),self.timeout)
        try:
            self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class API:
    def __init__(self,info,*,allow_settings=False):
        self.allow_settings=allow_settings
        self.domain=certificate.domain_name(info['domain'])
        self.base='/'+info['base_path']+'/panel/api/'
        self.token=info['api_token']
        self.context=ssl.create_default_context()

    def call(self,path,method='GET',body=None):
        # 仅允许已知的本地端点；不跟随跳转、不使用环境代理。
        if path.startswith('setting/') and not self.allow_settings:
            raise InboundError('当前操作不允许调用设置接口。')
        if not re.fullmatch(r'(?:server/(?:status|getNewX25519Cert)|nodes/list|setting/(?:all|update)|inbounds/(?:list|add|get/[1-9][0-9]*|setEnable/[1-9][0-9]*)|clients/(?:list|add|get/[A-Za-z0-9][A-Za-z0-9_-]{0,39}))',path):
            raise InboundError('不允许调用此接口。')
        if method!=('POST' if path in ('inbounds/add','clients/add','setting/all','setting/update') or path.startswith('inbounds/setEnable/') else 'GET'):
            raise InboundError('API 方法不匹配。')
        conn=LocalHTTPS(self.domain,2053,timeout=25,context=self.context)
        try:
            data=None if body is None else json.dumps(body).encode()
            conn.request(method,self.base+path,body=data,headers={
                'Authorization':'Bearer '+self.token,'Content-Type':'application/json',
                'Accept':'application/json'})
            response=conn.getresponse()
            if response.status!=200:
                raise InboundError('本地 API 返回 HTTP '+str(response.status)+'。')
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:
                raise InboundError('API 响应大小超限。')
            value=json.loads(raw)
        except (OSError,http.client.HTTPException,ValueError):
            raise InboundError('本地 HTTPS API 连接或解析失败。若为写请求，提交结果可能未知，不自动重试。') from None
        finally:
            conn.close()
        if not isinstance(value,dict) or value.get('success') is not True or ((method=='GET' or path=='setting/all') and 'obj' not in value):
            raise InboundError('API 未报告成功或结构异常；不显示原始响应。')
        return value.get('obj')


def private_record():
    if os.geteuid()!=0:
        raise InboundError('请以 root 执行。')
    path=panel_install.RESULT
    if not path.is_file() or path.is_symlink():
        raise InboundError('仅支持本工具新装且已完成 TLS 检查的面板。')
    st=path.lstat()
    if st.st_uid!=0 or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise InboundError('安装记录权限异常。')
    try:
        info=json.loads(path.read_text())
        if (info['phase']!='tls-verified' or info['version']!=panel_install.VERSION or
            info['port']!=2053 or info['listen']!='127.0.0.1' or
            not re.fullmatch(r'[0-9a-f]{32}',info['base_path']) or
            not re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',info['api_token'])):
            raise ValueError
        certificate.domain_name(info['domain'])
        return info
    except (KeyError,TypeError,ValueError):
        raise InboundError('安装记录不兼容。') from None


def list_rows(obj):
    if not isinstance(obj,list) or not all(isinstance(x,dict) for x in obj):
        raise InboundError('API 列表结构未知，停止。')
    return obj


def guard(api):
    status=api.call('server/status')
    if not isinstance(status,dict) or status.get('panelVersion') not in ('3.12.0','v3.12.0'):
        raise InboundError('实际面板版本不是已审查的 v3.12.0。')
    if list_rows(api.call('nodes/list')):
        raise InboundError('检测到已关联节点，禁止运行新面板初始化。')
    if list_rows(api.call('inbounds/list')):
        raise InboundError('已有入站，禁止重复或覆盖创建。')
    ok,raw=preflight.command(['ss','-H','-lntu'])
    if not ok:
        raise InboundError('无法读取监听端口。')
    try:
        occupied=preflight.parse_ports(raw)
    except ValueError:
        raise InboundError('监听端口解析失败。') from None
    if occupied & {(s[2],s[3]) for s in SPECS}:
        raise InboundError('目标 TCP/UDP 端口已被占用。')


@contextlib.contextmanager
def lock():
    certificate.private_dir(STATE_DIR)
    fd=os.open(STATE_DIR/'inbound-drafts.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise InboundError('已有入站初始化任务。') from None
        yield


def backup_database():
    certificate.private_dir(BACKUP_DIR)
    db=panel_install.DB/'x-ui.db'
    if not db.is_file() or db.is_symlink():
        raise InboundError('标准 SQLite 数据库不存在。')
    fd,name=tempfile.mkstemp(prefix='before-inbound-drafts-',suffix='.db',dir=BACKUP_DIR)
    os.close(fd)
    path=pathlib.Path(name)
    try:
        with contextlib.closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=10)) as src, \
             contextlib.closing(sqlite3.connect(path,timeout=10)) as dst:
            src.backup(dst,pages=128,sleep=0.1)
            if dst.execute('PRAGMA quick_check').fetchall()!=[('ok',)]:
                raise InboundError('SQLite 快照检查失败。')
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def subset(expected,actual):
    """允许服务端增加默认字段；列表要求严格一致。"""
    if isinstance(expected,dict):
        return isinstance(actual,dict) and all(k in actual and subset(v,actual[k]) for k,v in expected.items())
    if isinstance(expected,list):
        return isinstance(actual,list) and len(expected)==len(actual) and all(subset(a,b) for a,b in zip(expected,actual))
    return type(expected)==type(actual) and expected==actual


def readback(expected,actual):
    if not isinstance(actual,dict) or actual.get('nodeId') not in (None,0):
        raise InboundError('入站回读不是本地入站。')
    for field in ('remark','protocol','port','listen','enable','excludeFromSub',
                  'shareAddr','shareAddrStrategy','subSortIndex','total','expiryTime'):
        if field not in actual or not subset(expected[field],actual[field]):
            raise InboundError('入站关键字段回读不一致：'+field)
    for field in ('settings','streamSettings','sniffing'):
        want=expected[field]
        value=actual.get(field)
        if isinstance(value,str) and value:
            try:
                value=json.loads(value)
            except ValueError:
                raise InboundError('入站配置 JSON 解析失败。') from None
        if want=='':
            if value not in ('',None,{}):
                raise InboundError('入站不应包含额外配置：'+field)
        elif not subset(want,value):
            raise InboundError('入站嵌套字段回读不一致：'+field)
    if not isinstance(actual.get('id'),int) or isinstance(actual['id'],bool) or actual['id']<=0:
        raise InboundError('入站 ID 异常。')
    return actual['id']


def save_progress(data,initial=False):
    if initial:
        panel_install.write_private(JOURNAL,data)
        return
    fd,name=tempfile.mkstemp(prefix='.inbound-drafts-',dir=STATE_DIR)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(data,f,ensure_ascii=False,indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,JOURNAL)
    finally:
        pathlib.Path(name).unlink(missing_ok=True)


def create_drafts(api,items):
    # 每次写入前核对当前清单；只允许本次已确认的记录存在。
    confirmed=[]
    progress={'phase':'creating','backup':str(backup_database()),'confirmed':confirmed,
              'pending':None}
    save_progress(progress,initial=True)
    for item in items:
        rows=list_rows(api.call('inbounds/list'))
        ids={x.get('id') for x in rows}
        if len(rows)!=len(confirmed) or ids!={x['id'] for x in confirmed}:
            raise InboundError('入站列表已变化，不继续写入。')
        progress['pending']=item['remark']
        save_progress(progress)
        api.call('inbounds/add','POST',item)
        rows=list_rows(api.call('inbounds/list'))
        match=[x for x in rows if x.get('remark')==item['remark']]
        if len(match)!=1 or len(rows)!=len(confirmed)+1:
            raise InboundError('新增入站结果不唯一，禁止重试。')
        ident=match[0].get('id')
        if type(ident) is not int or ident<=0 or ident in ids:
            raise InboundError('新增 ID 无效。')
        result=api.call('inbounds/get/'+str(ident))
        if readback(item,result)!=ident:
            raise InboundError('回读 ID 不匹配。')
        confirmed.append({'id':ident,'remark':item['remark']})
        progress['pending']=None
        save_progress(progress)
        print('[通过] '+item['remark']+' 已保存禁用态，ID '+str(ident))
    progress['phase']='drafts-created'
    save_progress(progress)


def preview():
    print('【四协议规划】全部禁用，无客户端，不进入订阅。')
    for protocol,suffix,transport,port in SPECS:
        print(f'{suffix:8} {transport.upper()} {port}')
    print('REALITY 使用管理员指定目标及独立随机密钥；其他协议使用节点域名证书。')
    print('半自动：入站 → 添加入站，按上面端口及 docs/四协议入站.md 配置，关闭启用及订阅输出，客户端留空。')
    print('不创建用户、不启用监听、不重启现有服务。')


def inbound_drafts(*, ask=None):
    ask = input if ask is None else ask
    choice=ask('模式 [1 预览/半自动指引/2 自动创建禁用入站]（默认 1）：').strip() or '1'
    if choice=='1':
        preview()
        return
    if choice!='2':
        raise InboundError('无效模式。')
    info=private_record()
    if os.path.lexists(JOURNAL):
        raise InboundError('已有初始化记录，需人工核对；禁止自动重试。')
    api=API(info)
    guard(api)
    prefix=validate_prefix(ask('节点名称前缀（如 JapanVps）：').strip())
    domain=certificate.domain_name(ask('节点证书域名：'))
    target=certificate.domain_name(ask('已验证适用的 REALITY 目标域名（不带端口）：'))
    folder=certificate.CONFIG/'live'/domain
    if not certificate.inspect_pair(folder,domain)['valid']:
        raise InboundError('节点证书有效期检查失败。')
    if target==domain:
        raise InboundError('目标域名不可与本节点相同。')
    preview()
    print('节点前缀：'+prefix+'；节点域名：'+domain+'；REALITY 目标：'+target+':443。')
    print('目标适配性及真实协议连接未验证。请只在可重装测试 VPS 使用；停止并行面板操作。')
    if ask('确认备份并创建 4 条禁用入站？[YES]：').strip()!='YES':
        print('[取消] 未写入。')
        return
    with lock():
        if os.path.lexists(JOURNAL):
            raise InboundError('已存在初始化记录。')
        guard(api)
        if not certificate.inspect_pair(folder,domain)['valid']:
            raise InboundError('证书状态改变。')
        import secrets
        keys=keypair(api.call('server/getNewX25519Cert'))
        items=payloads(prefix,domain,target,folder,keys,secrets.token_hex(8))
        try:
            create_drafts(api,items)
        except BaseException:
            print('[中止] 可能已部分写入；查看私有初始化记录及备份。不会自动删除或重试。')
            raise
    print('[完成] 四条入站均已按禁用态回读。尚未启用、创建客户端或配置订阅。')
    return True
