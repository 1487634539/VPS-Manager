"""Online, fail-closed per-account HTTPS subscription center (development preview).

Only reviewed panel reads. No native subscription forwarding, arbitrary URLs,
server private keys, raw inbound settings or upstream credentials in responses.
Every request revalidates the complete selected fleet, with no stale cache.
"""
import contextlib
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import threading
import time
import uuid

import bootstrap_client as boot
import certificate as cert
import cluster_users as cluster
import daily_users as daily
import existing_inventory as inv
import node_registration as reg
import server_registry as registry
import subscription as sub

PROTOS=('vless','hysteria2','tuic','trojan')
TOKEN=r'[0-9a-f]{64}'
SCOPE=r'(?:all|[A-Z]{2}(?:-[A-Z0-9]{1,8})?)'
PATH=re.compile(r'/v1/('+TOKEN+r')/(mihomo|direct|sing-box|provider/('+SCOPE+r')/(all|vless|hysteria2|tuic|trojan))')
MAX_CONFIG=256*1024
MAX_BODY=1024*1024
MAX_ACCOUNTS=20
TEST_URL='https://www.gstatic.com/generate_204'
# Explicit domain suffix rules rather than external rule downloads in sing-box.
APPS={'AI':('openai.com','chatgpt.com','oaistatic.com','oaiusercontent.com','anthropic.com','claude.ai','gemini.google.com'),
      'GOOGLE':('google.com','googleapis.com','gstatic.com','googleusercontent.com','youtube.com','googlevideo.com'),
      'STREAM':('netflix.com','nflxvideo.net','nflximg.net','disneyplus.com','hulu.com','spotify.com'),
      'SOCIAL':('telegram.org','t.me','twitter.com','x.com','facebook.com','instagram.com','whatsapp.com'),
      'DEV':('github.com','githubusercontent.com','githubassets.com','gitlab.com','docker.com','docker.io','npmjs.org')}
class CenterError(Exception):
    pass

class Denied(CenterError):
    pass

class Unsupported(CenterError):
    pass

def require(ok,msg):
    if not ok:
        raise CenterError(msg)

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()

def account_binding(master_guid,record):
    subid=record.get('subId')
    ident=inv.integer(record.get('id'),1)
    require(isinstance(subid,str) and re.fullmatch(r'[0-9a-f]{32}',subid),'仅支持随机32位原生订阅ID。')
    return boot.digest([master_guid,ident,record['email'],subid])

def validate(cfg):
    require(isinstance(cfg,dict) and set(cfg)=={'schema','domain','port','bind','panels','accounts'}
            and cfg['schema']==1,'订阅中心配置版本或字段无效。')
    require(cert.domain_name(cfg['domain'])==cfg['domain'],'订阅域名必须规范。')
    require(type(cfg['port']) is int and 1024<=cfg['port']<=65535,'独立 HTTPS 端口须为1024～65535。')
    bind=ipaddress.IPv4Address(cfg['bind'])
    require(str(bind)==cfg['bind'] and (str(bind)=='127.0.0.1' or bind.is_global)
            and not bind.is_multicast and not bind.is_reserved,'仅允许回环或明确公网IPv4绑定。')
    panels=cfg['panels']
    require(isinstance(panels,list) and 1<=len(panels)<=8,'面板数量无效。')
    ids=set()
    for i,p in enumerate(panels):
        require(isinstance(p,dict) and set(p)=={'url','token','guid','region','loopback'},'面板字段无效。')
        inv.endpoint(p['url'])
        require(isinstance(p['token'],str) and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',p['token']),'面板凭据格式异常。')
        require(isinstance(p['guid'],str) and re.fullmatch(TOKEN,p['guid']) and p['guid'] not in ids,'面板身份重复或异常。')
        require(isinstance(p['region'],str) and re.fullmatch(registry.REGION,p['region']),'地区格式异常。')
        require(type(p['loopback']) is bool and (i==0 or not p['loopback']),'仅主面板允许本机回环连接。')
        ids.add(p['guid'])
    accounts=cfg['accounts']
    require(isinstance(accounts,dict) and len(accounts)<=MAX_ACCOUNTS,'在线订阅账号数量无效。')
    hashes=set()
    for email,a in accounts.items():
        require(boot.name(email)==email and isinstance(a,dict) and set(a)=={'token_hash','binding'},
                '在线订阅账号字段异常。')
        require(all(isinstance(a[k],str) and re.fullmatch(TOKEN,a[k]) for k in ('token_hash','binding'))
                and a['token_hash'] not in hashes,'在线订阅凭据格式或唯一性异常。')
        hashes.add(a['token_hash'])
    return cfg

def api_for(p):
    return inv.ReadAPI(p['url'],p['token'],p['loopback'])

def capture(cfg,*,apis=None,lab=False):
    # Supplied clients are only for isolated contract fixtures; production always
    # constructs normal certificate-verifying ReadAPI from root-installed config.
    clients=[api_for(p) for p in cfg['panels']] if apis is None else apis
    require(len(clients)==len(cfg['panels']),'面板配置不完整。')
    master=clients[0]
    if len(clients)==1:
        a=reg.snap(master)
        c={'master':a,'au':reg.validated_users(master,a),'peers':[]}
        require(not inv.rows(master.get('nodes/list')),'单机配置出现远程节点。')
    else:
        c=cluster.capture(master,clients[1:],lab=lab)
    require(c['master'][0]==cfg['panels'][0]['guid'],'主面板身份变化。')
    require({p['worker'][0] for p in c['peers']}=={p['guid'] for p in cfg['panels'][1:]},
            '实际从面板集合与订阅中心登记不符。')
    return c

def signature(c):
    return boot.digest({'master':daily.stable(c['master']),
                        'peers':[{'node':p['node'],'worker':daily.stable(p['worker']),
                                  'mapping':p['mapping'],'address':p['node_address'],'tags':p['tags']} for p in c['peers']]})

def issue(cfg,email,c):
    require(email in c['au'],'账号不存在。')
    token=secrets.token_hex(32)
    binding=account_binding(c['master'][0],c['au'][email]['client'])
    return dict(cfg,accounts=dict(cfg['accounts'],**{email:{'token_hash':digest(token),'binding':binding}})),token

def authenticate(cfg,token):
    candidate=digest(token)
    match=None
    # Fixed maximum account count; no early exit on a matching digest.
    for email,entry in cfg['accounts'].items():
        if hmac.compare_digest(candidate,entry['token_hash']):
            match=email
    if match is None:
        raise Denied('订阅不存在。')
    return match

def user_state(c,email,entry):
    d=c['au'].get(email)
    if not d:
        raise Denied('订阅不存在。')
    r=d['client']
    if not hmac.compare_digest(account_binding(c['master'][0],r),entry['binding']):
        raise Denied('账号身份已变化。')
    quota=inv.integer(r.get('totalGB'))
    used=inv.integer(d.get('usedTraffic'))
    expiry=r.get('expiryTime')
    if (r.get('enable') is not True or (quota>0 and used>=quota) or
        type(expiry) is not int or expiry<0 or (expiry and expiry<=time.time()*1000)):
        raise Denied('账号不可用。')
    return r,{'used':used,'total':quota,'expire':expiry//1000}

def nonempty(value):
    require(isinstance(value,str) and 0<len(value)<=512 and not any(ord(c)<32 or ord(c)==127 for c in value),'认证字段异常。')
    return value

def uuid_value(value):
    value=nonempty(value)
    require(str(uuid.UUID(value))==value.lower(),'UUID 格式异常。')
    return value

def tls_domain(value):
    return cert.domain_name(value)

def transport_proxy(row,record,address,name):
    """Rebuild the exact reviewed four direct transports; never forward raw settings."""
    p=row['protocol']
    require(p in sub.TYPES,'入站协议不支持。')
    addr=cert.domain_name(address)
    port=inv.integer(row.get('port'),1,65535)
    cfg={'name':name,'type':sub.TYPES[p],'server':addr,'port':port,'udp':True}
    settings=boot.obj(row['settings'])
    if p=='tuic':
        server=boot.obj(settings['server'])
        require(server.get('udp_relay_mode') in ('native',None,'') and server.get('zero_rtt_handshake') in (False,None)
                and server.get('congestion_control') in ('bbr','cubic','new_reno',None,''),'TUIC 非标准服务配置。')
        require(server.get('alpn') in (None,[],['h3']),'TUIC ALPN 不支持。')
        cfg.update(uuid=uuid_value(record.get('uuid')),password=nonempty(record.get('password')),
                   sni=tls_domain(server.get('sni') or addr),alpn=['h3'],
                   **{'skip-cert-verify':False,'reduce-rtt':False,'udp-relay-mode':'native',
                      'congestion-controller':server.get('congestion_control') or 'bbr'})
        return cfg
    stream=boot.obj(row['streamSettings'])
    network=stream.get('network')
    require(not stream.get('sockopt',{}).get('dialerProxy') if isinstance(stream.get('sockopt',{}),dict) else False,
            '非标准传输配置。')
    if p=='vless':
        require(network in ('tcp','raw') and stream.get('security')=='reality' and
                settings.get('decryption') in (None,'none') and settings.get('encryption') in (None,'none') and
                row.get('disableFlow') in (None,False) and record.get('flow')==boot.FLOW,
                '仅支持 RAW/TCP REALITY Vision 标准入站。')
        reality=boot.obj(stream['realitySettings'])
        public=boot.obj(reality['settings']).get('publicKey')
        names=reality.get('serverNames')
        shorts=reality.get('shortIds')
        require(isinstance(public,str) and re.fullmatch(r'[A-Za-z0-9_-]{43}',public)
                and isinstance(names,list) and bool(names)
                and isinstance(shorts,list) and bool(shorts) and isinstance(shorts[0],str)
                and re.fullmatch(r'(?:[0-9a-f]{2}){1,8}',shorts[0]),'Reality 公钥/SNI/Short ID 异常。')
        header=stream.get('tcpSettings',{}).get('header',{})
        require(not header or header.get('type')=='none','不支持 TCP HTTP 伪装。')
        cfg.update(uuid=uuid_value(record.get('uuid')),flow=boot.FLOW,tls=True,network='tcp',
                   servername=tls_domain(names[0]),**{'client-fingerprint':'chrome',
                     'reality-opts':{'public-key':public,'short-id':shorts[0],'support-x25519mlkem768':True}})
        return cfg
    require(stream.get('security')=='tls','仅支持证书校验的 TLS 入站。')
    tls=boot.obj(stream['tlsSettings'])
    require(tls.get('allowInsecure') in (None,False) and not tls.get('echConfigList'),'TLS 不安全或未支持。')
    sni=tls_domain(tls.get('serverName') or addr)
    if p=='hysteria':
        h=boot.obj(stream['hysteriaSettings'])
        require(network=='hysteria' and settings.get('version')==2 and h.get('version')==2 and
                not settings.get('obfs') and not h.get('obfs') and tls.get('alpn') in (None,[],['h3']),
                '仅支持未配置额外混淆的标准 Hysteria2。')
        cfg.update(password=nonempty(record.get('auth')),sni=sni,alpn=['h3'],**{'skip-cert-verify':False})
    else:
        require(network in ('tcp','raw'),'仅支持 TCP Trojan。')
        header=stream.get('tcpSettings',{}).get('header',{})
        require(not header or header.get('type')=='none','不支持 TCP HTTP 伪装。')
        alpn=tls.get('alpn') or ['h2','http/1.1']
        require(isinstance(alpn,list) and bool(alpn) and all(a in ('h2','http/1.1') for a in alpn),'Trojan ALPN 不支持。')
        cfg.update(password=nonempty(record.get('password')),sni=sni,alpn=alpn,**{'skip-cert-verify':False})
    return cfg

def authorized_nodes(cfg,c,email,entry):
    record,stats=user_state(c,email,entry)
    ids=daily.links(c['au'][email])
    master_rows=c['master'][1]
    by_guid={p['guid']:p['region'] for p in cfg['panels']}
    result=[]
    endpoints=set()
    for ident in ids:
        row=master_rows[ident]
        if row.get('enable') is not True or row.get('excludeFromSub') is not False:
            continue
        peer=None
        actual=row
        guid=c['master'][0]
        if row.get('nodeId') not in (None,0):
            candidates=[p for p in c['peers'] if p['node']==row['nodeId'] and ident in p['mapping'].values()]
            require(len(candidates)==1,'远程授权未唯一核对。')
            peer=candidates[0]
            wi=next(i for i,j in peer['mapping'].items() if j==ident)
            actual=peer['worker'][1][wi]
            guid=peer['worker'][0]
            require(actual.get('enable') is True and actual.get('excludeFromSub') is False,
                    '实际从面板未启用或未发布。')
        strategy=actual.get('shareAddrStrategy')
        if strategy=='custom':
            address=actual['shareAddr']
        elif strategy=='node' and peer is not None and actual.get('shareAddr')=='':
            address=peer['node_address']
        else:
            raise Unsupported('分享地址策略不支持。')
        region=by_guid[guid]
        name=region+'-'+sub.TYPES[row['protocol']].upper()+'-'+str(ident)
        proxy=transport_proxy(actual,record,address,name)
        endpoint=(proxy['type'],proxy['server'],proxy['port'])
        require(endpoint not in endpoints,'代理端点重复。')
        endpoints.add(endpoint)
        result.append((region,proxy))
    if not result:
        raise Denied('没有可发布的授权入站。')
    return result,stats

def base_url(cfg):
    return 'https://'+cfg['domain']+':'+str(cfg['port'])

def subset(nodes,region='all',protocol='all'):
    return [(r,p) for r,p in nodes if (region=='all' or r==region) and (protocol=='all' or p['type']==protocol)]

def group_specs(nodes):
    regions=sorted({r for r,_ in nodes})
    protocols=sorted({p['type'] for _,p in nodes})
    return [('REGION-'+r,r,'all') for r in regions]+[('PROTO-'+p.upper(),'all',p) for p in protocols]

def mihomo(cfg,token,nodes,*,provider):
    domains={cfg['domain'],*[p['server'] for _,p in nodes]}
    result=sub.routing(domains)
    result['bind-address']='127.0.0.1'
    result['proxy-groups']=[]
    if provider:
        result['proxy-providers']={}
    else:
        result['proxies']=[p for _,p in nodes]
    def source(region,proto):
        selected=subset(nodes,region,proto)
        require(bool(selected),'空策略组。')
        if not provider:
            return {'proxies':[p['name'] for _,p in selected]}
        tag='P-'+region+'-'+proto
        if tag not in result['proxy-providers']:
            result['proxy-providers'][tag]={'type':'http',
                 'url':base_url(cfg)+'/v1/'+token+'/provider/'+region+'/'+proto,
                 'path':'./proxy_providers/vps-'+digest(token+'/'+region+'/'+proto)[:24]+'.yaml',
                 'interval':900,'proxy':'DIRECT',
                 'health-check':{'enable':True,'url':TEST_URL,'interval':300}}
        return {'use':[tag],'empty-fallback':'REJECT'}
    groups=result['proxy-groups']
    specs=group_specs(nodes)
    choices=['AUTO','FALLBACK']+[x[0] for x in specs]
    groups.append({'name':'PROXY','type':'select','proxies':choices})
    for name,kind in [('AUTO','url-test'),('FALLBACK','fallback')]:
        g={'name':name,'type':kind,'url':TEST_URL,'interval':300,**source('all','all')}
        if kind=='url-test':
            g['tolerance']=50
        groups.append(g)
    for name,region,proto in specs:
        groups.append({'name':name,'type':'select',**source(region,proto)})
    for app in APPS:
        groups.append({'name':app,'type':'select','proxies':['PROXY',*choices]})
    # Use reviewed base DNS and explicit app rules before general geosite rules.
    app_rules=['DOMAIN-SUFFIX,'+d+','+app for app,ds in APPS.items() for d in ds]
    at=next(i for i,r in enumerate(result['rules']) if r.startswith('GEOSITE,google,'))
    result['rules'][at:at]=app_rules
    return result

def singbox(cfg,nodes):
    # Upstream sing-box REALITY compatibility with the pinned Xray hybrid
    # handshake is not established. Never advertise an unusable node by default.
    nodes=[(r,p) for r,p in nodes if p['type']!='vless']
    if not nodes:
        raise Unsupported('sing-box 暂无兼容的已授权节点。')
    out=[]
    for _,p in nodes:
        item={'type':p['type'],'tag':p['name'],'server':p['server'],'server_port':p['port'],
              'password':p['password'],'tls':{'enabled':True,'server_name':p['sni'],'insecure':False,'alpn':p['alpn']}}
        if p['type']=='tuic':
            item.update(uuid=p['uuid'],congestion_control=p['congestion-controller'],udp_relay_mode='native',zero_rtt_handshake=False)
        out.append(item)
    names=[p['name'] for _,p in nodes]
    specs=group_specs(nodes)
    choices=['AUTO']+[x[0] for x in specs]
    groups=[{'type':'selector','tag':'PROXY','outbounds':choices,'default':'AUTO'},
            {'type':'urltest','tag':'AUTO','outbounds':names,'url':TEST_URL,'interval':'5m','tolerance':50}]
    for name,r,p in specs:
        groups.append({'type':'selector','tag':name,'outbounds':[x['name'] for _,x in subset(nodes,r,p)]})
    for app in APPS:
        groups.append({'type':'selector','tag':app,'outbounds':['PROXY',*choices]})
    domains=sorted({cfg['domain'],*[p['server'] for _,p in nodes]})
    return {'log':{'level':'warn'},'inbounds':[{'type':'mixed','tag':'mixed-in','listen':'127.0.0.1','listen_port':7890}],
            'outbounds':groups+out+[{'type':'direct','tag':'DIRECT'}],
            'dns':{'servers':[{'type':'udp','tag':'bootstrap','server':'223.5.5.5'},
                              {'type':'https','tag':'remote','server':'1.1.1.1','detour':'PROXY'}],
                   'rules':[{'domain':domains,'action':'route','server':'bootstrap'},
                            {'domain_suffix':['.cn','.local'],'action':'route','server':'bootstrap'}],
                   'final':'remote','strategy':'ipv4_only'},
            'route':{'default_domain_resolver':'bootstrap','auto_detect_interface':True,
                     'rules':[{'action':'sniff'},{'protocol':'dns','action':'hijack-dns'},
                              {'domain':domains,'action':'route','outbound':'DIRECT'},
                              {'ip_is_private':True,'action':'route','outbound':'DIRECT'}]+
                             [{'domain_suffix':list(ds),'action':'route','outbound':app} for app,ds in APPS.items()]+
                             [{'domain_suffix':['.cn'],'action':'route','outbound':'DIRECT'}],
                     'final':'PROXY'}}

def render(cfg,token,nodes,route):
    if route=='mihomo':
        return mihomo(cfg,token,nodes,provider=True)
    if route=='direct':
        return mihomo(cfg,token,nodes,provider=False)
    if route=='sing-box':
        return singbox(cfg,nodes)
    _,region,proto=route.split('/')
    # Existing provider URLs remain valid after revoking a particular scope.
    # Empty authorized scope returns empty proxies, not a different region.
    return {'proxies':[p for _,p in subset(nodes,region,proto)]}

class Engine:
    def __init__(self,cfg,*,capture_fn=None):
        self.cfg=validate(cfg)
        self.capture_fn=capture_fn or (lambda:capture(self.cfg))
        self.slots=threading.BoundedSemaphore(2)
        self.flight_lock=threading.Lock()
        self.flight=None

    def fresh_snapshot(self):
        # Parallel provider downloads share only an IN-FLIGHT verified read.
        # No completed snapshot is cached; failure cannot return old data.
        with self.flight_lock:
            flight=self.flight
            leader=flight is None
            if leader:
                flight={'event':threading.Event(),'begin':time.monotonic(),'snapshot':None}
                self.flight=flight
        if leader:
            acquired=self.slots.acquire(blocking=False)
            try:
                if acquired:
                    first=self.capture_fn()
                    after=self.capture_fn()
                    if signature(first)==signature(after) and time.monotonic()-flight['begin']<=90:
                        flight['snapshot']=after
            finally:
                if acquired:
                    self.slots.release()
                with self.flight_lock:
                    self.flight=None
                    flight['event'].set()
        elif not flight['event'].wait(timeout=35):
            raise CenterError('并发核验超时。')
        if flight['snapshot'] is None:
            raise CenterError('实时授权核验未确认。')
        return flight['snapshot']

    def response(self,path,host):
        if not isinstance(host,str) or host.lower()!=self.cfg['domain']+':'+str(self.cfg['port']):
            return 404,None,{}
        match=PATH.fullmatch(path)
        if not match:
            return 404,None,{}
        token,route=match.group(1,2)
        try:
            email=authenticate(self.cfg,token)
        except Denied:
            return 404,None,{}
        try:
            c=self.fresh_snapshot()
            nodes,stats=authorized_nodes(self.cfg,c,email,self.cfg['accounts'][email])
            doc=render(self.cfg,token,nodes,route)
            data=json.dumps(doc,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
            require(len(data)<=MAX_BODY,'订阅响应超限。')
            return 200,data,{'Content-Type':'application/json; charset=utf-8' if route=='sing-box' else 'application/yaml; charset=utf-8',
                             'Subscription-Userinfo':'upload=0; download='+str(stats['used'])+'; total='+str(stats['total'])+'; expire='+str(stats['expire']),
                             'Profile-Update-Interval':'6'}
        except Denied:
            return 404,None,{}
        except Unsupported:
            return 409,None,{}
        except Exception:
            # Never emit an exception value, raw upstream response, URL or traceback.
            return 503,None,{'Retry-After':'10'}

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.0'
    server_version='VPS-Subscription'
    sys_version=''
    def log_message(self,*args):
        pass
    def send_error(self,code,message=None,explain=None):
        self.answer(code,None,{})
    def answer(self,code,data,headers):
        self.close_connection=True
        payload=data if data is not None else b''
        self.send_response(code)
        self.send_header('Cache-Control','private, no-store, max-age=0')
        self.send_header('Pragma','no-cache')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Connection','close')
        self.send_header('Content-Length',str(len(payload)))
        for key,value in headers.items():
            self.send_header(key,value)
        self.end_headers()
        if getattr(self,'command',None)!='HEAD' and payload:
            self.wfile.write(payload)
    def do_GET(self):
        hosts=self.headers.get_all('Host') or []
        if len(hosts)!=1 or self.headers.get('Transfer-Encoding') or self.headers.get('Content-Length') not in (None,'0'):
            return self.answer(400,None,{})
        if not self.server.allow(self.client_address[0]):
            return self.answer(429,None,{'Retry-After':'60'})
        self.answer(*self.server.engine.response(self.path,hosts[0]))
    def do_HEAD(self):
        # Do not perform expensive upstream work for unauthenticated HEAD probes.
        self.answer(405,None,{'Allow':'GET'})

class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True
    request_queue_size=16
    allow_reuse_address=True
    def __init__(self,address,engine,context):
        self.engine=engine
        self.context=context
        self.connections=threading.BoundedSemaphore(8)
        self.rate={}
        self.rate_lock=threading.Lock()
        super().__init__(address,Handler)
    def allow(self,ip):
        now=time.monotonic()
        with self.rate_lock:
            self.rate={k:v for k,v in self.rate.items() if now-v[0]<60}
            if ip not in self.rate and len(self.rate)>=2048:
                return False
            start,n=self.rate.get(ip,(now,0))
            self.rate[ip]=(start,n+1)
            return n<60
    def process_request(self,request,address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.connections.release()
            self.shutdown_request(request)
            raise
    def process_request_thread(self,request,address):
        wrapped=None
        try:
            request.settimeout(8)
            wrapped=self.context.wrap_socket(request,server_side=True)
            self.finish_request(wrapped,address)
        except (OSError,ValueError):
            pass
        except Exception:
            pass
        finally:
            self.shutdown_request(wrapped if wrapped is not None else request)
            self.connections.release()
    def handle_error(self,*args):
        pass

def tls_context(certfile,keyfile):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile,keyfile)
    return ctx

def serve():
    # systemd copies protected credentials into its DynamicUser-only directory.
    folder=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])
    raw=(folder/'center.json').read_bytes()
    require(len(raw)<=MAX_CONFIG,'配置文件过大。')
    cfg=validate(json.loads(raw))
    context=tls_context(folder/'fullchain.pem',folder/'privkey.pem')
    with Server((cfg['bind'],cfg['port']),Engine(cfg),context) as server:
        print('[订阅中心] HTTPS 服务已启动；请求内容不记录。',flush=True)
        server.serve_forever()

if __name__=='__main__':
    try:
        serve()
    except Exception:
        print('[订阅中心] 启动失败，请检查私有配置、TLS及监听端口。',flush=True)
        raise SystemExit(1)
