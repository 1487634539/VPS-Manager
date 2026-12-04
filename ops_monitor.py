"""Read-only local and remote monitoring; never expose panel secrets."""
import concurrent.futures
import datetime
import hashlib
import math
import os
import pathlib
import shutil
import socket
import ssl
import time

import bootstrap_client as boot
import certificate as cert
import existing_inventory as inv
import online_subscription as online
import subscription_center as center
import cluster_transition as transition
import cert_reload as reload
import panel_install as panel
import server_registry as registry

class OpsError(Exception): pass

def require(ok,msg):
    if not ok: raise OpsError(msg)

DEFAULT={'cpu_pct':90,'memory_pct':90,'disk_pct':85,'cert_days':15}

def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')

def num(v,maximum=2**64-1):
    return v if type(v) in (int,float) and 0<=v<=maximum and math.isfinite(v) else None

def pct(a,b):
    return round(a*100/b,2) if num(a) is not None and num(b) and a<=b else None

def memory(data):
    return pct(data.get('current'),data.get('total')) if isinstance(data,dict) else None

def fields(data,names):
    return {k:num(data.get(k)) if isinstance(data,dict) else None for k in names}

def metrics(s):
    return {'cpu_pct':num(s.get('cpu'),100),'memory_pct':memory(s.get('mem')),'disk_pct':memory(s.get('disk')),
            'swap_pct':memory(s.get('swap')),'uptime_seconds':num(s.get('uptime')),
            'load':[num(x) for x in s.get('loads',[])[:3]] if isinstance(s.get('loads'),list) else [],
            'network_rate':fields(s.get('netIO'),('up','down')),
            'network_total':fields(s.get('netTraffic'),('sent','recv')),
            'resource_scope':s.get('resourceScope') if s.get('resourceScope') in ('host','container','lxc','cgroup') else 'unspecified',
            'xray':s['xray'].get('state') if isinstance(s.get('xray'),dict) and s['xray'].get('state') in ('running','stop','error') else 'unknown'}

def proc_cpu():
    v=pathlib.Path('/proc/stat').read_text().splitlines()[0].split()
    require(v[0]=='cpu' and len(v)>=9,'CPU 统计异常。')
    n=list(map(int,v[1:9]))
    return sum(n),n[3]+n[4]

def local_metrics():
    a,b=proc_cpu();time.sleep(.25);c,d=proc_cpu()
    m={}
    for line in pathlib.Path('/proc/meminfo').read_text().splitlines():
        k,_,v=line.partition(':')
        if k in ('MemTotal','MemAvailable','SwapTotal','SwapFree'): m[k]=int(v.split()[0])*1024
    disk=shutil.disk_usage('/')
    net=[0,0]
    for line in pathlib.Path('/proc/net/dev').read_text().splitlines()[2:]:
        name,_,v=line.partition(':')
        if name.strip()!='lo':
            n=v.split();net[0]+=int(n[0]);net[1]+=int(n[8])
    return {'cpu_pct':pct((c-a)-(d-b),c-a),'memory_pct':pct(m['MemTotal']-m['MemAvailable'],m['MemTotal']),
            'disk_pct':pct(disk.used,disk.total),'swap_pct':pct(m['SwapTotal']-m['SwapFree'],m['SwapTotal']),
            'load':list(os.getloadavg()),'network_total':{'recv':net[0],'sent':net[1]},
            'uptime_seconds':float(pathlib.Path('/proc/uptime').read_text().split()[0]),'resource_scope':'local-procfs'}

def service(unit):
    _,v=cert.call(['systemctl','is-active',unit],timeout=8)
    return v if v in ('active','inactive','failed','activating','deactivating') else 'unknown'

def local_services():
    import public_entry as public
    import worker_entry as worker
    units=['x-ui.service']
    for path,name in ((reload.STATE,reload.NAME+'.timer'),(center.STATE,center.NAME+'.service'),
                      (center.STATE,center.RENEW+'.timer'),(worker.STATE,worker.UNIT.name),
                      (public.CENTER_PROXY_STATE,public.CENTER_PROXY+'.socket')):
        if os.path.lexists(path): units.append(name)
    return {u:service(u) for u in units}

def cert_days(api):
    with socket.create_connection((api.dial_host,api.port),timeout=8) as sock:
        with api.context.wrap_socket(sock,server_hostname=api.host) as tls:
            expires=ssl.cert_time_to_seconds(tls.getpeercert()['notAfter'])
    return math.floor((expires-time.time())/86400)

def user_summary(rows,now_ms):
    out=dict(users=0,enabled=0,expired=0,expiring_7d=0,quota_exhausted=0,quota_warning=0,unknown_traffic=0,used_bytes=0)
    for r in inv.rows(rows):
        out['users']+=1
        require(type(r.get('enable')) is bool,'用户启用字段异常。')
        out['enabled']+=int(r['enable'])
        expiry=inv.integer(r.get('expiryTime'),-2**63)
        if expiry>0:
            out['expired']+=int(expiry<=now_ms)
            out['expiring_7d']+=int(now_ms<expiry<=now_ms+7*86400000)
        quota=inv.integer(r.get('totalGB'))
        t=r.get('traffic')
        if t is None:
            out['unknown_traffic']+=1;continue
        require(isinstance(t,dict),'流量字段异常。')
        used=inv.integer(t.get('up'))+inv.integer(t.get('down'))
        out['used_bytes']+=used
        if quota:
            out['quota_exhausted']+=int(used>=quota)
            out['quota_warning']+=int(used<quota and used*10>=quota*9)
    return out

def target_entries():
    if os.path.lexists(center.CONFIG):
        cfg=center.load()
        if transition.present():
            s=transition.read_state(phases=('ready',))
            require(boot.digest(cfg['panels'])==s['panels_hash'],'受管连接记录不同。')
        return cfg['panels']
    if os.path.lexists(panel.RESULT):
        import managed_panel as managed
        a=managed.local_api().api
        return [{'guid':registry.identity(a),'region':'LOCAL','url':'https://'+a.host+':'+str(a.port)+a.path,
                 'token':a.token,'loopback':True}]
    return []

def panel_report(entry,api=None):
    api=online.api_for(entry) if api is None else api
    start=time.monotonic()
    s=api.get('server/status');inv.version(s)
    require(hashlib.sha256(inv.identifier(s.get('panelGuid')).encode()).hexdigest()==entry['guid'],'面板身份变化。')
    rows=api.get('inbounds/options');nodes=api.get('nodes/list');users=api.get('clients/list')
    o,_,guid,_=inv.summarize(s,rows,nodes,users)
    require(registry.identity(api)==guid,'巡检期间面板身份变化。')
    return {'region':entry['region'],'reachable':True,'version':inv.VERSION,'latency_ms':round((time.monotonic()-start)*1000),
            'certificate_days':cert_days(api),'metrics':metrics(s),
            'inbounds':[{k:x[k] for k in ('protocol','port','local','enabled','clients')} for x in o['inbounds']],
            'nodes':o['remote_nodes'],'offline_nodes':o['offline_or_unknown_nodes'],
            'user_summary':user_summary(users,int(time.time()*1000))}

def fleet_reports(entries,*,apis=None):
    require(len(entries)<=8 and len({e['guid'] for e in entries})==len(entries),'巡检目标超限或重复。')
    def task(i,e):
        try: return panel_report(e,None if apis is None else apis[i])
        except Exception: return {'region':e['region'],'reachable':False,'reason':'HTTPS、身份或统计核验失败'}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        jobs=[pool.submit(task,i,e) for i,e in enumerate(entries)]
        return [j.result() for j in jobs]

def warnings(report,thresholds):
    out=[]
    def resource(label,m):
        for k in ('cpu_pct','memory_pct','disk_pct'):
            v=m.get(k)
            if v is not None and v>=thresholds[k]: out.append(label+' '+{'cpu_pct':'CPU','memory_pct':'内存','disk_pct':'磁盘'}[k]+'超阈值')
    resource('本机',report['local'])
    for name,state in report['services'].items():
        if state!='active': out.append(name+' 未运行或未知')
    for i,p in enumerate(report['panels'],1):
        label='面板'+str(i)+' '+p['region']
        if not p['reachable']: out.append(label+' 不可用');continue
        resource(label,p['metrics'])
        if p['metrics']['xray']!='running': out.append(label+' Xray 未运行或未知')
        if p['certificate_days']<=thresholds['cert_days']: out.append(label+' TLS 证书即将到期')
        if p['offline_nodes']: out.append(label+' 存在离线节点')
        for k,title in [('expired','到期账号'),('expiring_7d','七日内到期账号'),('quota_exhausted','配额耗尽账号'),('quota_warning','配额达到90%账号'),('unknown_traffic','未确认流量账号')]:
            n=p['user_summary'][k]
            if n: out.append(label+' '+title+' '+str(n))
    return out

def collect(thresholds,entries=None):
    cert.root_required()
    issue=None
    if entries is None:
        try: entries=target_entries()
        except Exception: entries=[];issue='受管连接配置未确认，未查询远端'
    report={'schema':1,'time':utc(),'local':local_metrics(),'services':local_services(),'panels':fleet_reports(entries),
            'notes':['用户统计可能已含全局流量，禁止跨面板相加。','API 健康不等于外部代理认证。']}
    report['warnings']=warnings(report,thresholds)
    if issue: report['warnings'].append(issue)
    elif not entries: report['warnings'].append('没有已受管面板凭据；本次仅巡检本机系统。')
    if os.path.lexists(center.CONFIG):
        try:
            cfg=center.load();state=center.state_for(cfg)
            require(state['phase']=='verified','订阅中心状态未核验。')
            center.tls_probe(cfg,attempts=1)
            report['subscription_https']='verified'
        except Exception:
            report['subscription_https']='unknown-or-failed'
            report['warnings'].append('独立订阅 HTTPS 或无效能力拒绝检查未通过')
    return report

def display(report):
    print('【自动巡检】'+report['time'])
    def show(label,m):
        fmt=lambda k:'未知' if m.get(k) is None else str(m[k])+'%'
        print(label+' CPU '+fmt('cpu_pct')+' / 内存 '+fmt('memory_pct')+' / 磁盘 '+fmt('disk_pct'))
        print('  负载 '+str(m.get('load'))+'；网络累计 '+str(m.get('network_total')))
    show('本机',report['local'])
    for i,p in enumerate(report['panels'],1):
        label='面板 '+str(i)+' '+p['region']
        if p['reachable']:
            show(label,p['metrics'])
            print('  TLS 剩余 '+str(p['certificate_days'])+' 天；账号 '+str(p['user_summary']['users'])+'；离线节点 '+str(p['offline_nodes']))
        else: print('[失败] '+label+' '+p['reason'])
    for msg in report['warnings']: print('[警告] '+msg)
    if not report['warnings']: print('[通过] 已核验项目未达到告警阈值。')
    print('[说明] 未修改服务；无凭据的远端不在巡检范围。')
