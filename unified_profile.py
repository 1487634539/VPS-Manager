"""Export a verified native master subscription as direct or provider profile.

No extra HTTP server, no invented regional URLs. Provider holds a user's
existing native subscription capability; regions are exact name filters.
"""
import getpass
import os
import pathlib
import re
import secrets
import ssl

import bootstrap_client as boot
import certificate as cert
import cluster_users as cluster
import daily_users as daily
import existing_inventory as inv
import subscription as sub
import server_registry as registry

ROOT=pathlib.Path('/var/backups/vps-manager/profiles')
APPS={'AI':('openai','anthropic'),'GOOGLE':('google','youtube'),
      'SOCIAL':('telegram','twitter','facebook','instagram'),'DEV':('github',)}


def require(ok,msg):
    if not ok:
        raise cluster.ClusterError(msg)


def resolved_rows(c,ids):
    """Accept only explicit custom domains or the verified registered remote host.
    Never guess a local fallback or derive addresses from untrusted YAML.
    """
    rows=c['master'][1]
    result={}
    for i in ids:
        row=rows[i]
        strategy=row.get('shareAddrStrategy')
        if strategy=='custom':
            address=cert.domain_name(row['shareAddr'])
        elif strategy=='node':
            matches=[p for p in cluster.peers(c) if row.get('nodeId')==p['node'] and i in p['mapping'].values()]
            require(len(matches)==1 and row.get('shareAddr')=='','远程 node 策略未核验或额外地址不明确。')
            address=cert.domain_name(matches[0]['node_address'])
        else:
            raise cluster.ClusterError('本机或 listen 策略地址不能唯一核对；请使用明确的 custom 域名。')
        result[i]=dict(row,shareAddr=address)
    return result


def authorized(c,email):
    require(email in c['au'],'用户不存在。')
    d=c['au'][email]
    r=d['client']
    require(r.get('enable') is True,'用户已停用。')
    report=cluster.quota_report(c,email)
    require(report['quota_bytes']==0 or report['master_reported_remaining_bytes']>0,'用户配额耗尽。')
    import time
    require(r.get('expiryTime')==0 or (type(r.get('expiryTime')) is int and r['expiryTime']>time.time()*1000),
            '用户过期或相对有效期尚未确定。')
    ids=daily.links(d)
    rows=c['master'][1]
    require(bool(ids) and all(rows[i].get('enable') is True and rows[i].get('excludeFromSub') is False for i in ids),
            '授权入站未全部启用并发布。')
    require(re.fullmatch(r'[0-9a-f]{32}',r.get('subId','')) is not None,'仅支持随机32位 Sub ID。')
    rows=resolved_rows(c,ids)
    want=sub.expected_proxies(rows,r,ids)
    regions={}
    for i in ids:
        row=rows[i]
        key=(sub.TYPES[row['protocol']],cert.domain_name(row['shareAddr']),row['port'])
        regions[key]=('WORKER' if len(cluster.peers(c))==1 else 'WORKER-'+str(row['nodeId'])) if row.get('nodeId') else 'MASTER'
    return r['subId'],want,regions


def groups_doc(doc,want,regions,domain,port,subid,labels,mode):
    require(mode in ('direct','provider'),'导出类型无效。')
    sub.verify_document(doc,want,{})
    require('MASTER' in labels and 2<=len(labels)<=8 and set(regions.values())<=set(labels)
            and all(k=='MASTER' or re.fullmatch(r'WORKER(?:-[1-9][0-9]*)?',k) for k in labels)
            and len(set(labels.values()))==len(labels) and
            all(re.fullmatch(r'[A-Z]{2}(?:-[A-Z0-9]{1,8})?',v) for v in labels.values()),'地区标识无效。')
    names={}
    for p in doc['proxies']:
        key=(p['type'],p['server'],p['port'])
        name=p['name']
        require(len(name)<=128 and not any(ord(c)<32 or ord(c)==127 for c in name),'节点名称不安全。')
        names.setdefault(labels[regions[key]],[]).append(name)
    regional=['REGION-'+r for r in sorted(names)]
    domains={domain}|{k[1] for k in want}
    out=sub.routing(domains)
    out.pop('proxy-groups')
    out['proxy-groups']=[]
    used={'PROXY','AUTO','FALLBACK','DIRECT','REJECT','COMPATIBLE',*APPS,*regional}
    require(not any(n in used for ns in names.values() for n in ns),'节点名称与策略组冲突。')
    if mode=='provider':
        out['proxy-providers']={'ACCOUNT':{'type':'http','url':'https://'+domain+':'+str(port)+'/mihomo/'+subid,
              'path':'./proxy_providers/account-'+secrets.token_hex(8)+'.yaml','interval':3600,
              'proxy':'DIRECT','health-check':{'enable':True,'url':'https://www.gstatic.com/generate_204','interval':300}}}
    else:
        out['proxies']=doc['proxies']
    all_names=[n for ns in names.values() for n in ns]
    def source(ns):
        if mode=='direct':
            return {'proxies':ns}
        # RE2-compatible literal escaping, not lookahead or backreferences.
        escaped=[re.sub(r'([\\.^$|?*+()\[\]{}])',r'\\\1',n) for n in ns]
        return {'use':['ACCOUNT'],'filter':'^('+ '|'.join(escaped)+')$','empty-fallback':'REJECT'}
    options=['AUTO','FALLBACK',*regional]
    out['proxy-groups'].append({'name':'PROXY','type':'select','proxies':options})
    for name,kind in [('AUTO','url-test'),('FALLBACK','fallback')]:
        group={'name':name,'type':kind,'url':'https://www.gstatic.com/generate_204','interval':300,**source(all_names)}
        if kind=='url-test':
            group['tolerance']=50
        out['proxy-groups'].append(group)
    for region in sorted(names):
        out['proxy-groups'].append({'name':'REGION-'+region,'type':'select',**source(names[region])})
    for app in APPS:
        out['proxy-groups'].append({'name':app,'type':'select','proxies':['PROXY',*options]})
    rules=out['rules']
    additions=['GEOSITE,'+site+','+app for app,sites in APPS.items() for site in sites]
    # Preserve direct management and LAN rules, replace generic app rules,
    # and keep final CN/DIRECT and MATCH/PROXY fallbacks.
    site_set={site for sites in APPS.values() for site in sites}
    out['rules']=[r for r in rules if not (r.startswith('GEOSITE,') and r.split(',')[1] in site_set)]
    at=next(i for i,r in enumerate(out['rules']) if r=='GEOSITE,cn,DIRECT')
    out['rules'][at:at]=additions
    return out


def fetch_native(domain,port,subid,*,context=None,dial_host=None):
    require(type(port) is int and 1<=port<=65535,'订阅端口错误。')
    domain=cert.domain_name(domain)
    def connection(host,_port,**kw):
        if context is not None:
            kw['context']=context
        return inv.DirectHTTPS(host,port,dial_host=dial_host or host,**kw)
    return sub.fetch_yaml(domain,subid,connection_factory=connection)


def region_defaults(c,items):
    """Only reuse the regions for the exact verified panel identities."""
    regions={x['guid']:x['region'] for x in items}
    if 'peers' not in c or len(cluster.peers(c))==1:
        return {role:regions.get(c[key][0],'') for role,key in (('MASTER','master'),('WORKER','worker'))}
    return dict({'MASTER':regions.get(c['master'][0],'')},**{'WORKER-'+str(p['node']):regions.get(p['worker'][0],'') for p in cluster.peers(c)})


def ask_regions(c,*,ask=None):
    ask=input if ask is None else ask
    defaults=region_defaults(c,registry.load())
    labels={}
    for role in defaults:
        title='主节点' if role=='MASTER' else '从节点 '+role.removeprefix('WORKER').lstrip('-')
        default=defaults[role]
        labels[role]=(ask(title+'地区'+('（默认 '+default+'）' if default else '（如 JP、US-LA）')+'：').strip()
                      or default).upper()
    require(len(set(labels.values()))==len(labels) and
            all(re.fullmatch(registry.REGION,v) for v in labels.values()),
            '地区标识无效或重复，请使用不同的地区代码（如 JP-TOK、JP-OSA）。')
    return labels


def export_profile(master,worker,c):
    cert.root_required()
    email=boot.name(input('用户标识：').strip())
    subid,want,regions=authorized(c,email)
    domain=cert.domain_name(input('主面板已发布订阅域名：').strip())
    port=boot.bounded_int(input('HTTPS 订阅端口（默认2096）：').strip() or '2096',1,65535)
    labels=ask_regions(c)
    mode=input('导出 [1 Provider/2 直接节点]（默认1）：').strip() or '1'
    require(mode in ('1','2'),'导出方式无效。')
    print('将向指定 HTTPS 订阅域名发送此用户的私有 Sub ID；请确认这是受信主面板订阅入口。')
    if input('确认读取并生成私有配置？[YES]：').strip()!='YES':
        return
    doc=fetch_native(domain,port,subid)
    result=groups_doc(doc,want,regions,domain,port,subid,labels,'provider' if mode=='1' else 'direct')
    require(cluster.baseline(cluster.capture(master,worker))==cluster.baseline(c),'导出期间配置变化。')
    cert.private_dir(ROOT)
    path=ROOT/('profile-'+secrets.token_hex(12)+'.yaml')
    # JSON is valid YAML 1.2; the file is private and contains a subscription
    # capability or actual credentials. No credentials in console output.
    import panel_install
    panel_install.write_private(path,result)
    print('[成功] 私有 Mihomo 配置：'+str(path))
    print('Provider 使用同一个原生订阅 URL；地区过滤不是权限边界。节点名称或授权范围变化后须重新导出。')
    print('配置尚未通过实际客户端导入验收；不要公开文件。')
