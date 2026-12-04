"""原生 Mihomo 订阅：仅在已初始化的测试面板配置本地预览。"""
import json
import os
import pathlib
import re
import secrets
import time

import bootstrap_client as boot
import certificate
import inbound_drafts as drafts
import panel_install

PORT=2096
STATE=pathlib.Path('/etc/vps-manager/subscription-preview.json')
TYPES={'vless':'vless','hysteria':'hysteria2','tuic':'tuic','trojan':'trojan'}
MAX_YAML=1024*1024


class SubscriptionError(Exception):
    pass


def routing(domains):
    domains=sorted(set(certificate.domain_name(d) for d in domains))
    groups=[
        {'name':'PROXY','type':'select','include-all':True,'proxies':['AUTO','FALLBACK','DIRECT']},
        {'name':'AUTO','type':'url-test','include-all':True,
         'url':'https://www.gstatic.com/generate_204','interval':300,'tolerance':50},
        {'name':'FALLBACK','type':'fallback','include-all':True,
         'url':'https://www.gstatic.com/generate_204','interval':300}]
    direct=['DOMAIN,'+d+',DIRECT' for d in domains]
    rules=direct+['GEOIP,LAN,DIRECT,no-resolve','GEOSITE,private,DIRECT']
    rules+=['GEOSITE,'+x+',PROXY' for x in
            ('google','youtube','openai','anthropic','telegram','twitter','facebook','instagram','github')]
    rules+=['DOMAIN-SUFFIX,'+x+',PROXY' for x in
            ('gstatic.com','googleapis.com','googleusercontent.com','googlevideo.com')]
    rules+=['GEOSITE,cn,DIRECT','GEOIP,CN,DIRECT','MATCH,PROXY']
    domestic=['https://dns.alidns.com/dns-query#DIRECT','https://doh.pub/dns-query#DIRECT']
    foreign=['https://1.1.1.1/dns-query#PROXY','https://8.8.8.8/dns-query#PROXY']
    bootstrap=['223.5.5.5','119.29.29.29']
    policy={d:bootstrap for d in domains}
    policy.update({'geosite:private':['system'],'geosite:cn':domestic,
                   'geosite:google,youtube,openai,anthropic,telegram,twitter,facebook,instagram,github':foreign})
    return {'mixed-port':7890,'allow-lan':False,'mode':'rule','log-level':'info','ipv6':False,
            'proxy-groups':groups,'rules':rules,
            'dns':{'enable':True,'ipv6':False,'enhanced-mode':'fake-ip',
                   'fake-ip-range':'198.18.0.1/16','respect-rules':True,
                   'fake-ip-filter':['*.lan','*.local','*.arpa','time.*.com','ntp.*.com',
                                     'geosite:private','+.market.xiaomi.com','*.msftncsi.com',
                                     'www.msftconnecttest.com',*domains],
                   'default-nameserver':bootstrap,'nameserver':foreign,
                   'proxy-server-nameserver':bootstrap,'nameserver-policy':policy,
                   'direct-nameserver':domestic,'direct-nameserver-follow-policy':True}}


def settings_patch(domain,title,folder,template,random_path):
    domain=certificate.domain_name(domain)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}',title):
        raise SubscriptionError('订阅标题限 1～40 位字母、数字、下划线或连字符。')
    if not re.fullmatch(r'[0-9a-f]{32}',random_path):
        raise SubscriptionError('订阅路径格式异常。')
    return {'subEnable':True,'subListen':'127.0.0.1','subPort':PORT,
            'subDomain':domain,'subCertFile':str(folder/'fullchain.pem'),
            'subKeyFile':str(folder/'privkey.pem'),'subPath':'/'+random_path+'/',
            'subURI':'','subJsonEnable':False,'subJsonAutoDetect':False,'subJsonURI':'',
            'subJsonPath':'/json/','subClashEnable':True,'subClashPath':'/clash/',
            'subClashAutoDetect':False,'subClashURI':'','subClashEnableRouting':True,
            'subClashRemoteDNS':False,'subClashRules':json.dumps(template,ensure_ascii=False),
            'subTitle':title,'subUpdates':12,'subEncrypt':True,'subRateLimitEnable':True,
            'subRateLimit':60,'subProfileMode':'none','subProfileUrl':'','subInfoNodeEnable':False,
            'subShowIdentityOnAllLinks':False,'remarkTemplate':'{{INBOUND}}'}


def read_settings(api):
    result=api.call('setting/all','POST')
    if not isinstance(result,dict):
        raise SubscriptionError('设置接口结构异常。')
    return result


def prepare_settings(before,patch,info):
    if (before.get('webListen')!='127.0.0.1' or before.get('webPort')!=2053
        or str(before.get('webBasePath','')).strip('/')!=info['base_path']):
        raise SubscriptionError('面板监听或路径已变化，禁止写入。')
    # /all 返回脱敏视图；未知/存在其他秘密或集成时不进行整表更新。
    for k,v in before.items():
        if k.startswith('has') and k!='hasApiToken' and v is True:
            raise SubscriptionError('发现其他已配置的敏感设置，必须人工处理。')
    for k in ('twoFactorEnable','tgBotEnable','discordBotEnable','wechatEnable','ldapEnable','externalTrafficInformEnable'):
        if before.get(k) is True:
            raise SubscriptionError('发现已有集成或安全配置，必须人工处理。')
    if any(k not in before or type(before[k]) is not type(v) for k,v in patch.items()):
        raise SubscriptionError('设置字段或类型与审查版本不一致。')
    # presence flags are view-only; do not send them as settings.
    result={k:v for k,v in before.items() if not k.startswith('has')}
    result.update(patch)
    return result


def state_ready(api):
    state=boot.private_json(boot.STATE)
    if state.get('phase')!='activated' or state.get('pending') is not None or state.get('enabled')!=state.get('ids'):
        raise SubscriptionError('初始用户和授权入站尚未完整启用。')
    rows=boot.ready(api,state,state['ids'])
    return state,rows


def preview():
    print('【半自动订阅配置】3X-UI → 订阅设置。完整步骤见 docs/在线订阅.md。')
    print('启用订阅；监听 127.0.0.1；端口 2096；独立域名与证书；JSON 关闭，Clash 开启；路由开启，远程 DNS 关闭。')
    print('Mihomo 路径 /mihomo/<Sub ID>；使用 HTTPS 和随机 Sub ID，不公开凭据。')
    print('模板可通过 subscription-template 获取；发布所选入站前先备份。')


def subscription_template():
    values=input('面板、节点、订阅域名（英文逗号分隔）：').strip().split(',')
    print(json.dumps(routing(values),ensure_ascii=False,indent=2))
    print('[说明] 上方 JSON 对象也是合法 YAML；粘贴到 Clash 路由模板。不得添加固定 proxies。')


PUBLIC_STATE=pathlib.Path('/etc/vps-manager/public-subscription.json')


def allowed_subscription_addresses():
    addresses={'127.0.0.1:'+str(PORT)}
    if os.path.lexists(PUBLIC_STATE):
        import ipaddress
        state=boot.private_json(PUBLIC_STATE)
        if state.get('phase') in ('starting','published','stopping','failed'):
            ip=ipaddress.IPv4Address(state['ip'])
            if not ip.is_global:
                raise SubscriptionError('公网入口地址异常。')
            addresses.add(str(ip)+':'+str(PORT))
    return addresses


def verify_local_tls(domain,folder,attempts=15):
    import ssl
    pem=(folder/'fullchain.pem').read_text().split('-----END CERTIFICATE-----',1)[0]+'-----END CERTIFICATE-----\n'
    wanted=ssl.PEM_cert_to_DER_cert(pem)
    for n in range(attempts):
        conn=drafts.LocalHTTPS(domain,PORT,timeout=3,context=ssl.create_default_context())
        try:
            conn.connect()
            if conn.sock.getpeercert(binary_form=True)==wanted:
                raw=panel_install.cmd(['ss','-H','-lnt'])
                addresses=[line.split()[3] for line in raw.splitlines()
                           if len(line.split())>=5 and line.split()[3].rsplit(':',1)[-1]==str(PORT)]
                if '127.0.0.1:'+str(PORT) not in addresses or len(addresses)!=len(set(addresses)) or not set(addresses)<=allowed_subscription_addresses():
                    raise SubscriptionError('订阅监听不是预期的本地回环。')
                return
        except OSError:
            pass
        finally:
            conn.close()
        if n+1<attempts:
            time.sleep(1)
    raise SubscriptionError('本地订阅 TLS 或证书回读失败。')


def require_readback(expected,actual):
    if not drafts.subset(expected,actual):
        raise SubscriptionError('设置回读不同或缺少字段，停止。')


def configure(api,info,patch,before):
    desired=prepare_settings(before,patch,info)
    backup=drafts.backup_database()
    record={'phase':'settings-pending','backup':str(backup),'domain':patch['subDomain'],
            'settings_hash':boot.digest(patch),'settings_keys':sorted(patch),'template_hash':boot.digest(json.loads(patch['subClashRules']))}
    panel_install.write_private(STATE,record)
    api.call('setting/update','POST',desired)
    actual=read_settings(api)
    require_readback(desired,actual)
    print('[通过] 配置已写入并回读。尚未重启面板。')
    # restart is explicitly confirmed by the caller. Check both services.
    panel_install.cmd(['systemctl','restart','x-ui'],timeout=60)
    if panel_install.cmd(['systemctl','is-active','x-ui'])!='active':
        raise SubscriptionError('面板服务未恢复。')
    panel_install.listeners_check()
    panel_install.tls_probe(info['domain'],certificate.CONFIG/'live'/info['domain'])
    verify_local_tls(patch['subDomain'],certificate.CONFIG/'live'/patch['subDomain'])
    require_readback(desired,read_settings(api))
    # Keep subscription excluded, check no credential / permission drift.
    state_ready(api)
    record['phase']='local-preview'
    boot.save_to(STATE,record)
    print('[成功] 本地 HTTPS 订阅设置已验证，尚未发布任何入站。')


def subscription_setup(*, ask=None):
    ask = input if ask is None else ask
    choice=ask('模式 [1 半自动指引/2 自动配置本地预览]（默认 1）：').strip() or '1'
    if choice=='1':
        preview()
        return
    if choice!='2':
        raise SubscriptionError('无效模式。')
    info=drafts.private_record()
    api=drafts.API(info,allow_settings=True)
    if os.path.lexists(STATE):
        raise SubscriptionError('已有订阅操作记录，禁止重复写入。')
    state,rows=state_ready(api)
    domain=certificate.domain_name(ask('独立订阅证书域名：'))
    node_domains={certificate.domain_name(r['shareAddr']) for r in rows.values()}
    if domain in node_domains|{info['domain']}:
        raise SubscriptionError('订阅域名须与面板及节点域名独立。')
    folder=certificate.CONFIG/'live'/domain
    if not certificate.inspect_pair(folder,domain)['valid']:
        raise SubscriptionError('订阅证书无效。')
    title=ask('订阅标题（如 JapanVps）：').strip()
    template=routing(node_domains|{domain,info['domain']})
    patch=settings_patch(domain,title,folder,template,secrets.token_hex(16))
    before=read_settings(api)
    prepare_settings(before,patch,info)
    print('【计划】独立订阅域名：'+domain+'；HTTPS 127.0.0.1:2096；Mihomo；PROXY/AUTO/FALLBACK；DNS 分流。')
    print('备份后整表更新并重启 x-ui，可能短暂中断测试节点。所有入站仍排除订阅，不开放公网。')
    if ask('仅在可重装测试机确认写入并重启？[YES]：').strip()!='YES':
        print('[取消] 未写入。')
        return
    with drafts.lock():
        if os.path.lexists(STATE) or state_ready(api)[0]!=state or read_settings(api)!=before:
            raise SubscriptionError('环境已变化，停止。')
        if not certificate.inspect_pair(folder,domain)['valid']:
            raise SubscriptionError('证书状态改变。')
        try:
            configure(api,info,patch,before)
        except BaseException:
            print('[中止] 配置可能已保存或服务重启失败；保留状态及备份，不自动重试或恢复。')
            raise
    return True


def expected_proxies(rows,record,ids):
    result={}
    for i in ids:
        row=rows[i]
        protocol=row['protocol']
        key=(TYPES[protocol],certificate.domain_name(row['shareAddr']),row['port'])
        if key in result:
            raise SubscriptionError('节点端点重复，无法严格核对。')
        want={}
        if protocol in ('vless','tuic'):
            want['uuid']=record['uuid']
        if protocol in ('trojan','tuic'):
            want['password']=record['password']
        if protocol=='hysteria':
            want['password']=record['auth']
        if protocol=='vless':
            reality=boot.obj(row['streamSettings'])['realitySettings']
            want['flow']=boot.FLOW
            want['reality-opts']={'public-key':reality['settings']['publicKey'],
                                  'short-id':reality['shortIds'][0],
                                  'support-x25519mlkem768':True}
        result[key]=want
    return result


def verify_document(doc,expected,template):
    if not isinstance(doc,dict) or 'proxy-providers' in doc:
        raise SubscriptionError('订阅不是预期的直接节点 YAML。')
    proxies=doc.get('proxies')
    if not isinstance(proxies,list) or len(proxies)!=len(expected):
        raise SubscriptionError('订阅节点数量不一致。')
    names=set()
    seen=set()
    for p in proxies:
        if not isinstance(p,dict):
            raise SubscriptionError('节点结构异常。')
        key=(p.get('type'),p.get('server'),p.get('port'))
        n=p.get('name')
        if key not in expected or key in seen or not isinstance(n,str) or not n or n in names:
            raise SubscriptionError('订阅含未知、重复或未授权节点。')
        if not drafts.subset(expected[key],p) or p.get('skip-cert-verify') is True:
            raise SubscriptionError('订阅认证或 TLS 校验配置不符。')
        seen.add(key)
        names.add(n)
    for k,v in template.items():
        if not drafts.subset(v,doc.get(k)):
            raise SubscriptionError('订阅模板回读不同：'+k)


def fetch_yaml(domain,subid,*,connection_factory=None,allow_empty=False):
    # No token in stdout, logs or external destinations. Verify TLS; no redirects.
    if not re.fullmatch(r'[0-9a-f]{32}',subid):
        raise SubscriptionError('Sub ID 格式异常。')
    try:
        import yaml
    except ImportError:
        raise SubscriptionError('缺少 PyYAML；请在测试机安装 Debian python3-yaml 后重试只读检查。') from None
    import ssl
    conn=(connection_factory or drafts.LocalHTTPS)(domain,PORT,timeout=20,context=ssl.create_default_context())
    try:
        conn.request('GET','/mihomo/'+subid,headers={'User-Agent':'mihomo','Accept':'application/yaml'})
        r=conn.getresponse()
        if allow_empty and r.status in (400,401,403,404,410):
            return None
        if r.status!=200:
            raise SubscriptionError('订阅返回 HTTP '+str(r.status)+'；未显示链接。')
        raw=r.read(MAX_YAML+1)
        if len(raw)>MAX_YAML:
            raise SubscriptionError('订阅大小超限。')
        if allow_empty and not raw.strip():
            return None
        # Reject YAML aliases, anchors and duplicate keys before constructing objects.
        class UniqueLoader(yaml.SafeLoader):
            pass
        def unique_mapping(loader,node):
            result={}
            for k,v in node.value:
                key=loader.construct_object(k)
                if key in result:
                    raise SubscriptionError('YAML 包含重复键。')
                result[key]=loader.construct_object(v)
            return result
        UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,unique_mapping)
        if any(isinstance(t,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken)) for t in yaml.scan(raw)):
            raise SubscriptionError('YAML 锚点或别名不在预期格式内。')
        return yaml.load(raw,Loader=UniqueLoader)
    except (OSError,ValueError,TypeError,RecursionError,yaml.YAMLError):
        raise SubscriptionError('订阅读取或 YAML 解析失败；不显示响应内容。') from None
    finally:
        conn.close()


def verified_context():
    info=drafts.private_record()
    api=drafts.API(info,allow_settings=True)
    state=boot.private_json(boot.STATE)
    sub=boot.private_json(STATE)
    if state.get('phase')!='activated' or sub.get('phase')!='local-preview':
        raise SubscriptionError('前置操作未完成。')
    rows=boot.draft_catalog(api,allow_published=True)
    ids=state['ids']
    boot.one_client(api,state['email'])
    record=boot.attached(api,state['email'],ids)
    if boot.client_digest(record)!=state.get('client_hash') or record.get('enable') is not True:
        raise SubscriptionError('用户配置已变化。')
    boot.check_membership(rows,record,ids)
    for i,row in rows.items():
        if row['enable']!=(i in ids) or row['excludeFromSub']!=(i not in ids):
            raise SubscriptionError('请先按手册仅取消授权入站的订阅排除。')
        if boot.config_hash(dict(row,excludeFromSub=True))!=state['inbound_hashes'].get(str(i)):
            raise SubscriptionError('除订阅排除外的入站配置已变化。')
    actual=read_settings(api)
    keys=sub.get('settings_keys')
    if not isinstance(keys,list) or any(not isinstance(k,str) or k not in actual for k in keys) or boot.digest({k:actual[k] for k in keys})!=sub.get('settings_hash'):
        raise SubscriptionError('订阅设置已变化或缺少字段。')
    template=json.loads(actual['subClashRules'])
    if (actual.get('subListen')!='127.0.0.1' or actual.get('subDomain')!=sub['domain']
        or actual.get('subPort')!=PORT or actual.get('subEnable') is not True
        or actual.get('subClashEnable') is not True or boot.digest(template)!=sub['template_hash']):
        raise SubscriptionError('订阅设置已变化。')
    verify_local_tls(sub['domain'],certificate.CONFIG/'live'/sub['domain'])
    expected=expected_proxies(rows,record,ids)
    return sub['domain'],record['subId'],expected,template


def subscription_bundle(*,allow_pending=False):
    import managed_panel as managed
    if managed.present():
        return managed.bundle(allow_pending=allow_pending)
    domain,subid,expected,template=verified_context()
    return domain,[(subid,expected,False)],template


def verify_bundle(bundle,*,connection_factory=None):
    domain,entries,template=bundle
    seen=set()
    for subid,expected,optional in entries:
        if subid in seen:
            raise SubscriptionError('重复订阅标识。')
        seen.add(subid)
        doc=fetch_yaml(domain,subid,connection_factory=connection_factory,allow_empty=optional)
        if optional and doc is None:
            continue
        if optional and isinstance(doc,dict) and doc.get('proxies')==[]:
            verify_document(doc,{},template)
            continue
        verify_document(doc,expected,template)
    return len(entries)


def subscription_verify():
    count=verify_bundle(subscription_bundle())
    print('[通过] '+str(count)+' 个用户的本地 Mihomo 订阅范围及认证检查通过。未输出订阅凭据。')
    print('停用、过期或耗尽用户可能仍获得自身旧凭据；真实服务端拒绝需独立验收。')
    print('仍为本地回环测试；公网可达性、客户端导入和真实代理连接未验证。')
