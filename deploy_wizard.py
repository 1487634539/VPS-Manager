"""Conservative deployment coordinator. No secrets in the plan, no blind retry."""
import contextlib
import fcntl
import getpass
import hashlib
import json
import os
import pathlib
import re
import time
import http.client
import ssl

import daily_users as daily
import existing_inventory as inv
import online_subscription as online
import subscription_center as center_admin
import server_registry as registry

import system_init as init
import preflight
import certificate as cert
import firewall as fw
import firewall_persist as persist
import panel_install as panel
import inbound_drafts as drafts
import bootstrap_client as boot
import subscription as sub
import public_entry as public
import cert_reload as reload
import worker_entry as worker

VERSION='0.1.12'  # legacy journal format, kept readable
NEW_VERSION='0.7.0'
OPTIONS={'mode','region','center','center_public','publish_auto'}
STATE=pathlib.Path('/etc/vps-manager/deploy-plan.json')
PROTOCOLS=tuple(s[0] for s in drafts.SPECS)
DOMAINS=('panel','node','subscription')
FIELDS={'role','cloudflare_mode','xui_mode','zone','ip','domains','acme','email',
        'staging','timezone','swap','bbr','prefix','target','user','protocols',
        'quota','days','reset','reset_day','public'}


class DeployError(Exception):
    pass


def require(condition,message):
    if not condition:
        raise DeployError(message)


def domains_for(p):
    return DOMAINS if p['role']=='master' else ('panel','node')


def advanced(p):
    return p.get('options',{'mode':'legacy','region':'','center':False,'center_public':False,'publish_auto':False})


def validate(p):
    require(isinstance(p,dict) and set(p) in (FIELDS,FIELDS|{'options'}),'部署计划字段不完整。')
    require(p['role']=='master' or (p['role']=='node' and 'options' in p),'只允许全新主服务器或新从服务器准备。')
    if 'options' in p:
        o=p['options']
        require(isinstance(o,dict) and OPTIONS<=set(o)<=OPTIONS|{'worker_master_ip','worker_reload','center_proxy'} and ('worker_reload' not in o or 'worker_master_ip' in o),'部署选项不完整。')
        peer=fw.checked_panel_peer(o.get('worker_master_ip',''))
        require(type(o.get('worker_reload',False)) is bool and (not o.get('worker_reload') or bool(peer)),
                '从机重载要求已指定受限管理入口。')
        require(not peer or (p['role']=='node' and p['xui_mode']=='auto' and peer!=p['ip']),
                '仅新从机允许指定不同的主机公网 IPv4。')
        require(o['mode'] in ('auto','semi') and isinstance(o['region'],str)
                and re.fullmatch(registry.REGION,o['region']),'部署模式或地区无效。')
        require(all(type(o[k]) is bool for k in ('center','center_public','publish_auto')),'订阅选项无效。')
        require(not o['center_public'] or o['center'],'公网订阅中心必须先选择部署中心。')
        require(type(o.get('center_proxy',False)) is bool and (not o.get('center_proxy') or o['center_public']),
                '反向代理仅允许明确选用公网中心的计划。')
        require(o['mode']!='auto' or (p['cloudflare_mode']=='auto' and p['xui_mode']=='auto'),
                '全自动模式要求两类 API 自动。')
        require(not (o['center'] or o['publish_auto']) or
                (p['role']=='master' and p['xui_mode']=='auto'),'仅自动新主服务器支持自动订阅。')

    require(p['cloudflare_mode'] in ('auto','manual') and p['xui_mode'] in ('auto','manual'),'模式无效。')
    zone=cert.domain_name(p['zone'])
    require(zone==p['zone'],'区域域名需规范化。')
    require(public.public_ip(p['ip'])==p['ip'],'IP 格式异常。')
    domains=p['domains']
    require(isinstance(domains,dict) and set(domains)==set(domains_for(p)),'角色对应的域名字段不完整。')
    require(len(set(domains.values()))==len(domains),'域名必须各自独立。')
    for domain in domains.values():
        require(cert.domain_name(domain)==domain and domain.endswith('.'+zone),'域名须为指定区域的子域名。')
    require(p['acme'] in ('http','dns'),'证书验证方式无效。')
    require(p['acme']!='dns' or p['cloudflare_mode']=='auto','不使用 Cloudflare API 时请选择 HTTP-01。')
    require(isinstance(p['email'],str) and re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',p['email']) is not None and not p['email'].startswith('-'),'ACME 邮箱无效。')
    require(isinstance(p['timezone'],str) and len(p['timezone'])<=100 and re.fullmatch(r'[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*',p['timezone']) is not None and '..' not in p['timezone'],'时区格式无效。')
    init.check_swap_size(p['swap'])
    for k in ('staging','bbr','public'):
        require(type(p[k]) is bool,'开关必须为布尔值。')
    drafts.validate_prefix(p['prefix'])
    require(cert.domain_name(p['target'])==p['target'] and p['target'] not in domains.values(),'REALITY 目标无效或与本机域名相同。')
    protocols=p['protocols']
    if p['role']=='master':
        boot.name(p['user'])
        require(isinstance(protocols,list) and bool(protocols) and protocols==[x for x in PROTOCOLS if x in protocols],'协议选择无效或重复。')
    else:
        require(p['user']=='' and protocols==[] and p['quota']==0 and p['days']==0 and
                p['reset']=='never' and not p['public'],'从服务器准备不创建用户或公开订阅。')
    require(type(p['quota']) is int and 0<=p['quota']<=1000000,'流量配额无效。')
    require(type(p['days']) is int and 0<=p['days']<=36500,'有效期无效。')
    require(p['reset'] in boot.RESETS and type(p['reset_day']) is int and 1<=p['reset_day']<=28,'流量重置参数无效。')
    require(p['reset']=='monthly' or p['reset_day']==1,'非月度重置日必须为 1。')
    require(p['quota']!=0 or p['reset']=='never','不限流量不能设置重置周期。')
    require(p['xui_mode']=='auto' or not p['public'],'面板手动模式不支持自动公网发布。')
    return p


def steps(p):
    validate(p)
    domains=domains_for(p)
    result=['init','yaml-dependency']
    if p['cloudflare_mode']=='auto':
        result+=['dns:'+k for k in domains]
    result+=['dns-ready','firewall-ready','firewall-trial','ssh-confirm','firewall-persist']
    for k in domains:
        if p['staging']:
            result+=['cert-test:'+k]
        result+=['cert-issue:'+k]
    if p['staging']:
        result+=['renew-test:'+k for k in domains]
    result+=['cert-timer']
    if p['xui_mode']=='manual':
        return result+['manual-panel']
    result+=['panel','drafts']
    if p['role']=='node':
        return result+((['worker-prepare','worker-entry','cert-reload','backup'] if advanced(p).get('worker_reload') else
                        ['worker-entry','backup']) if worker_peer(p) else [])+['worker-handoff']
    result+=['client','activate','subscription']
    if advanced(p)['publish_auto']:
        result+=['publish-authorized']
    result+=['subscription-ready']
    if p['public']:
        result+=['public']
    result+=['cert-reload']
    if advanced(p)['center']:
        result+=['center-local']
        if advanced(p).get('center_proxy'):
            result+=['center-proxy']
    return result+['backup']


def machine():
    value=pathlib.Path('/etc/machine-id').read_text().strip()
    require(re.fullmatch(r'[0-9a-f]{32}',value) is not None and value!='0'*32,'无法确定本机部署标识。')
    return hashlib.sha256(value.encode()).hexdigest()


@contextlib.contextmanager
def lock():
    cert.root_required()
    cert.private_dir(STATE.parent)
    fd=os.open(STATE.parent/'deploy-plan.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeployError('另一个部署向导正在运行。') from None
        yield


def save(state,initial=False):
    boot.save_to(STATE,state,initial)


def new_state(plan):
    state={'schema':2 if 'options' in plan else 1,'version':NEW_VERSION if 'options' in plan else VERSION,
           'machine':machine(),'plan':validate(plan),'plan_hash':boot.digest(plan),
           'next':0,'phase':'ready','history':[],'trial_id':None}
    if state['schema']==2:
        state['pending_since']=None
    return state


def read_state():
    s=boot.private_json(STATE)
    require((s.get('schema'),s.get('version')) in ((1,VERSION),(2,NEW_VERSION)) and s.get('machine')==machine(),'计划版本或服务器不同，禁止自动继续。')
    p=validate(s['plan'])
    require((s['schema']==2)==('options' in p),'计划版本与选项不一致。')
    require(s.get('plan_hash')==boot.digest(p),'部署参数已改变。')
    seq=steps(p)
    n=s.get('next')
    require(type(n) is int and 0<=n<=len(seq) and s.get('history')==seq[:n],'部署进度不一致。')
    require(s.get('phase') in ('ready','waiting','pending','complete','handoff'),'部署状态无效。')
    require((n==len(seq))==(s['phase'] in ('complete','handoff')),'部署结束状态不一致。')
    require(s['phase']!='waiting' or seq[n] in CHECKPOINTS,'等待状态不对应人工检查点。')
    if s['schema']==2:
        when=s.get('pending_since')
        require((s['phase']=='pending' and type(when) is int and 0<when<=int(time.time())) or
                (s['phase']!='pending' and when is None),'未确认步骤时间记录异常。')
    trial=s.get('trial_id')
    require(trial is None or isinstance(trial,str) and re.fullmatch(r'[0-9a-f]{16}',trial),'试运行 ID 无效。')
    return s


def choose(prompt,options,default=None):
    v=input(prompt).strip() or default
    require(v in options,'选项无效。')
    return v


def yes_no(prompt,default='y'):
    return choose(prompt,('y','n'),default)=='y'


def collect_plan():
    role=choose('角色 [1 新主服务器/2 新从服务器/3 已有服务器]（默认 3）：',('1','2','3'),'3')
    if role=='3':
        preflight.preflight_report(preflight.collect(),'existing')
        print('[只读] 已有服务器仅盘点，不创建写入计划。')
        return None
    role='master' if role=='1' else 'node'
    init.ensure_fresh(role)
    mode='auto' if choose('部署模式 [1 全自动/2 半自动]（默认 2）：',('1','2'),'2')=='1' else 'semi'
    cf=ui='auto'
    if mode=='semi':
        cf='auto' if choose('Cloudflare [1 自动/2 手动]（默认 2）：',('1','2'),'2')=='1' else 'manual'
        ui='auto' if choose('3X-UI [1 自动/2 半自动手册]（默认 1）：',('1','2'),'1')=='1' else 'manual'
    region=input('地区代码（如 JP、US-LA）：').strip().upper()
    require(re.fullmatch(registry.REGION,region),'地区代码无效。')
    zone=cert.domain_name(input('Cloudflare DNS 区域：'))
    ip=public.public_ip(input('服务器公网 IPv4：').strip())
    public.interface_check(ip)
    labels={'panel':'面板','node':'节点','subscription':'订阅'}
    domains={k:cert.domain_name(input(labels[k]+'完整域名：')) for k in domains_for({'role':role})}
    method='http'
    if cf=='auto':
        method='dns' if choose('证书 [1 HTTP-01/2 DNS-01]（默认 2）：',('1','2'),'2')=='2' else 'http'
    email=input('ACME 联系邮箱：').strip()
    timezone=input('系统时区（默认 Asia/Shanghai）：').strip() or 'Asia/Shanghai'
    swap=boot.bounded_int(input('Swap MiB（默认 512，0 跳过）：').strip() or '512',0,4096)
    bbr=yes_no('配置 BBR + fq？[y/n]（默认 y）：')
    staging=yes_no('执行 CA 测试签发及测试续签？[y/n]（默认 y）：')
    prefix=drafts.validate_prefix(input('节点名称前缀（同时用作订阅标题）：').strip())
    target=cert.domain_name(input('已验证适用的 REALITY 目标域名：'))
    user=''; selection=[]; quota=days=0; reset='never'; day=1
    publish=False; center=False; center_public=False; center_proxy=False; publish_auto=False
    if role=='master':
        user=boot.name(input('初始用户标识：').strip())
        selected=input('授权协议 [vless,hysteria,tuic,trojan]（默认全部）：').strip()
        selection=list(PROTOCOLS) if not selected else [x.strip() for x in selected.split(',')]
        require(len(selection)==len(set(selection)) and set(selection)<=set(PROTOCOLS),'协议选择无效。')
        quota=boot.bounded_int(input('用户总流量 GiB（默认 0 不限）：').strip() or '0',0,1000000)
        days=boot.bounded_int(input('有效天数（默认 0 永久）：').strip() or '0',0,36500)
        reset=choose('流量重置 [never/daily/weekly/monthly]（默认 never）：',boot.RESETS,'never') if quota else 'never'
        day=boot.bounded_int(input('月重置日 1～28：').strip(),1,28) if reset=='monthly' else 1
        if ui=='auto':
            publish_auto=mode=='auto' or yes_no('自动发布获授权入站到本地订阅？[y/n]（默认 y）：')
            publish=yes_no('测试机开放公网原生订阅 2096？[y/n]（默认 n）：','n')
            center=yes_no('部署独立在线订阅中心（2443）？[y/n]（默认 y）：')
            if center:
                center_public=yes_no('明确允许公网 TCP 2443（须云安全组放行）？[y/n]（默认 n）：','n')
                if center_public:
                    center_proxy=choose('公网入口 [1 TLS 反向代理/2 直接监听]（默认 1）：',('1','2'),'1')=='1'
    peer=fw.checked_panel_peer(input('允许直连管理的主服务器公网 IPv4（留空仅准备）：').strip()) if role=='node' and ui=='auto' else ''
    p={'role':role,'cloudflare_mode':cf,'xui_mode':ui,'zone':zone,'ip':ip,'domains':domains,
       'acme':method,'email':email,'staging':staging,'timezone':timezone,'swap':swap,'bbr':bbr,
       'prefix':prefix,'target':target,'user':user,'protocols':[x for x in PROTOCOLS if x in selection],
       'quota':quota,'days':days,'reset':reset,'reset_day':day,'public':publish,
       'options':{'mode':mode,'region':region,'center':center,'center_public':center_public,'publish_auto':publish_auto,'worker_master_ip':peer,'worker_reload':bool(peer),'center_proxy':center_proxy}}
    validate(p)
    init.plan(timezone,swap,bbr)
    return p


def show_plan(p):
    print('【部署计划】'+('新主服务器' if p['role']=='master' else '新从服务器准备')+' / '+advanced(p)['mode']+' / Cloudflare '+p['cloudflare_mode']+' / 3X-UI '+p['xui_mode'])
    print('公网 IPv4：'+p['ip']+'；区域：'+p['zone'])
    for k in domains_for(p):
        print(k+'：'+p['domains'][k])
    print('时区：'+p['timezone']+'；Swap：'+str(p['swap'])+' MiB；BBR：'+str(p['bbr']))
    print('ACME：'+p['acme']+'；测试签发及续签：'+str(p['staging']))
    print('节点：'+p['prefix']+'；REALITY 目标：'+p['target'])
    print('用户：'+p['user']+'；授权协议：'+','.join(p['protocols']))
    print('流量 GiB：'+str(p['quota'])+'；有效天数：'+str(p['days'])+'；重置：'+p['reset']+' / '+str(p['reset_day']))
    print('公网原生订阅：'+str(p['public'])+'；在线中心：'+('公网2443' if advanced(p)['center_public'] else '回环2443' if advanced(p)['center'] else '不部署')+'；管理面板默认经 SSH 隧道。')
    if worker_peer(p):
        print('从机管理入口：TCP 2053 仅允许主机 '+worker_peer(p)+'；TLS 透传，入站仍禁用。')
    for i,step in enumerate(steps(p),1):
        print(str(i)+'. '+step+('（检查点）' if step in CHECKPOINTS else ''))
    print('仅测试 VPS；需要云控制台；不修改已有代理服务器。证书及服务真实验收待完成。')
    if advanced(p)['center_public']:
        print('独立中心公开 TCP 2443，云安全组须放行；管理面板仍为回环。')
        if advanced(p).get('center_proxy'):
            print('入口采用固定 TLS 透传反向代理：公网2443 → 回环2443，不占用443。')


def deploy_plan():
    with lock():
        if os.path.lexists(STATE):
            raise DeployError('已有部署计划，不覆盖；请使用 deploy-status。')
        p=collect_plan()
        if p is None:
            return
        show_plan(p)
        if input('仅保存上述计划（不部署）？[YES]：').strip()!='YES':
            print('[取消]')
            return
        save(new_state(p),initial=True)
    print('[成功] 私有计划已保存；下一步运行 vps-manager deploy-run。')


class Answers:
    """Explicit, closed prompt adapter. No global input/getpass replacement."""
    def __init__(self,values,approved=(),interactive=()):
        self.values=dict(values)
        self.approved=set(approved)
        self.interactive=set(interactive)
        self.used=set()
        self.declined=False

    def __call__(self,prompt):
        require(prompt not in self.used,'部署模块重复请求参数，停止。')
        self.used.add(prompt)
        if prompt in self.values:
            return self.values[prompt]
        if prompt in self.approved:
            return 'YES'
        if prompt in self.interactive:
            value=input(prompt)
            self.declined=value.strip()!='YES'
            return value
        raise DeployError('部署模块请求了未纳入计划的参数，停止。')


def invoke(fn,values=None,approved=(),interactive=(),secret=None):
    ask=Answers(values or {},approved,interactive)
    kwargs={'ask':ask}
    if secret is not None:
        kwargs['secret']=secret
    result=fn(**kwargs)
    if ask.declined and result is not True:
        # Cancellation was at the module's explicit before-write gate.
        return False
    require(result is True,'模块未明确返回完成；停止并核对实际状态。')
    require(set(ask.values)|ask.approved|ask.interactive==ask.used,'模块未使用完整的计划参数。')
    return True


class Token:
    def __init__(self):
        self.value=None

    def __call__(self,prompt='Cloudflare API Token（不回显）：'):
        if self.value is None:
            import sys
            require(sys.stdin.isatty(),'请输入交互式终端中的 Cloudflare Token。')
            token=getpass.getpass(prompt).strip()
            require(re.fullmatch(r'[A-Za-z0-9_-]{20,200}',token) is not None,'Cloudflare Token 格式无效。')
            self.value=token
        return self.value


CHECKPOINTS={'dns-ready','firewall-ready','ssh-confirm','subscription-ready','manual-panel','worker-handoff'}


def check_dns(p):
    for k in domains_for(p):
        print(p['domains'][k]+' → A '+p['ip']+'（DNS only，TTL Auto；不得覆盖冲突）')
        try:
            public.dns_check(p['domains'][k],p['ip'])
        except public.PublicError:
            print('[等待] 请完成计划内所有域名的灰云 A 记录并等待解析生效，再运行 deploy-run。')
            return False
    return True


def checkpoint(step,s):
    p=s['plan']
    if step=='dns-ready':
        return check_dns(p)
    if step=='firewall-ready':
        try:
            fw.safety_check()
            persist.conflicts()
            public.interface_check(p['ip'])
        except (fw.FirewallError,public.PublicError,OSError):
            print('[等待] 防火墙预检未通过。仅在可重装测试 VPS 检查 nftables 安装、SSH 及已有规则。')
            print('参见 docs/防火墙试运行.md、docs/防火墙开机持久化.md；工具不会自动停用系统防火墙。')
            return False
        return True
    if step=='ssh-confirm':
        state=fw.read_state()
        if not state or state.get('id')!=s['trial_id']:
            print('[等待] 试运行记录丢失或已超时。请用云控制台检查；本版不自动重新加载规则。')
            return False
        if state.get('phase')=='pending':
            # The user confirms separately from a fresh SSH connection.
            print('[等待] 保留原 SSH；另开不复用连接的 SSH，运行 vps-manager firewall-keep 并输入 YES，然后运行 vps-manager deploy-run。')
            return False
        if state.get('phase')=='kept' and state.get('rule_digest') and fw.fingerprint()==state['rule_digest'] and firewall_profile(state,p):
            return True
        print('[等待] 防火墙确认或规则摘要不符合要求。')
        return False
    if step=='subscription-ready':
        if not advanced(p)['publish_auto']:
            print('若尚未操作：通过 SSH 隧道打开面板，仅取消获授权且已启用入站的“排除订阅”。其他入站保持禁用及排除。')
        try:
            domain,subid,expected,template=sub.verified_context()
            require(domain==p['domains']['subscription'],'订阅域名与计划不一致。')
            sub.verify_document(sub.fetch_yaml(domain,subid),expected,template)
        except (sub.SubscriptionError,boot.ClientError,drafts.InboundError,panel.PanelError):
            print('[等待] 本地订阅尚未通过检查。参见 docs/在线订阅.md；完成后继续 deploy-run。')
            return False
        return True
    if step=='worker-handoff':
        api=drafts.API(drafts.private_record())
        verify_drafts(p,api)
        if worker_peer(p):
            worker.verify(p)
            print('[人工接力] 受限 HTTPS 入口已通过本机验证；凭据在 '+str(worker.STATE)+'（root-only）。需从指定主机验收连接，再注册及授权。')
        if advanced(p).get('worker_reload'):
            reconcile_evidence('cert-reload',p)
            print('[通过] 从机证书自动重载已启用；尚未进行真实续签验收。')
        print('[人工接力] 从机入站仍禁用且无用户；尚未注册或启用入站，不能视为上线。')
        return True
    if step=='manual-panel':
        print('[人工接力] 证书及前置环境已按计划处理，自动向导不接管人工安装产生的数据库。')
        panel.manual()
        print('按计划的域名、前缀、协议、用户及配额，依次使用 docs/3X-UI安装.md、docs/四协议入站.md、docs/初始用户及入站启用.md、docs/在线订阅.md。')
        print('本模式不宣称面板、节点、订阅部署完成。')
        return True
    raise DeployError('未知检查点。')


def stage(step,s,token,dns_apply,dns_plan,backup):
    p=s['plan']
    d=p['domains']
    if step=='init':
        return invoke(init.system_init,{
            '角色 [1 新主/2 新从/3 已有服务器]（默认 3）：':'1' if p['role']=='master' else '2',
            '系统时区（默认 Asia/Shanghai）：':p['timezone'],
            'Swap 大小 MiB（默认 512，0 跳过）：':str(p['swap']),
            '配置 BBR + fq？[Y/n]：':'y' if p['bbr'] else 'n'},
            approved=['执行初始化？[输入 YES 确认；其他取消]：'])
    if step=='yaml-dependency':
        init.ensure_fresh(p['role'])
        if not init.installed('python3-yaml'):
            init.apply_packages(['python3-yaml'])
        require(init.installed('python3-yaml'),'PyYAML 软件包未安装。')
        return True
    if step.startswith('dns:'):
        init.ensure_fresh(p['role'])
        return dns_apply(p['zone'],dns_plan(p['zone'],d[step.split(':')[1]],p['ip']),token(),approved=True)
    if step=='firewall-trial':
        operation=fw.firewall
        if extra_ports(p) or worker_peer(p):
            operation=lambda *,ask:fw.firewall(ask=ask,extra_tcp=sorted(extra_ports(p)),panel_peer=worker_peer(p))
        result=invoke(operation,{'模式 [1 预览/2 试运行]（默认 1）：':'2'},
                      interactive=['开始试运行？[输入 YES 确认]：'])
        if result:
            state=fw.read_state()
            require(state and state.get('phase')=='pending' and state.get('rule_digest') and firewall_profile(state,p),'试运行状态未确认。')
            s['trial_id']=state['id']
        return result
    if step=='firewall-persist':
        return approved_stage(p,persist.persist_enable,'确认保存并启用开机任务？[YES]：')
    if step.startswith(('cert-test:','cert-issue:')):
        # Standalone HTTP challenge or scoped DNS token; no token in persisted plan.
        test=step.startswith('cert-test:')
        values={'验证方式 [1 HTTP-01/2 Cloudflare DNS-01/3 手动指引]（默认 1）：':'1' if p['acme']=='http' else '2',
                '证书域名：':d[step.split(':')[1]],'ACME 联系邮箱：':p['email'],
                '申请类型 [1 测试签发（不保存正式证书）/2 正式签发]（默认 1）：':'1' if test else '2'}
        if p['acme']=='http':
            values['域名应解析的公网 IP（IPv4/IPv6 用英文逗号分隔）：']=p['ip']
        return invoke(cert.cert_issue,values,approved=['执行上述计划？[YES]：'],secret=token)
    if step.startswith('renew-test:'):
        return invoke(cert.cert_renew_test,{'本工具管理的证书域名：':d[step.split(':')[1]]},approved=['执行 CA 测试续签？[YES]：'])
    if step=='cert-timer':
        return invoke(cert.cert_timer,approved=['安装并启用独立续签定时器？[YES]：'])
    if step=='panel':
        return invoke(panel.install_panel,{'模式 [1 自动安装/2 半自动指引/3 退出]（默认 2）：':'1',
                     '面板证书域名：':d['panel']},approved=['仅在可重装测试机执行？[YES]：'])
    if step=='drafts':
        return invoke(drafts.inbound_drafts,{
            '模式 [1 预览/半自动指引/2 自动创建禁用入站]（默认 1）：':'2',
            '节点名称前缀（如 JapanVps）：':p['prefix'],'节点证书域名：':d['node'],
            '已验证适用的 REALITY 目标域名（不带端口）：':p['target']},
            approved=['确认备份并创建 4 条禁用入站？[YES]：'])
    if step=='worker-prepare':
        api,info=local_api(p)
        verify_drafts(p,drafts.API(info))
        return worker.prepare_subscription(p,info)
    if step=='worker-entry':
        api,info=local_api(p)
        verify_drafts(p,drafts.API(info))
        return worker.install(p,info)
    if step=='client':
        api=drafts.API(drafts.private_record())
        rows=boot.empty_catalog(api)
        expected={x[0]:p['prefix']+'-'+x[1] for x in drafts.SPECS}
        require(all(r.get('remark')==expected.get(r.get('protocol')) and r.get('shareAddr')==d['node'] for r in rows.values()),'入站与集中部署计划不符。')
        if 'options' in p:
            rows=verify_drafts(p,api)
        ids=sorted(i for i,r in rows.items() if r['protocol'] in p['protocols'])
        require(len(ids)==len(p['protocols']),'无法确定授权协议的实际入站 ID。')
        vals={'模式 [1 半自动指引/2 自动创建初始用户]（默认 1）：':'2',
              '授权入站 ID（英文逗号分隔）：':','.join(map(str,ids)),
              '用户标识：':p['user'],'总流量 GiB（0 不限）：':str(p['quota']),
              '有效天数（0 永久）：':str(p['days']),
              '流量重置 [never/daily/weekly/monthly]（默认 never）：':p['reset']}
        if p['reset']=='monthly':
            vals['每月重置日 [1～28]：']=str(p['reset_day'])
        return invoke(boot.client_create,vals,approved=['备份并创建初始客户端？[YES]：'])
    if step=='activate':
        return invoke(boot.inbound_activate,{'模式 [1 半自动指引/2 启用已授权入站]（默认 1）：':'2'},approved=['备份并启用？[YES]：'])
    if step=='subscription':
        return invoke(sub.subscription_setup,{
            '模式 [1 半自动指引/2 自动配置本地预览]（默认 1）：':'2',
            '独立订阅证书域名：':d['subscription'],'订阅标题（如 JapanVps）：':p['prefix']},
            approved=['仅在可重装测试机确认写入并重启？[YES]：'])
    if step=='publish-authorized':
        return publish_authorized(p)
    if step=='center-local':
        return install_local_center(p)
    if step=='center-proxy':
        return public.install_center_proxy(p)
    if step=='public':
        return approved_stage(p,public.public_publish,'确认公网发布？[YES]：',{
            '模式 [1 半自动指引/2 发布公网订阅]（默认 1）：':'2',
            '本机实际公网 IPv4：':p['ip']})
    if step=='cert-reload':
        return approved_stage(p,reload.reload_enable,'确认启用？[YES]：')
    if step=='backup':
        return backup()
    raise DeployError('未知部署步骤。')



def extra_ports(p):
    return {2443} if advanced(p)['center_public'] else set()


def worker_peer(p):
    return advanced(p).get('worker_master_ip','')


def firewall_profile(state,p):
    return (fw.checked_extra_tcp(state.get('extra_tcp',[]))==extra_ports(p) and
            fw.checked_panel_peer(state.get('panel_peer',''))==worker_peer(p))


def check_deploy_firewall(p):
    public.check_firewall()
    if extra_ports(p) or worker_peer(p):
        require(firewall_profile(persist.read_manifest(),p),'防火墙与已确认的部署范围不符。')


def approved_stage(p,fn,prompt,values=None):
    # Global approved plan covers only these explicitly listed steps.
    if advanced(p)['mode']=='auto':
        return invoke(fn,values,approved=[prompt])
    return invoke(fn,values,interactive=[prompt])


def local_api(p):
    info=drafts.private_record()
    require(info['domain']==p['domains']['panel'],'本机安装面板域名与计划不同。')
    api=inv.ReadAPI('https://'+info['domain']+':2053/'+info['base_path'],info['api_token'],True)
    registry.identity(api)
    require(not inv.rows(api.get('nodes/list')),'发现远端节点，禁止单机初始化。')
    return api,info


def verify_drafts(p,api):
    rows=boot.empty_catalog(api)
    expected={x[0]:p['prefix']+'-'+x[1] for x in drafts.SPECS}
    require(len(rows)==4 and all(r.get('remark')==expected.get(r.get('protocol'))
            and r.get('shareAddr')==p['domains']['node'] and r.get('shareAddrStrategy')=='custom'
            for r in rows.values()),'四条禁用入站与计划不一致。')
    reality=next(r for r in rows.values() if r['protocol']=='vless')
    require(boot.obj(reality['streamSettings'])['realitySettings']['target']==p['target']+':443',
            'REALITY 目标与计划不一致。')
    return rows


def verify_user_policy(p,record,*,pending_since=None):
    require(record.get('email')==p['user'] and record.get('enable') is True and
            record.get('totalGB')==p['quota']*1024**3 and
            record.get('trafficReset')==p['reset'] and
            record.get('trafficResetDay')==p['reset_day'],'初始用户配额、重置或启用状态与计划不同。')
    expiry=record.get('expiryTime')
    require(type(expiry) is int and (expiry==0 if p['days']==0 else expiry>int(time.time()*1000)),
            '用户有效期已变化或过期。')
    if p['days'] and pending_since is not None:
        duration=p['days']*86400000
        require(pending_since*1000+duration-1000<=expiry<=time.time()*1000+duration,
                '用户到期时间与本次计划不符。')


def initial_publication(p,api):
    # Compare every local inbound and exact user authorization. Permit only
    # the publication bit to differ from the initial activation journal.
    state=boot.private_json(boot.STATE)
    preview=boot.private_json(sub.STATE)
    require(state.get('phase')=='activated' and state.get('pending') is None
            and state.get('email')==p['user'] and state.get('enabled')==state.get('ids')
            and preview.get('phase')=='local-preview'
            and preview.get('domain')==p['domains']['subscription'],'初始用户或本地订阅状态不匹配。')
    rows=boot.draft_catalog(api,allow_published=True)
    ids=state['ids']
    require(set(ids)<=set(rows) and {rows[i]['protocol'] for i in ids}==set(p['protocols']),
            '实际协议范围与计划不一致。')
    boot.one_client(api,state['email'])
    record=boot.attached(api,state['email'],ids)
    require(boot.client_digest(record)==state['client_hash'] and record.get('enable') is True,
            '初始用户已改变。')
    verify_user_policy(p,record)
    boot.check_membership(rows,record,ids)
    for i,r in rows.items():
        require(r['enable']==(i in ids) and (i in ids or r['excludeFromSub'] is True)
                and boot.config_hash(dict(r,excludeFromSub=True))==state['inbound_hashes'][str(i)],
                '入站配置或授权发生变化。')
    actual=sub.read_settings(api)
    keys=preview['settings_keys']
    require(boot.digest({k:actual[k] for k in keys})==preview['settings_hash'],
            '原生订阅设置发生变化。')
    return rows,ids


def publish_authorized(p):
    require(advanced(p)['publish_auto'] and p['role']=='master','未授权自动发布。')
    # Full inbound update uses the same reviewed field contract as custom
    # domain alignment. No arbitrary endpoint or raw response is exposed.
    api,info=local_api(p)
    local=drafts.API(info,allow_settings=True)
    with drafts.lock():
        rows,ids=initial_publication(p,local)
        require(all(r['excludeFromSub'] is True for r in rows.values()),
                '已有发布或部分发布；禁止重试，使用只读恢复核验。')
        drafts.backup_database()
        for i in sorted(ids):
            before=__import__('node_registration').snap(api)
            current,actual_ids=initial_publication(p,local)
            require(actual_ids==ids and set(current)==set(before[1]),'发布前入站集合发生变化。')
            require(all(boot.config_hash(current[j])==boot.config_hash(before[1][j])
                        and current[j]['enable']==before[1][j]['enable'] for j in current),
                    '两次入站核验不一致。')
            publish_inbound(api,before,i)
            initial_publication(p,local)
        sub.verify_bundle(sub.subscription_bundle())
    print('[成功] 仅获授权入站已发布并通过真实本地订阅回读。')
    return True


def publish_inbound(api,before,i):
    # A single fixed endpoint, one flag change, strict complete panel readback.
    # Shared by the production coordinator and isolated real-panel contract.
    row=before[1][i]
    require(row.get('nodeId') in (None,0) and row.get('enable') is True
            and row.get('excludeFromSub') is True,'待发布入站状态异常。')
    body=publication_body(row)
    expected=(before[0],dict(before[1]),before[2])
    expected[1][i]=dict(row,excludeFromSub=False)
    daily.decode(daily.response(api,'POST','inbounds/update/'+str(i),body))
    after=__import__('node_registration').snap(api)
    require(daily.stable(after)==daily.stable(expected),'发布回读不同，禁止继续。')
    return after


def publication_body(row):
    require(row.get('enable') is True and row.get('excludeFromSub') is True,'待发布入站状态异常。')
    fields=('remark','protocol','port','listen','excludeFromSub','subSortIndex','total','expiryTime',
            'trafficReset','trafficResetDay','disableFlow','settings','streamSettings','sniffing',
            'enable','tag','preserveClientTraffic','shareAddrStrategy','shareAddr')
    body={k:row[k] for k in fields if k in row}
    require(all(k in body for k in fields if k!='preserveClientTraffic'),'完整更新字段缺失。')
    for k in ('settings','streamSettings','sniffing'):
        if isinstance(body[k],dict):
            body[k]=json.dumps(body[k],separators=(',',':'))
    body['excludeFromSub']=False
    return body


def install_local_center(p):
    require(p['role']=='master' and advanced(p)['center'],'未授权本机订阅中心。')
    with center_admin.locked():
        require(not os.path.lexists(center_admin.CONFIG) and not os.path.lexists(center_admin.STATE)
                and not any(os.path.lexists(center_admin.UNITS/n) for n in
                    (center_admin.NAME+'.service',center_admin.RENEW+'.service',center_admin.RENEW+'.timer')),
                '已有订阅中心配置或单元，禁止覆盖。')
        api,info=local_api(p)
        sub.verify_bundle(sub.subscription_bundle())
        domain=p['domains']['subscription']
        folder=cert.CONFIG/'live'/domain
        # Create a separate admin credential; do not reuse the installer token
        # or expose a new credential in the deployment plan.
        token_output=panel.binary('setting','-getApiToken','-tokenName',
                                  'vps-manager-subscription-center','-tokenScope','admin')
        tokens=[x.partition(':')[2].strip() for x in token_output.splitlines() if x.startswith('apiToken:')]
        require(len(tokens)==1 and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]),'专用面板 Token 创建结果未确认。')
        bind=center_bind(p)
        check_deploy_firewall(p)
        cfg=online.validate({'schema':1,'domain':domain,'port':2443,'bind':bind,
            'panels':[{'url':'https://'+api.host+':2053'+api.path,'token':tokens[0],
                       'guid':registry.identity(api),'region':advanced(p)['region'],'loopback':True}],
            'accounts':{}})
        center_admin.check_bind(cfg)
        cert_hash=center_admin.cert_digest(folder,domain)
        c=online.capture(cfg)
        new,capability=online.issue(cfg,p['user'],c)
        online.validate(new)
        online.authorized_nodes(new,c,p['user'],new['accounts'][p['user']])
        state={'schema':1,'phase':'pending','cert_folder':str(folder),'cert_digest':cert_hash}
        center_admin.save_config(new)
        center_admin.save_state(state)
        center_admin.ensure_units(folder,create=True)
        center_admin.export_urls(new,p['user'],capability)
        center_admin.activate(new,state)
        try:
            verify_center(p,new,state,capability)
        except BaseException:
            # Never leave an unverified new public endpoint active.
            state['phase']='pending'
            center_admin.save_state(state)
            with contextlib.suppress(Exception):
                center_admin.stop_service()
            raise
    return True


def center_bind(p):
    return p['ip'] if advanced(p)['center_public'] and not advanced(p).get('center_proxy') else '127.0.0.1'


def verify_center(p,cfg,state,token,*,dial_host=None):
    require(cfg['domain']==p['domains']['subscription'] and cfg['port']==2443 and
            cfg['bind']==center_bind(p) and
            len(cfg['panels'])==1 and cfg['panels'][0]['region']==advanced(p)['region'] and
            set(cfg['accounts'])=={p['user']},'订阅中心与部署计划不符。')
    require(state['phase']=='verified' and center_admin.is_active() and
            center_admin.is_active(center_admin.RENEW+'.timer'),'订阅中心服务或定时器未确认。')
    center_admin.ensure_units(center_admin.folder_for(cfg,state))
    require(center_admin.cert_digest(center_admin.folder_for(cfg,state),cfg['domain'])==state['cert_digest'],
            '订阅中心证书摘要改变。')
    require(online.authenticate(cfg,token)==p['user'],'私有订阅链接与账号不一致。')
    c=online.capture(cfg)
    nodes,_=online.authorized_nodes(cfg,c,p['user'],cfg['accounts'][p['user']])
    conn=inv.DirectHTTPS(cfg['domain'],cfg['port'],dial_host=dial_host or cfg['bind'],timeout=90,
                         context=ssl.create_default_context())
    try:
        conn.request('GET','/v1/'+token+'/direct',headers={'Host':cfg['domain']+':'+str(cfg['port'])})
        response=conn.getresponse()
        raw=response.read(online.MAX_BODY+1)
        require(response.status==200 and len(raw)<=online.MAX_BODY and
                json.loads(raw)==online.render(cfg,token,nodes,'direct'),'真实 HTTPS 订阅内容核验失败。')
    except (OSError,http.client.HTTPException,ValueError):
        raise DeployError('真实 HTTPS 订阅请求未确认。') from None
    finally:
        conn.close()
    center_admin.tls_probe(cfg,attempts=1)
    return True


def existing_center_token(p,cfg):
    # Locate only a matching root-private export; never print its path or URL.
    prefix=online.base_url(cfg)+'/v1/'
    for path in center_admin.LINKS.glob('subscription-*.json'):
        entry=boot.private_json(path)
        if entry.get('account')!=p['user']:
            continue
        value=entry.get('mihomo_direct')
        if isinstance(value,str) and value.startswith(prefix) and value.endswith('/direct'):
            token=value[len(prefix):-7]
            if re.fullmatch(online.TOKEN,token) and online.digest(token)==cfg['accounts'][p['user']]['token_hash']:
                return token
    raise DeployError('没有与当前账号匹配的私有链接文件；禁止猜测或轮换。')


def reconcile_evidence(step,p,*,pending_since=None,dns_verify=None,token=None):
    # Only strong positive postconditions are allowed. No retry, no
    # acceptance of an absent resource as proof a write never happened.
    if step.startswith('dns:'):
        require(dns_verify is not None and token is not None,'DNS 恢复需独立 API 读取。')
        domain=p['domains'][step.split(':')[1]]
        return dns_verify(p['zone'],domain,p['ip'],token())
    if step=='yaml-dependency':
        return init.installed('python3-yaml')
    if step=='firewall-persist':
        check_deploy_firewall(p)
        return True
    if step.startswith('cert-issue:'):
        domain=p['domains'][step.split(':')[1]]
        lineage=cert.CONFIG/'renewal'/(domain+'.conf')
        require(lineage.is_file() and not lineage.is_symlink(),'缺少本工具续签记录。')
        return cert.inspect_pair(cert.CONFIG/'live'/domain,domain)['valid']
    if step=='cert-timer':
        for name,content in cert.unit_contents().items():
            require(init.read_regular(cert.UNITDIR/name)==content,'证书续签单元不同。')
        require(cert.ok(['systemctl','is-active',cert.UNIT+'.timer'])=='active' and
                cert.ok(['systemctl','is-enabled',cert.UNIT+'.timer'])=='enabled','证书续签定时器未确认。')
        return True
    if step=='panel':
        api,info=local_api(p)
        require(not inv.rows(api.get('inbounds/options')) and not inv.rows(api.get('clients/list')),
                '面板不再是空白初始化状态。')
        require(panel.cmd(['systemctl','is-active','x-ui'])=='active','面板未运行。')
        panel.listeners_check()
        panel.tls_probe(info['domain'],cert.CONFIG/'live'/info['domain'])
        return True
    if step=='drafts':
        api,info=local_api(p)
        verify_drafts(p,drafts.API(info))
        return True
    if step=='worker-prepare':
        api,info=local_api(p)
        verify_drafts(p,drafts.API(info))
        worker.check_private_subscription(info)
        return True
    if step=='worker-entry':
        return worker.verify(p)
    if step=='client':
        api,info=local_api(p)
        state=boot.private_json(boot.STATE)
        require(state.get('phase')=='client-created' and state.get('pending') is None and
                state.get('email')==p['user'] and state.get('enabled')==[],'初始用户创建未完整确认。')
        local=drafts.API(info)
        rows=boot.ready(local,state,[])
        require({rows[i]['protocol'] for i in state['ids']}==set(p['protocols']),'授权范围与计划不同。')
        require(not p['days'] or pending_since is not None,'旧计划未记录创建时间，不能确认有限期用户。')
        verify_user_policy(p,boot.attached(local,p['user'],state['ids']),pending_since=pending_since)
        return True
    if step=='subscription':
        api,info=local_api(p)
        local=drafts.API(info,allow_settings=True)
        sub.state_ready(local)
        preview=boot.private_json(sub.STATE)
        domain=p['domains']['subscription']
        require(preview.get('phase')=='local-preview' and preview.get('domain')==domain,'订阅预览未完整确认。')
        actual=sub.read_settings(local)
        keys=preview['settings_keys']
        require(boot.digest({k:actual[k] for k in keys})==preview['settings_hash'] and
                actual.get('subTitle')==p['prefix'] and actual.get('subDomain')==domain and
                boot.digest(json.loads(actual['subClashRules']))==preview['template_hash'],
                '订阅设置与本次计划或已确认记录不同。')
        require(panel.cmd(['systemctl','is-active','x-ui'])=='active','面板未运行。')
        panel.listeners_check()
        panel.tls_probe(info['domain'],cert.CONFIG/'live'/info['domain'])
        sub.verify_local_tls(domain,cert.CONFIG/'live'/domain)
        return True
    if step=='activate':
        api,info=local_api(p)
        state=boot.private_json(boot.STATE)
        require(state.get('phase')=='activated' and state.get('pending') is None and
                state.get('email')==p['user'] and state.get('enabled')==state.get('ids'),
                '入站启用记录未完整确认。')
        rows=boot.ready(drafts.API(info),state,state['enabled'])
        require({rows[i]['protocol'] for i in state['ids']}==set(p['protocols']),
                '授权协议与计划不同。')
        for i in state['ids']:
            boot.wait_listener(boot.PROTOCOLS[rows[i]['protocol']],attempts=1)
        return True
    if step=='publish-authorized':
        api,info=local_api(p)
        initial_publication(p,drafts.API(info,allow_settings=True))
        sub.verify_bundle(sub.subscription_bundle())
        return True
    if step=='center-proxy':
        return public.verify_center_proxy(p)
    if step=='center-local':
        cfg=center_admin.load()
        state=center_admin.state_for(cfg)
        return verify_center(p,cfg,state,existing_center_token(p,cfg))
    if step=='cert-reload':
        state=boot.private_json(reload.STATE)
        plan=reload.catalog()
        require(state.get('phase')=='armed' and state.get('pending') is None
                and state.get('plan')==plan and state.get('loaded')==reload.snapshots(plan['domains']),
                '证书重载记录未完整确认。')
        require(state.get('script')==str(reload.SCRIPT),'证书重载版本不匹配。')
        for k,v in reload.unit_contents(reload.SCRIPT).items():
            require(init.read_regular(reload.UNITDIR/k)==v,'证书重载单元不同。')
        require(cert.ok(['systemctl','is-active',reload.NAME+'.timer'])=='active','定时器未运行。')
        reload.verify(plan)
        return True
    raise DeployError('该步骤暂无可靠只读恢复证据；禁止跳过或重试。')


def deploy_reconcile(*,dns_verify=None):
    with lock():
        s=read_state()
        require(s['phase']=='pending','当前没有未确认写入。')
        step=steps(s['plan'])[s['next']]
        if s['next']>steps(s['plan']).index('firewall-persist'):
            check_deploy_firewall(s['plan'])
        token=Token() if step.startswith('dns:') else None
        def evidence():
            return reconcile_evidence(step,s['plan'],pending_since=s.get('pending_since'),dns_verify=dns_verify,token=token)
        require(evidence() is True,'尚无完整成功证据；保持 pending。')
        print('[通过] 已读取并核对步骤 '+step+' 的成功证据；没有重新执行该模块。')
        if input('仅将该步骤标记完成并保存进度？[YES]：').strip()!='YES':
            return False
        require(evidence() is True,'确认期间证据改变；保持 pending。')
        advance(s,step)
        print('[成功] 已保存核验进度；运行 deploy-run 继续，未重试旧写入。')
        return True


def advance(s,step):
    seq=steps(s['plan'])
    require(s['next']<len(seq) and seq[s['next']]==step,'进度推进异常。')
    s['history'].append(step)
    s['next']+=1
    if s['schema']==2:
        s['pending_since']=None
    if s['next']==len(seq):
        s['phase']='handoff' if step in ('manual-panel','worker-handoff') else 'complete'
    else:
        s['phase']='ready'
    save(s)


def execute(s,dns_apply,dns_plan,backup):
    if s['phase']=='pending':
        raise DeployError('上一步写入结果未确认；禁止自动重试或跳过。请核对模块记录、备份及真实服务。')
    if s['phase'] in ('complete','handoff'):
        print('[提示] 本计划已结束；不会重新执行。')
        return
    token=Token()
    seq=steps(s['plan'])
    while s['next']<len(seq):
        step=seq[s['next']]
        print('\n【'+str(s['next']+1)+'/'+str(len(seq))+'】'+step,flush=True)
        # Recheck the saved firewall before every later operation, including after resume.
        # A precondition failure does not imply a write was attempted.
        if s['next']>seq.index('firewall-persist'):
            check_deploy_firewall(s['plan'])
        if step.startswith('dns:') or (s['plan']['acme']=='dns' and step.startswith(('cert-test:','cert-issue:'))):
            token()
        if step in CHECKPOINTS:
            s['phase']='waiting'
            save(s)
            if not checkpoint(step,s):
                return
            advance(s,step)
        else:
            # Keep uncertain writes blocked even if process dies or a response times out.
            s['phase']='pending'
            if s['schema']==2:
                s['pending_since']=int(time.time())
            save(s)
            result=stage(step,s,token,dns_apply,dns_plan,backup)
            if result is False:
                s['phase']='ready'
                if s['schema']==2:
                    s['pending_since']=None
                save(s)
                print('[暂停] 本步骤未获确认，之后可继续。')
                return
            require(result is True,'步骤结果不明确；保留 pending。')
            advance(s,step)
        if step=='firewall-trial':
            s['phase']='waiting'
            save(s)
            print('[暂停] 请在约 180 秒内新开 SSH，运行 vps-manager firewall-keep 确认，再运行 vps-manager deploy-run。')
            return
    if s['phase']=='complete':
        print('[完成] 计划步骤均已执行并通过各自检查。仍需外网连接、客户端导入、限流、重启和真实续签验收。')
    elif s['phase']=='handoff':
        print('[交接] 仅完成计划中的准备工作；不能视为全部部署完成。')


def deploy_run(*,dns_apply,dns_plan,backup):
    with lock():
        s=read_state()
        if s['phase'] in ('pending','complete','handoff'):
            return execute(s,dns_apply,dns_plan,backup)
        show_plan(s['plan'])
        print('已记录完成 '+str(s['next'])+' 步；不会自动重跑这些步骤。')
        print('继续将执行尚未完成的写入（含 CA 服务条款、APT、API、证书、用户和服务配置）。全自动模式按已确认计划执行；SSH 防火墙试运行仍独立确认。')
        # A prior full-plan confirmation remains valid after the verified SSH checkpoint.
        # Old plans and manual mode retain their explicit resume confirmation.
        approved_resume=(advanced(s['plan'])['mode']=='auto' and s['next']>0 and s['phase']=='waiting'
                         and steps(s['plan'])[s['next']]=='ssh-confirm')
        if not approved_resume and input('确认继续上述测试部署？[YES]：').strip()!='YES':
            print('[取消]')
            return
        try:
            execute(s,dns_apply,dns_plan,backup)
        except BaseException:
            print('[中止] 请检查 deploy-status；未确认的写入不会自动重试。')
            raise


def deploy_status():
    cert.root_required()
    s=read_state()
    show_plan(s['plan'])
    print('状态：'+s['phase']+'；完成 '+str(s['next'])+'/'+str(len(steps(s['plan']))))
    if s['next']<len(steps(s['plan'])):
        print('下一步/未确认步骤：'+steps(s['plan'])[s['next']])
    print('完成记录不代表当前所有服务仍健康；实际运行状态需独立检查。')
