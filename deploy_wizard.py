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

VERSION='0.1.12'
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


def validate(p):
    require(isinstance(p,dict) and set(p)==FIELDS,'部署计划字段不完整。')
    require(p['role']=='master','当前向导只支持全新单机主服务器。')
    require(p['cloudflare_mode'] in ('auto','manual') and p['xui_mode'] in ('auto','manual'),'模式无效。')
    zone=cert.domain_name(p['zone'])
    require(zone==p['zone'],'区域域名需规范化。')
    require(public.public_ip(p['ip'])==p['ip'],'IP 格式异常。')
    domains=p['domains']
    require(isinstance(domains,dict) and set(domains)==set(DOMAINS),'必须配置三个独立域名。')
    require(len(set(domains.values()))==3,'三个域名必须不同。')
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
    boot.name(p['user'])
    protocols=p['protocols']
    require(isinstance(protocols,list) and bool(protocols) and protocols==[x for x in PROTOCOLS if x in protocols],'协议选择无效或重复。')
    require(type(p['quota']) is int and 0<=p['quota']<=1000000,'流量配额无效。')
    require(type(p['days']) is int and 0<=p['days']<=36500,'有效期无效。')
    require(p['reset'] in boot.RESETS and type(p['reset_day']) is int and 1<=p['reset_day']<=28,'流量重置参数无效。')
    require(p['reset']=='monthly' or p['reset_day']==1,'非月度重置日必须为 1。')
    require(p['quota']!=0 or p['reset']=='never','不限流量不能设置重置周期。')
    require(p['xui_mode']=='auto' or not p['public'],'面板手动模式不支持自动公网发布。')
    return p


def steps(p):
    validate(p)
    result=['init','yaml-dependency']
    if p['cloudflare_mode']=='auto':
        result+=['dns:'+k for k in DOMAINS]
    result+=['dns-ready','firewall-ready','firewall-trial','ssh-confirm','firewall-persist']
    for k in DOMAINS:
        if p['staging']:
            result+=['cert-test:'+k]
        result+=['cert-issue:'+k]
    if p['staging']:
        result+=['renew-test:'+k for k in DOMAINS]
    result+=['cert-timer']
    if p['xui_mode']=='manual':
        return result+['manual-panel']
    result+=['panel','drafts','client','activate','subscription','subscription-ready']
    if p['public']:
        result+=['public']
    return result+['cert-reload','backup']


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
    return {'schema':1,'version':VERSION,'machine':machine(),'plan':validate(plan),
            'plan_hash':boot.digest(plan),'next':0,'phase':'ready','history':[],'trial_id':None}


def read_state():
    s=boot.private_json(STATE)
    require(s.get('schema')==1 and s.get('version')==VERSION and s.get('machine')==machine(),'计划版本或服务器不同，禁止自动继续。')
    p=validate(s['plan'])
    require(s.get('plan_hash')==boot.digest(p),'部署参数已改变。')
    seq=steps(p)
    n=s.get('next')
    require(type(n) is int and 0<=n<=len(seq) and s.get('history')==seq[:n],'部署进度不一致。')
    require(s.get('phase') in ('ready','waiting','pending','complete','handoff'),'部署状态无效。')
    require((n==len(seq))==(s['phase'] in ('complete','handoff')),'部署结束状态不一致。')
    require(s['phase']!='waiting' or seq[n] in CHECKPOINTS,'等待状态不对应人工检查点。')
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
    if role!='1':
        preflight.preflight_report(preflight.collect(), 'node' if role=='2' else 'existing')
        print('[只读] 主从接入和已有服务器迁移尚未实现；不创建写入计划。')
        return None
    # Preflight before asking all the remaining questions.
    init.ensure_fresh('master')
    cf='auto' if choose('Cloudflare [1 自动/2 手动]（默认 2）：',('1','2'),'2')=='1' else 'manual'
    ui='auto' if choose('3X-UI [1 自动/2 半自动手册]（默认 1）：',('1','2'),'1')=='1' else 'manual'
    zone=cert.domain_name(input('Cloudflare DNS 区域：'))
    ip=public.public_ip(input('服务器公网 IPv4：').strip())
    public.interface_check(ip)
    domains={k:cert.domain_name(input(label+'完整域名：')) for k,label in
             (('panel','面板'),('node','节点'),('subscription','订阅'))}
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
    user=boot.name(input('初始用户标识：').strip())
    selected=input('授权协议 [vless,hysteria,tuic,trojan]（默认全部）：').strip()
    selection=list(PROTOCOLS) if not selected else [x.strip() for x in selected.split(',')]
    require(len(selection)==len(set(selection)) and set(selection)<=set(PROTOCOLS),'协议选择无效。')
    quota=boot.bounded_int(input('用户总流量 GiB（默认 0 不限）：').strip() or '0',0,1000000)
    days=boot.bounded_int(input('有效天数（默认 0 永久）：').strip() or '0',0,36500)
    reset=choose('流量重置 [never/daily/weekly/monthly]（默认 never）：',boot.RESETS,'never')
    day=boot.bounded_int(input('月重置日 1～28：').strip(),1,28) if reset=='monthly' else 1
    publish=yes_no('测试机开放公网订阅 2096？[y/n]（默认 n）：','n') if ui=='auto' else False
    p={'role':'master','cloudflare_mode':cf,'xui_mode':ui,'zone':zone,'ip':ip,'domains':domains,
       'acme':method,'email':email,'staging':staging,'timezone':timezone,'swap':swap,'bbr':bbr,
       'prefix':prefix,'target':target,'user':user,'protocols':[x for x in PROTOCOLS if x in selection],
       'quota':quota,'days':days,'reset':reset,'reset_day':day,'public':publish}
    validate(p)
    init.plan(timezone,swap,bbr)
    return p


def show_plan(p):
    print('【部署计划】新服务器 / Cloudflare '+p['cloudflare_mode']+' / 3X-UI '+p['xui_mode'])
    print('公网 IPv4：'+p['ip']+'；区域：'+p['zone'])
    for k in DOMAINS:
        print(k+'：'+p['domains'][k])
    print('时区：'+p['timezone']+'；Swap：'+str(p['swap'])+' MiB；BBR：'+str(p['bbr']))
    print('ACME：'+p['acme']+'；测试签发及续签：'+str(p['staging']))
    print('节点：'+p['prefix']+'；REALITY 目标：'+p['target'])
    print('用户：'+p['user']+'；授权协议：'+','.join(p['protocols']))
    print('流量 GiB：'+str(p['quota'])+'；有效天数：'+str(p['days'])+'；重置：'+p['reset']+' / '+str(p['reset_day']))
    print('公网订阅：'+str(p['public'])+'；管理面板始终经 SSH 隧道。')
    for i,step in enumerate(steps(p),1):
        print(str(i)+'. '+step+('（检查点）' if step in CHECKPOINTS else ''))
    print('仅测试 VPS；需要云控制台；不修改已有代理服务器。证书及服务真实验收待完成。')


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


CHECKPOINTS={'dns-ready','firewall-ready','ssh-confirm','subscription-ready','manual-panel'}


def check_dns(p):
    for k in DOMAINS:
        print(p['domains'][k]+' → A '+p['ip']+'（DNS only，TTL Auto；不得覆盖冲突）')
        try:
            public.dns_check(p['domains'][k],p['ip'])
        except public.PublicError:
            print('[等待] 请完成三个域名的灰云 A 记录并等待解析生效，再运行 deploy-run。')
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
        if state.get('phase')=='kept' and state.get('rule_digest') and fw.fingerprint()==state['rule_digest']:
            return True
        print('[等待] 防火墙确认或规则摘要不符合要求。')
        return False
    if step=='subscription-ready':
        print('若尚未操作：通过 SSH 隧道打开面板，仅取消获授权且已启用入站的“排除订阅”。其他入站保持禁用及排除。')
        try:
            domain,subid,expected,template=sub.verified_context()
            require(domain==p['domains']['subscription'],'订阅域名与计划不一致。')
            sub.verify_document(sub.fetch_yaml(domain,subid),expected,template)
        except (sub.SubscriptionError,boot.ClientError,drafts.InboundError,panel.PanelError):
            print('[等待] 本地订阅尚未通过检查。参见 docs/在线订阅.md；完成后继续 deploy-run。')
            return False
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
            '角色 [1 新主/2 新从/3 已有服务器]（默认 3）：':'1',
            '系统时区（默认 Asia/Shanghai）：':p['timezone'],
            'Swap 大小 MiB（默认 512，0 跳过）：':str(p['swap']),
            '配置 BBR + fq？[Y/n]：':'y' if p['bbr'] else 'n'},
            approved=['执行初始化？[输入 YES 确认；其他取消]：'])
    if step=='yaml-dependency':
        init.ensure_fresh('master')
        if not init.installed('python3-yaml'):
            init.apply_packages(['python3-yaml'])
        require(init.installed('python3-yaml'),'PyYAML 软件包未安装。')
        return True
    if step.startswith('dns:'):
        init.ensure_fresh('master')
        return dns_apply(p['zone'],dns_plan(p['zone'],d[step.split(':')[1]],p['ip']),token(),approved=True)
    if step=='firewall-trial':
        result=invoke(fw.firewall,{'模式 [1 预览/2 试运行]（默认 1）：':'2'},
                      interactive=['开始试运行？[输入 YES 确认]：'])
        if result:
            state=fw.read_state()
            require(state and state.get('phase')=='pending' and state.get('rule_digest'),'试运行状态未确认。')
            s['trial_id']=state['id']
        return result
    if step=='firewall-persist':
        return invoke(persist.persist_enable,interactive=['确认保存并启用开机任务？[YES]：'])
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
    if step=='client':
        api=drafts.API(drafts.private_record())
        rows=boot.empty_catalog(api)
        expected={x[0]:p['prefix']+'-'+x[1] for x in drafts.SPECS}
        require(all(r.get('remark')==expected.get(r.get('protocol')) and r.get('shareAddr')==d['node'] for r in rows.values()),'入站与集中部署计划不符。')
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
    if step=='public':
        return invoke(public.public_publish,{
            '模式 [1 半自动指引/2 发布公网订阅]（默认 1）：':'2',
            '本机实际公网 IPv4：':p['ip']},interactive=['确认公网发布？[YES]：'])
    if step=='cert-reload':
        return invoke(reload.reload_enable,interactive=['确认启用？[YES]：'])
    if step=='backup':
        return backup()
    raise DeployError('未知部署步骤。')


def advance(s,step):
    seq=steps(s['plan'])
    require(s['next']<len(seq) and seq[s['next']]==step,'进度推进异常。')
    s['history'].append(step)
    s['next']+=1
    if s['next']==len(seq):
        s['phase']='handoff' if step=='manual-panel' else 'complete'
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
            public.check_firewall()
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
            save(s)
            result=stage(step,s,token,dns_apply,dns_plan,backup)
            if result is False:
                s['phase']='ready'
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


def deploy_run(*,dns_apply,dns_plan,backup):
    with lock():
        s=read_state()
        if s['phase'] in ('pending','complete','handoff'):
            return execute(s,dns_apply,dns_plan,backup)
        show_plan(s['plan'])
        print('已记录完成 '+str(s['next'])+' 步；不会自动重跑这些步骤。')
        print('继续将执行尚未完成的写入（含 CA 服务条款、APT、API、证书、用户和服务配置），高风险步骤仍单独确认。')
        if input('确认继续上述测试部署？[YES]：').strip()!='YES':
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
