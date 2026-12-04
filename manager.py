#!/usr/bin/env python3
"""VPS-Manager v0.2.2 — development preview."""
import argparse, datetime, getpass, ipaddress, json, os, pathlib, re, shutil, sqlite3, subprocess, sys, tarfile, tempfile, urllib.request, urllib.parse, urllib.error

from preflight import preflight
from system_init import system_init, InitError
from firewall import firewall, firewall_keep, firewall_rollback, FirewallError
from certificate import cert_check, cert_issue, cert_renew_test, cert_timer, CertError
from panel_install import install_panel, status as panel_status, PanelError
from inbound_drafts import inbound_drafts, InboundError
from bootstrap_client import client_create, inbound_activate, ClientError
from subscription import subscription_setup, subscription_template, subscription_verify, SubscriptionError
from firewall_persist import persist_enable, persist_status, persist_disable
from cert_reload import reload_enable, reload_status, reload_disable, ReloadError
from public_entry import public_publish, public_status, public_disable, panel_access, PublicError
import deploy_wizard as wizard
from deploy_wizard import DeployError
from existing_inventory import existing_scan, panel_inventory, compare_panels, InventoryError
from node_planning import node_plan, node_status, node_guide, NodeError
from inbound_catalog import inbound_catalog, user_access_audit, CatalogError

CONFIG = pathlib.Path('/etc/vps-manager/config.json')
BACKUPS = pathlib.Path('/var/backups/vps-manager')
VERSION = '0.2.2'
CF = 'https://api.cloudflare.com/client/v4'
class Failure(Exception): pass

def require_root():
    if os.geteuid() != 0: raise Failure('请使用 root 执行此操作。')

def confirm(prompt):
    return input(prompt + ' [输入 YES 确认]：').strip() == 'YES'

def valid_domain(s):
    s = s.lower().rstrip('.')
    if len(s)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in s.split('.')) or '.' not in s:
        raise Failure('域名格式不正确。')
    return s

def panel_url(s):
    u = urllib.parse.urlsplit(s)
    if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment or any(c.isspace() for c in s):
        raise Failure('请输入完整 HTTPS 面板地址，包含端口及 base path，不含账号密码、查询参数。')
    return s.rstrip('/')

def load():
    if not CONFIG.exists(): raise Failure('尚未配置。请先选择 1。')
    return json.loads(CONFIG.read_text())

def setup():
    require_root()
    print('模式：1 全自动（两种 API）；2 半自动（分别选择）。这里只保存偏好，不启动部署。')
    choice=input('请选择 [1/2]：').strip()
    if choice not in ('1','2'): raise Failure('无效模式。')
    def mode(label):
        if choice=='1': return 'auto'
        value=input(f'{label} [1 自动/2 手动]：').strip()
        if value not in ('1','2'): raise Failure('无效模式。')
        return 'auto' if value=='1' else 'manual'
    cf=mode('Cloudflare'); ui=mode('3X-UI')
    role=input('角色 [1 主服务器/2 从服务器/3 已有服务器待接入]：').strip()
    if role not in ('1','2','3'): raise Failure('无效角色。')
    zone=valid_domain(input('Cloudflare DNS 区域（如 example.com）：').strip())
    p=panel_url(getpass.getpass('现有面板 HTTPS 地址（含随机路径，输入不回显）：').strip()) if ui=='auto' else ''
    cfg={'role':{'1':'master','2':'node','3':'existing'}[role],'cloudflare_mode':cf,'xui_mode':ui,'zone':zone,'panel_url':p}
    CONFIG.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(dir=CONFIG.parent)
    with os.fdopen(fd,'w') as f: json.dump(cfg,f,ensure_ascii=False,indent=2); f.write('\n')
    os.replace(tmp,CONFIG)
    print('[成功] 操作模式已保存。未修改现有服务器服务。')

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def request(url,token,method='GET',body=None):
    if not url.startswith('https://'): raise Failure('仅允许 HTTPS API。')
    data=None if body is None else json.dumps(body).encode()
    req=urllib.request.Request(url,data=data,method=method,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','Accept':'application/json'})
    # 禁用环境代理和跳转，避免认证信息转发。默认验证 TLS。
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:
        with opener.open(req,timeout=25) as r:
            raw=r.read(16*1024*1024+1)
            if len(raw)>16*1024*1024: raise Failure('API 响应过大。')
            obj=json.loads(raw)
    except urllib.error.HTTPError as e: raise Failure(f'API 请求失败：HTTP {e.code}。') from None
    except (urllib.error.URLError,TimeoutError,ValueError,OSError): raise Failure('API 连接或响应解析失败，请检查 HTTPS、权限及网络。') from None
    if not isinstance(obj,dict) or obj.get('success') is not True: raise Failure('API 返回失败；为防止泄露凭据，不打印原始响应。请检查面板。')
    return obj

def list_result(obj,key):
    rows=obj.get(key)
    if not isinstance(rows,list): raise Failure('接口返回结构不兼容，停止。')
    return rows

def dns_plan(zone,name,ip):
    zone=valid_domain(zone); name=valid_domain(name)
    if not name.endswith('.'+zone): raise Failure('仅允许创建指定区域下的子域名，不修改根域名。')
    addr=ipaddress.ip_address(ip)
    if not addr.is_global: raise Failure('请输入公网 IP。')
    return {'type':'A' if addr.version==4 else 'AAAA','name':name,'content':str(addr),'ttl':1,'proxied':False}

def dns_action():
    cfg=load(); zone=cfg['zone']
    spec=dns_plan(zone,input('完整子域名：').strip(),input('公网 IP：').strip())
    print('计划：',json.dumps(spec,ensure_ascii=False))
    if cfg['cloudflare_mode']=='manual':
        print(f'Cloudflare → {zone} → DNS → 记录 → 添加记录；按照上方类型、名称、IP 填写，DNS only（灰云），TTL 自动。已有冲突记录不要覆盖。'); return
    token=getpass.getpass('Cloudflare API Token（不保存）：').strip()
    if not token: raise Failure('未输入 Token。')
    return dns_apply(zone,spec,token)

def dns_apply(zone,spec,token,*,approved=False):
    if dns_plan(zone,spec['name'],spec['content'])!=spec: raise Failure('DNS 计划不合法。')
    z=list_result(request(CF+'/zones?'+urllib.parse.urlencode({'name':zone}),token),'result')
    z=[x for x in z if x.get('name')==zone]
    if len(z)!=1: raise Failure('区域不存在或不唯一。')
    path=CF+'/zones/'+z[0]['id']+'/dns_records'
    def records():
        obj=request(path+'?'+urllib.parse.urlencode({'name':spec['name'],'per_page':100}),token)
        if obj.get('result_info',{}).get('total_pages',1)>1: raise Failure('记录列表未完整返回，停止。')
        return [x for x in list_result(obj,'result') if x.get('name')==spec['name']]
    rows=records()
    action=dns_decision(rows,spec)
    if action=='same': print('[跳过] 已存在一致记录。'); return True
    if action=='conflict': raise Failure('存在同名冲突记录，本版本禁止自动覆盖。')
    if not approved and not confirm('仅新增此 DNS 记录，是否继续？'): print('[取消] 未修改 DNS。'); return
    if records(): raise Failure('确认期间出现同名记录，停止。')
    request(path,token,'POST',spec)
    if dns_decision(records(),spec)!='same': raise Failure('写入后验证不一致，请在 Cloudflare 检查；不要盲目重试。')
    print('[成功] DNS 记录已创建并通过 API 回读。公网 DNS 缓存可能尚未更新。')
    return True

def dns_decision(rows,spec):
    if not rows: return 'create'
    if len(rows)==1 and all(rows[0].get(k)==spec[k] for k in ('name','type','content','proxied','ttl')): return 'same'
    return 'conflict'

def xui_check():
    cfg=load()
    if cfg['xui_mode']=='manual':
        print('手动：面板 → 节点，检查在线状态；入站，记录 ID、名称、端口；客户端，检查关联入站及配额。不要复制私钥、Token 或完整订阅链接。'); return
    base=panel_url(cfg['panel_url']); token=getpass.getpass('3X-UI API Token（不保存）：').strip()
    if not token: raise Failure('未输入 Token。')
    for endpoint,fields in [('inbounds/options',('id','remark','protocol','port')),('nodes/list',('id','name','remark','enable','status'))]:
        rows=list_result(request(base+'/panel/api/'+endpoint,token),'obj')
        print(f'[{endpoint}] 共 {len(rows)} 条')
        for row in rows: print(json.dumps({k:row[k] for k in fields if k in row},ensure_ascii=False))
    print('[成功] API 只读检查完成，未修改面板。')

def status():
    for title,cmd in [('系统',['cat','/etc/os-release']),('内存',['free','-h']),('磁盘',['df','-h','/']),('端口',['ss','-lntup']),('服务',['systemctl','is-active','x-ui','sing-box','h-ui','nftables','fail2ban','cron','systemd-timesyncd']),('BBR',['sysctl','net.ipv4.tcp_congestion_control','net.core.default_qdisc']),('防火墙表',['nft','list','tables'])]:
        print('\n【'+title+'】',flush=True)
        if shutil.which(cmd[0]): subprocess.run(cmd,check=False)
        else: print('[跳过] 未安装 '+cmd[0])
    print('\n[完成] 只读检查；未安装的服务显示 inactive 不代表故障。')

FILES=['/root/cert','/root/.acme.sh','/etc/nftables.conf','/etc/systemd/system/nftables.service.d','/etc/systemd/system/x-ui.service','/etc/systemd/system/x-ui.service.d','/etc/fail2ban','/etc/sysctl.d','/etc/modules-load.d','/etc/fstab','/etc/ssh/sshd_config','/etc/ssh/sshd_config.d','/etc/vps-manager','/etc/x-ui/vps-manager-install.json','/etc/systemd/system/vps-manager-cert-renew.service','/etc/systemd/system/vps-manager-cert-renew.timer','/etc/systemd/system/vps-manager-firewall.service','/etc/systemd/system/vps-manager-cert-reload.service','/etc/systemd/system/vps-manager-cert-reload.timer','/etc/systemd/system/vps-manager-public-subscription.socket','/etc/systemd/system/vps-manager-public-subscription.service']
def backup():
    require_root(); db=pathlib.Path('/etc/x-ui/x-ui.db')
    if not db.is_file(): raise Failure('未找到标准 SQLite 数据库。暂不支持 PostgreSQL 或其他路径。')
    BACKUPS.mkdir(parents=True,mode=0o700,exist_ok=True)
    if shutil.disk_usage(BACKUPS).free < db.stat().st_size*3+128*1024**2: raise Failure('可用磁盘空间不足。')
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    with tempfile.TemporaryDirectory(dir=BACKUPS) as tmp:
        d=pathlib.Path(tmp); snapshot=d/'x-ui.db'
        with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=10) as src, sqlite3.connect(snapshot) as dst:
            src.backup(dst); result=dst.execute('PRAGMA quick_check').fetchall()
            if result!=[('ok',)]: raise Failure('SQLite 快照校验失败。')
        if shutil.which('crontab'):
            c=subprocess.run(['crontab','-l'],capture_output=True)
            if c.returncode==0: (d/'root.crontab').write_bytes(c.stdout)
            else: print('[提示] 未获取 root crontab，请按需检查。')
        present=[x for x in FILES if pathlib.Path(x).exists()]
        (d/'manifest.json').write_text(json.dumps({'created_utc':stamp,'database':'/etc/x-ui/x-ui.db','included':present,'missing':[x for x in FILES if x not in present],'version':VERSION},ensure_ascii=False,indent=2))
        archive=d/'backup.tar.gz'
        with tarfile.open(archive,'w:gz',dereference=False) as t:
            for f in ('x-ui.db','manifest.json','root.crontab'):
                if (d/f).exists(): t.add(d/f,arcname=f)
            for path in present: t.add(path,arcname='system/'+path.lstrip('/'))
        with tarfile.open(archive,'r:gz') as t:
            if 'x-ui.db' not in t.getnames(): raise Failure('归档校验失败。')
            for member in t:
                if member.isfile():
                    with t.extractfile(member) as f:
                        while f.read(1024*1024): pass
        os.chmod(archive,0o600)
        output=BACKUPS/f'vps-{stamp}-{os.getpid()}.tar.gz'; os.replace(archive,output)
    print('[成功] 配置备份：'+str(output)); print('[注意] 含敏感凭据，未加密；不是整机镜像，未验证恢复。请加密后异地保存。')
    return True

def deploy_run():
    return wizard.deploy_run(dns_apply=dns_apply, dns_plan=dns_plan, backup=backup)

ACTIONS={'setup':setup,'status':status,'dns':dns_action,'api-check':xui_check,'backup':backup,'preflight':preflight,'system-init':system_init,'firewall':firewall,'firewall-keep':firewall_keep,'firewall-rollback':firewall_rollback,'cert-check':cert_check,'cert-issue':cert_issue,'cert-renew-test':cert_renew_test,'cert-timer':cert_timer,'panel-install':install_panel,'panel-status':panel_status,'inbound-drafts':inbound_drafts,'client-create':client_create,'inbound-activate':inbound_activate,'subscription-template':subscription_template,'subscription-setup':subscription_setup,'subscription-verify':subscription_verify,'firewall-persist':persist_enable,'firewall-persist-status':persist_status,'firewall-persist-disable':persist_disable,'cert-reload-enable':reload_enable,'cert-reload-status':reload_status,'cert-reload-disable':reload_disable,'public-subscription':public_publish,'public-subscription-status':public_status,'public-subscription-disable':public_disable,'panel-access':panel_access,'deploy-plan':wizard.deploy_plan,'deploy-run':deploy_run,'deploy-status':wizard.deploy_status,'existing-scan':existing_scan,'panel-inventory':panel_inventory,'compare-panels':compare_panels,'node-plan':node_plan,'node-status':node_status,'node-guide':node_guide,'inbound-catalog':inbound_catalog,'user-access-audit':user_access_audit}
def run(action):
    try: ACTIONS[action]()
    except (Failure,InitError,FirewallError,CertError,PanelError,InboundError,ClientError,SubscriptionError,ReloadError,PublicError,DeployError,InventoryError,NodeError,CatalogError,ValueError,OSError,sqlite3.Error,EOFError,KeyboardInterrupt):
        # Failure is controlled; other exceptions may contain secrets or paths.
        e=sys.exc_info()[1]; print('[失败] '+(str(e) if isinstance(e,(Failure,InitError,FirewallError,CertError,PanelError,InboundError,ClientError,SubscriptionError,ReloadError,PublicError,DeployError,InventoryError,NodeError,CatalogError)) else '操作中止或本地配置异常，请检查输入和权限。'),file=sys.stderr); return 1
    return 0

def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description='VPS-Manager 基础版本：现有服务器安全接入')
    parser.add_argument('action',nargs='?',choices=[*ACTIONS,'version','menu'],default='menu'); a=parser.parse_args().action
    if a=='version': print(VERSION); return 0
    if a!='menu': return run(a)
    options=list(ACTIONS)
    while True:
        print('\n=== VPS-Manager '+VERSION+' ===\n1. 选择角色及自动/手动模式\n2. 环境与服务检查\n3. DNS 新增（自动或手动指南）\n4. 3X-UI API 检查（只读或手动指南）\n5. SQLite 及配置备份\n6. 部署预检（只读、冲突检查）\n7. 新服务器系统初始化（需确认）\n8. 防火墙预览及限时试运行\n9. 从新 SSH 会话确认保留运行时规则\n10. 移除本工具运行时防火墙\n11. SSL 证书检查\n12. 新服务器证书申请（HTTP/DNS）\n13. SSL 测试续签\n14. 启用独立续签定时器\n15. 新服务器 3X-UI 安装\n16. 3X-UI 版本及服务检查\n17. 四协议入站准备（禁用态）\n18. 创建初始客户端及指定入站授权\n19. 启用初始客户端授权入站\n20. 生成 Mihomo 路由和 DNS 模板\n21. 配置本地 HTTPS 订阅预览\n22. 验证本地 Mihomo 订阅\n23. 防火墙开机持久化\n24. 开机防火墙状态检查\n25. 取消防火墙开机任务\n26. 启用证书变更自动重载\n27. 检查证书自动重载状态\n28. 停止证书自动重载\n29. 公网订阅发布\n30. 公网订阅状态检查\n31. 停止公网订阅入口\n32. 管理面板访问指引\n33. 创建集中部署计划\n34. 执行或继续部署计划\n35. 查看部署进度\n36. 已有 VPS 本机只读盘点\n37. 3X-UI 面板只读盘点\n38. 两台面板接入兼容性检查\n39. 主从节点连接探测及同步规划\n40. 已有关联节点状态检查\n41. 主从节点半自动操作指引\n42. 多服务器统一入站目录\n43. 指定用户跨面板关联审计\n0. 退出\n提示：仅测试面板支持初始客户端及入站启用；公网订阅仅支持隔离测试 IPv4；主从和安全加固待实现。')
        try: choice=input('请选择：').strip()
        except (EOFError,KeyboardInterrupt): return 0
        if choice=='0': return 0
        if choice in [str(i) for i in range(1,len(options)+1)]: run(options[int(choice)-1])
        else: print('无效选项。')
if __name__=='__main__': sys.exit(main())
