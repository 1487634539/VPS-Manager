"""IPv4 public subscription via systemd TCP socket proxy; panel stays private."""
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import secrets
import socket
import ssl
import sys

import bootstrap_client as boot
import certificate as cert
import cert_reload
import firewall as fw
import firewall_persist as persist
import inbound_drafts as drafts
import panel_install as panel
import subscription as sub
import system_init

STATE=sub.PUBLIC_STATE
DIR=pathlib.Path('/etc/systemd/system')
NAME='vps-manager-public-subscription'
PORT=2096
PROXY=pathlib.Path('/usr/lib/systemd/systemd-socket-proxyd')
SCRIPT=pathlib.Path(__file__).resolve()


class PublicError(Exception):
    pass


def public_ip(value):
    try:
        ip=ipaddress.IPv4Address(value)
    except ValueError:
        raise PublicError('仅支持单个公网 IPv4。') from None
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise PublicError('必须为本机实际公网 IPv4；NAT、IPv6 或 Cloudflare 橙云请人工设计。')
    return str(ip)


def dns_check(domain,ip):
    try:
        actual={str(ipaddress.ip_address(x[4][0])) for x in socket.getaddrinfo(domain,PORT,type=socket.SOCK_STREAM)}
    except (OSError,ValueError):
        raise PublicError('订阅域名解析失败。') from None
    if actual!={ip}:
        raise PublicError('订阅域名必须仅解析至选定公网 IPv4（灰云；无 AAAA）。')


def interface_check(ip):
    try:
        rows=json.loads(panel.cmd(['ip','-j','-4','addr','show']))
        assigned={a['local'] for row in rows if 'UP' in row.get('flags',[])
                  for a in row.get('addr_info',[]) if a.get('family')=='inet'}
    except (ValueError,KeyError,TypeError):
        raise PublicError('无法核对本机 IPv4 接口。') from None
    if ip not in assigned:
        raise PublicError('所选公网 IPv4 未配置于本机活动接口。')


def units(ip,script=None):
    ip=public_ip(ip)
    script=str(SCRIPT if script is None else script)
    if not re.fullmatch(r'/opt/vps-manager/releases/[0-9]+\.[0-9]+\.[0-9]+/public_entry\.py',script):
        raise PublicError('必须使用已安装的固定版本路径。')
    return {
        NAME+'.socket':('[Unit]\nDescription=VPS Manager public subscription socket\n'
                        'DefaultDependencies=no\nAfter=network-online.target vps-manager-firewall.service x-ui.service\n'
                        'Wants=network-online.target\nBefore=shutdown.target\nConflicts=shutdown.target\n'
                        '\n[Socket]\nListenStream='+ip+':2096\nAccept=no\n'
                        'NoDelay=yes\nBacklog=64\nExecStartPre=/usr/bin/python3 '+script+' --check-ready\n'
                        '\n[Install]\nWantedBy=multi-user.target\n'),
        NAME+'.service':('[Unit]\nDescription=VPS Manager subscription TLS passthrough\n'
                         'After=x-ui.service\n\n[Service]\n'
                         'ExecStart='+str(PROXY)+' --connections-max=64 127.0.0.1:2096\n'
                         'DynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\n'
                         'ProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
                         'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n'
                         'UMask=0077\n')
    }


def local_addresses():
    raw=panel.cmd(['ss','-H','-lnt'])
    return [line.split()[3] for line in raw.splitlines() if len(line.split())>=5
            and line.split()[3].rsplit(':',1)[-1]==str(PORT)]


def check_firewall():
    plan=persist.read_manifest()
    if (fw.checked(['systemctl','is-enabled',persist.NAME])!='enabled'
        or fw.fingerprint()!=plan['rule_digest']):
        raise PublicError('需先完成本工具防火墙持久化及规则核对。')
    if ('inet',fw.TABLE) not in fw.tables():
        raise PublicError('独立防火墙表不存在。')
    if not fw.allowed_tables(fw.tables()-{('inet',fw.TABLE)}):
        raise PublicError('发现其他防火墙表，需人工审查。')
    persist.conflicts()
    if persist.ssh_config_digest()!=plan['ssh_digest']:
        raise PublicError('SSH 配置已经改变，请先检查防火墙。')
    # Runtime rules must include the planned subscription port.
    if PORT not in fw.TCP:
        raise PublicError('当前防火墙模板未包含订阅端口。')


def require_no_reload():
    # Older fixed-version timer imports an older verifier which rejects the extra listener.
    if os.path.lexists(cert_reload.STATE):
        raise PublicError('已有证书重载记录；本版不自动迁移旧定时器。请先人工评估，勿删除记录绕过。')
    for suffix in ('.timer','.service'):
        name=cert_reload.NAME+suffix
        _,load=cert.call(['systemctl','show','-p','LoadState','--value',name])
        if load!='not-found':
            raise PublicError('存在或无法排除旧证书重载单元。')


def guard(ip):
    cert.root_required()
    require_no_reload()
    if os.path.lexists(STATE) or any(os.path.lexists(DIR/k) for k in units(ip)):
        raise PublicError('已有公网发布记录或服务，禁止覆盖。')
    if not PROXY.is_file():
        raise PublicError('缺少 Debian systemd-socket-proxyd。')
    check_firewall()
    panel.listeners_check()
    if local_addresses()!=['127.0.0.1:2096']:
        raise PublicError('订阅端口不是唯一的本地监听。')
    interface_check(ip)
    context=sub.subscription_bundle()
    dns_check(context[0],ip)
    sub.verify_bundle(context)
    return context


def endpoint_factory(ip):
    class BoundHTTPS(http.client.HTTPSConnection):
        def connect(self):
            sock=socket.create_connection((ip,self.port),self.timeout)
            try:
                self.sock=self._context.wrap_socket(sock,server_hostname=self.host)
            except BaseException:
                sock.close()
                raise
    return BoundHTTPS


def probe_denied(domain,ip,valid):
    # Test one unrelated, random token; do not print any URL or response body.
    invalid=secrets.token_hex(16)
    while invalid in valid:
        invalid=secrets.token_hex(16)
    conn=endpoint_factory(ip)(domain,PORT,timeout=10,context=ssl.create_default_context())
    try:
        conn.request('GET','/mihomo/'+invalid,headers={'User-Agent':'mihomo'})
        response=conn.getresponse()
        if response.status not in (400,401,403,404,410):
            raise PublicError('无效订阅标识没有返回明确拒绝状态，禁止发布。')
    except (OSError,http.client.HTTPException):
        raise PublicError('无效标识检查失败。') from None
    finally:
        conn.close()


def verify_endpoint(ip,context):
    domain,entries,template=context
    if set(local_addresses())!={'127.0.0.1:2096',ip+':2096'}:
        raise PublicError('公网入口监听与计划不同。')
    # Connect to selected local interface, not external DNS; TLS hostname remains domain.
    sub.verify_bundle(context,connection_factory=endpoint_factory(ip))
    probe_denied(domain,ip,{x[0] for x in entries})
    panel.listeners_check()


def stop_units():
    # Stop the accepting socket first; close established connections via service.
    cert.ok(['systemctl','disable','--now',NAME+'.socket'])
    cert.ok(['systemctl','stop',NAME+'.service'])
    if any(cert.call(['systemctl','is-active',NAME+x])[1] not in ('inactive','failed')
           for x in ('.socket','.service')):
        raise PublicError('公网入口停止状态未知。')


def publish(ip,context):
    plan=units(ip)
    record={'phase':'starting','ip':ip,'domain':context[0],
            'units_hash':boot.digest(plan),'script':str(SCRIPT)}
    boot.save_to(STATE,record,initial=True)
    try:
        for k,v in plan.items():
            system_init.create_exact(DIR/k,v)
        cert.ok(['systemd-analyze','verify',*(str(DIR/k) for k in plan)])
        cert.ok(['systemctl','daemon-reload'])
        cert.ok(['systemctl','start',NAME+'.socket'])
        verify_endpoint(ip,context)
        cert.ok(['systemctl','enable',NAME+'.socket'])
        if cert.ok(['systemctl','is-enabled',NAME+'.socket'])!='enabled':
            raise PublicError('开机启用回读失败。')
        record['phase']='published'
        boot.save_to(STATE,record)
    except BaseException:
        record['phase']='failed'
        try:
            stop_units()
        except (cert.CertError,PublicError,OSError):
            print('[警告] 停止入口失败，请通过控制台检查。')
        boot.save_to(STATE,record)
        raise


def public_publish(*, ask=None):
    ask = input if ask is None else ask
    mode=ask('模式 [1 半自动指引/2 发布公网订阅]（默认 1）：').strip() or '1'
    if mode=='1':
        print('管理面板继续使用 SSH 隧道；公网订阅发布步骤见 docs/公网订阅入口.md。')
        print('不要直接公开回环管理端口，不要将订阅凭据发给他人。')
        return
    if mode!='2':
        raise PublicError('无效模式。')
    ip=public_ip(ask('本机实际公网 IPv4：').strip())
    context=guard(ip)
    print('【计划】'+context[0]+':2096 → 127.0.0.1:2096，TLS 原样透传。')
    print('公开原生订阅服务的所有路由，不公开管理面板；后端看到共享源地址，原生 IP 限流为共享限流。')
    print('初始用户必须已获授权并完成订阅排除设置。只用于隔离测试 VPS。')
    if ask('确认公网发布？[YES]：').strip()!='YES':
        print('[取消] 未创建服务。')
        return
    with cert.locked(),drafts.lock():
        if guard(ip)!=context:
            raise PublicError('发布计划已变化。')
        publish(ip,context)
    print('[成功] 本机公网接口 TLS 转发及订阅权限检查通过；未验证外部网络可达。')
    print('请从另一网络使用真实订阅链接导入客户端；不要公开 Sub ID。')
    return True


def public_status():
    cert.root_required()
    if not os.path.lexists(STATE):
        print('[提示] 未配置公网订阅。')
        return
    record=boot.private_json(STATE)
    print('状态：'+str(record.get('phase')))
    print('入口：'+cert.domain_name(record['domain'])+':2096')
    if record.get('phase')!='published':
        return
    with cert.locked(),drafts.lock():
        context=sub.subscription_bundle()
        if context[0]!=record['domain']:
            raise PublicError('订阅域名变化。')
        dns_check(context[0],public_ip(record['ip']))
        verify_endpoint(record['ip'],context)
    print('[通过] 本机接口 TLS 及订阅检查。外部连通需独立客户端验收。')


def public_disable():
    cert.root_required()
    record=boot.private_json(STATE)
    plan=units(record['ip'],record['script'])
    if record.get('units_hash')!=boot.digest(plan):
        raise PublicError('公网入口记录不一致。')
    if input('停止公网订阅入口？[YES]：').strip()!='YES':
        print('[取消]')
        return
    with cert.locked(),drafts.lock():
        if boot.private_json(STATE)!=record:
            raise PublicError('发布状态已变化。')
        for k,v in plan.items():
            if not (DIR/k).is_file() or system_init.read_regular(DIR/k)!=v:
                raise PublicError('单元文件缺失或已变化，请人工检查。')
        record['phase']='stopping'
        boot.save_to(STATE,record)
        stop_units()
        if local_addresses()!=['127.0.0.1:2096']:
            raise PublicError('公网监听未完全移除。')
        record['phase']='disabled'
        boot.save_to(STATE,record)
    print('[成功] 公网入口已停止，保留本地订阅及历史记录；不修改 x-ui。')


def panel_access():
    print('【管理入口】默认 SSH 隧道，不通过公网订阅端口转发管理请求。')
    print('本地执行 ssh -N -L 127.0.0.1:2053:127.0.0.1:2053 root@SERVER_IP（按实际 SSH 端口调整）。')
    print('本机 hosts 将面板证书域名临时解析到 127.0.0.1，浏览器使用 HTTPS 域名:2053 与私有路径。')
    print('公网管理需独立可信来源访问控制、真实源地址处理与凭据轮换；本版本不自动开放。')


def check_ready():
    """Socket ExecStartPre: read-only readiness checks, including at boot."""
    cert.root_required()
    record=boot.private_json(STATE)
    if record.get('phase') not in ('starting','published') or record.get('script')!=str(SCRIPT):
        raise PublicError('公网入口状态不允许启动。')
    ip=public_ip(record['ip'])
    if record.get('units_hash')!=boot.digest(units(ip)):
        raise PublicError('入口记录与固定版本配置不同。')
    check_firewall()
    interface_check(ip)
    panel.listeners_check()
    if local_addresses()!=['127.0.0.1:2096']:
        raise PublicError('本地订阅监听异常。')
    context=sub.subscription_bundle()
    domain,entries,template=context
    if domain!=record['domain']:
        raise PublicError('订阅域名变化。')
    dns_check(domain,ip)
    sub.verify_bundle(context)
    probe_denied(domain,'127.0.0.1',{x[0] for x in entries})
    print('[通过] 公网 socket 启动前检查完成。')


CENTER_PROXY='vps-manager-center-proxy'
CENTER_PROXY_STATE=pathlib.Path('/etc/vps-manager/center-proxy.json')
CENTER_PORT=2443


def center_proxy_units(ip,script=None):
    ip=public_ip(ip)
    script=str(SCRIPT if script is None else script)
    if not re.fullmatch(r'/opt/vps-manager/releases/[0-9]+\.[0-9]+\.[0-9]+/public_entry\.py',script):
        raise PublicError('反代必须使用已安装固定版本。')
    return {CENTER_PROXY+'.socket':(
        '[Unit]\nDescription=VPS Manager subscription center TLS proxy socket\n'
        'DefaultDependencies=no\nAfter=network-online.target vps-manager-firewall.service vps-manager-subscription-center.service\n'
        'Before=shutdown.target\nConflicts=shutdown.target\n'
        'Wants=network-online.target\n\n[Socket]\nListenStream='+ip+':2443\nAccept=no\n'
        'Backlog=64\nExecStartPre=/usr/bin/python3 -B '+script+' --check-center-proxy\n'
        '\n[Install]\nWantedBy=multi-user.target\n'),
        CENTER_PROXY+'.service':(
        '[Unit]\nDescription=VPS Manager subscription center TLS passthrough\n'
        'After=vps-manager-subscription-center.service\n\n[Service]\n'
        'ExecStart='+str(PROXY)+' --connections-max=64 127.0.0.1:2443\n'
        'DynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
        'PrivateTmp=yes\nPrivateDevices=yes\nRestrictAddressFamilies=AF_INET AF_UNIX\nUMask=0077\n')}


def center_proxy_profile(p):
    import deploy_wizard as wizard
    import subscription_center as admin
    if not p['options'].get('center_proxy') or not p['options']['center_public']:
        raise PublicError('未明确授权独立中心反向代理。')
    wizard.check_deploy_firewall(p)
    ip=public_ip(p['ip'])
    interface_check(ip)
    cfg=admin.load()
    if cfg['bind']!='127.0.0.1' or cfg['port']!=CENTER_PORT or cfg['domain']!=p['domains']['subscription']:
        raise PublicError('独立中心回环绑定或域名不同。')
    dns_check(cfg['domain'],ip)
    state=admin.state_for(cfg)
    admin.verify_phase(cfg,state)
    admin.tls_probe(cfg)
    return cfg,state


def proxy_addresses():
    return sorted(line.split()[3] for line in panel.cmd(['ss','-H','-lnt']).splitlines()
                  if len(line.split())>=5 and line.split()[3].rsplit(':',1)[-1]=='2443')


def center_proxy_plan(p,record):
    if record.get('script')!=str(SCRIPT) or record.get('ip')!=p['ip'] or record.get('domain')!=p['domains']['subscription']:
        raise PublicError('反代记录与计划不同。')
    desired=center_proxy_units(p['ip'])
    if record.get('units_hash')!=boot.digest(desired):
        raise PublicError('反代单元摘要不同。')
    import managed_panel as managed
    for k,v in desired.items():
        managed.unit_exact(DIR/k,v)
    return desired


def check_center_proxy():
    import deploy_wizard as wizard
    p=wizard.read_state()['plan']
    rec=boot.private_json(CENTER_PROXY_STATE)
    if rec.get('phase') not in ('starting','published'):
        raise PublicError('反代状态不允许启动。')
    center_proxy_plan(p,rec)
    center_proxy_profile(p)
    if proxy_addresses()!=['127.0.0.1:2443']:
        raise PublicError('独立中心不是唯一回环监听。')


def center_proxy_runtime(p):
    import subscription_center as admin
    rec=boot.private_json(CENTER_PROXY_STATE)
    if rec.get('phase')!='published':
        raise PublicError('反代尚未确认。')
    center_proxy_plan(p,rec)
    cfg,state=center_proxy_profile(p)
    if (cert.ok(['systemctl','is-active',CENTER_PROXY+'.socket'])!='active'
        or cert.ok(['systemctl','is-enabled',CENTER_PROXY+'.socket'])!='enabled'
        or proxy_addresses()!=sorted(['127.0.0.1:2443',p['ip']+':2443'])):
        raise PublicError('反代监听或开机状态未确认。')
    admin.tls_probe(dict(cfg,bind=p['ip']),attempts=1)
    return cfg,state


def verify_center_proxy(p):
    import deploy_wizard as wizard
    cfg,state=center_proxy_runtime(p)
    # The deployment-time exact user and configuration check is not reused
    # after cluster enrollment; only this command/stage expects one panel.
    return wizard.verify_center(p,cfg,state,wizard.existing_center_token(p,cfg),dial_host=p['ip'])


def center_proxy_deploy_plan():
    import deploy_wizard as wizard
    return wizard.read_state()['plan']


def stop_center_proxy():
    if not os.path.lexists(CENTER_PROXY_STATE):
        return
    p=center_proxy_deploy_plan()
    rec=boot.private_json(CENTER_PROXY_STATE)
    center_proxy_plan(p,rec)
    rec['phase']='stopping'
    boot.save_to(CENTER_PROXY_STATE,rec)
    cert.ok(['systemctl','disable','--now',CENTER_PROXY+'.socket'])
    cert.ok(['systemctl','stop',CENTER_PROXY+'.service'])
    if p['ip']+':2443' in proxy_addresses():
        raise PublicError('反代公网监听未完全停止。')
    rec['phase']='stopped'
    boot.save_to(CENTER_PROXY_STATE,rec)


def resume_center_proxy():
    if not os.path.lexists(CENTER_PROXY_STATE):
        return
    p=center_proxy_deploy_plan()
    rec=boot.private_json(CENTER_PROXY_STATE)
    center_proxy_plan(p,rec)
    if rec.get('phase')=='published' and cert.call(['systemctl','is-active',CENTER_PROXY+'.socket'])[1]=='active':
        center_proxy_runtime(p)
        return
    if rec.get('phase') not in ('published','stopped'):
        raise PublicError('反代存在未确认操作，禁止自动覆盖。')
    center_proxy_profile(p)
    if proxy_addresses()!=['127.0.0.1:2443']:
        raise PublicError('反代启动前回环监听异常。')
    rec['phase']='starting'
    boot.save_to(CENTER_PROXY_STATE,rec)
    try:
        cert.ok(['systemctl','enable','--now',CENTER_PROXY+'.socket'])
        rec['phase']='published'
        boot.save_to(CENTER_PROXY_STATE,rec)
        center_proxy_runtime(p)
    except BaseException:
        rec['phase']='failed'
        boot.save_to(CENTER_PROXY_STATE,rec)
        cert.call(['systemctl','disable','--now',CENTER_PROXY+'.socket'])
        cert.call(['systemctl','stop',CENTER_PROXY+'.service'])
        raise


def install_center_proxy(p):
    import subscription_center as admin
    cert.root_required()
    with admin.locked():
        cfg,state=center_proxy_profile(p)
        desired=center_proxy_units(p['ip'])
        if not PROXY.is_file() or os.path.lexists(CENTER_PROXY_STATE) or any(os.path.lexists(DIR/k) for k in desired):
            raise PublicError('缺少 systemd 代理或已存在反代记录；禁止覆盖。')
        if proxy_addresses()!=['127.0.0.1:2443']:
            raise PublicError('独立中心不是唯一回环监听。')
        for k in desired:
            if cert.call(['systemctl','show','-p','LoadState','--value',k])[1]!='not-found':
                raise PublicError('已存在未知同名服务。')
        rec={'schema':1,'phase':'starting','script':str(SCRIPT),'ip':p['ip'],'domain':cfg['domain'],
             'units_hash':boot.digest(desired)}
        boot.save_to(CENTER_PROXY_STATE,rec,initial=True)
        try:
            for k,v in desired.items():
                system_init.create_exact(DIR/k,v)
            cert.ok(['systemd-analyze','verify',*(str(DIR/k) for k in desired)])
            cert.ok(['systemctl','daemon-reload'])
            cert.ok(['systemctl','enable','--now',CENTER_PROXY+'.socket'])
            rec['phase']='published'
            boot.save_to(CENTER_PROXY_STATE,rec)
            verify_center_proxy(p)
        except BaseException:
            rec['phase']='failed'
            boot.save_to(CENTER_PROXY_STATE,rec)
            cert.call(['systemctl','disable','--now',CENTER_PROXY+'.socket'])
            cert.call(['systemctl','stop',CENTER_PROXY+'.service'])
            raise
    print('[成功] 独立中心公网 TLS 反向代理及授权订阅回读通过；实际公网仍需验收。')
    return True


if __name__=='__main__':
    try:
        if sys.argv[1:]==['--check-ready']:
            check_ready()
        elif sys.argv[1:]==['--check-center-proxy']:
            check_center_proxy()
        else:
            raise PublicError('无效参数。')
    except Exception:
        print('[失败] 公网入口启动前检查失败；未输出认证信息。',file=sys.stderr)
        sys.exit(1)
