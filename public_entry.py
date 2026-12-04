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
    domain,subid,expected,template=sub.verified_context()
    dns_check(domain,ip)
    sub.verify_document(sub.fetch_yaml(domain,subid),expected,template)
    return domain,subid,expected,template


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
    while invalid==valid:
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
    domain,subid,expected,template=context
    if set(local_addresses())!={'127.0.0.1:2096',ip+':2096'}:
        raise PublicError('公网入口监听与计划不同。')
    # Connect to selected local interface, not external DNS; TLS hostname remains domain.
    doc=sub.fetch_yaml(domain,subid,connection_factory=endpoint_factory(ip))
    sub.verify_document(doc,expected,template)
    probe_denied(domain,ip,subid)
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
        context=sub.verified_context()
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
    domain,subid,expected,template=sub.verified_context()
    if domain!=record['domain']:
        raise PublicError('订阅域名变化。')
    dns_check(domain,ip)
    sub.verify_document(sub.fetch_yaml(domain,subid),expected,template)
    probe_denied(domain,'127.0.0.1',subid)
    print('[通过] 公网 socket 启动前检查完成。')


if __name__=='__main__':
    try:
        if sys.argv[1:]!=['--check-ready']:
            raise PublicError('无效参数。')
        check_ready()
    except Exception:
        print('[失败] 公网入口启动前检查失败；未输出认证信息。',file=sys.stderr)
        sys.exit(1)
