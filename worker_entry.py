"""Restricted worker TLS passthrough; fixed backend, no TLS termination."""
import contextlib
import os
import pathlib
import re
import select
import socket
import socketserver
import sys
import threading
import time

import bootstrap_client as boot
import certificate as cert
import existing_inventory as inv
import firewall as fw
import firewall_persist as persist
import panel_install as panel
import public_entry as public
import server_registry as registry
import system_init as init
import inbound_drafts as drafts
import subscription as sub

STATE=pathlib.Path('/etc/vps-manager/worker-entry.json')
UNIT=pathlib.Path('/etc/systemd/system/vps-manager-worker-entry.service')
SCRIPT=pathlib.Path(__file__).resolve()
PORT=2053


def require(ok,msg):
    if not ok:
        raise public.PublicError(msg)


class Relay(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    request_queue_size=16

    def __init__(self,address,peer,backend):
        self.peer=peer
        self.backend=backend
        self.slots=threading.BoundedSemaphore(16)
        super().__init__(address,Handler)

    def verify_request(self,request,address):
        # Local self-test and designated master only.
        return address[0] in (self.peer,self.server_address[0])

    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self,request,address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()

    def handle_error(self,request,address):
        pass


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection(self.server.backend,timeout=10) as backend:
                client=self.request
                client.settimeout(15)
                backend.settimeout(15)
                readers={client,backend}
                while readers:
                    ready,_,_=select.select(list(readers),[],[],60)
                    if not ready:
                        return
                    for source in ready:
                        target=backend if source is client else client
                        data=source.recv(65536)
                        if data:
                            target.sendall(data)
                        else:
                            readers.remove(source)
                            with contextlib.suppress(OSError):
                                target.shutdown(socket.SHUT_WR)
        except (OSError,ValueError):
            return


def unit_text(ip,peer,script=None):
    require(public.public_ip(ip)==ip and fw.checked_panel_peer(peer)==peer and peer and ip!=peer,
            '从机入口地址不合法。')
    script=str(SCRIPT if script is None else script)
    require(re.fullmatch(r'/opt/vps-manager/releases/[0-9]+\.[0-9]+\.[0-9]+/worker_entry\.py',script),
            '必须从已安装的固定版本运行。')
    return ('[Unit]\nDescription=VPS Manager restricted worker TLS relay\n'
            'After=network-online.target vps-manager-firewall.service x-ui.service\n'
            'Wants=network-online.target\n\n[Service]\n'
            'ExecStart=/usr/bin/python3 -B '+script+' --serve '+ip+' '+peer+'\n'
            'DynamicUser=yes\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n'
            'PrivateTmp=yes\nPrivateDevices=yes\nRestrictAddressFamilies=AF_INET AF_UNIX\n'
            'UMask=0077\nRestart=on-failure\nRestartSec=3\n'
            '\n[Install]\nWantedBy=multi-user.target\n')


def profile(p):
    ip=p['ip']
    peer=p['options']['worker_master_ip']
    require(p['role']=='node' and p['xui_mode']=='auto' and peer and peer!=ip,'未授权从机入口。')
    public.check_firewall()
    require(persist.read_manifest().get('panel_peer')==peer,'防火墙未限制主机来源。')
    public.interface_check(ip)
    public.dns_check(p['domains']['panel'],ip)
    return ip,peer


def verify(p,*,allow_pending=False):
    ip,peer=profile(p)
    state=boot.private_json(STATE)
    require(state.get('schema')==1 and state.get('phase') in (('pending','verified') if allow_pending else ('verified',)) and
            state.get('ip')==ip and state.get('peer')==peer and
            state.get('region')==p['options']['region'],'从机交接状态与计划不符。')
    url=state.get('url')
    host,port,path=inv.endpoint(url)
    require(host==p['domains']['panel'] and port==PORT and path,'从机地址与计划不符。')
    require(init.read_regular(UNIT)==unit_text(ip,peer),'服务单元发生变化。')
    require(cert.ok(['systemctl','show','-p','FragmentPath','--value',UNIT.name])==str(UNIT)
            and not cert.ok(['systemctl','show','-p','DropInPaths','--value',UNIT.name]),
            '从机入口服务路径或覆盖配置异常。')
    require(cert.ok(['systemctl','is-active',UNIT.name])=='active'
            and cert.ok(['systemctl','is-enabled',UNIT.name])=='enabled','从机入口未启动或启用。')
    addresses=[line.split()[3] for line in panel.cmd(['ss','-H','-lnt']).splitlines()
               if len(line.split())>=5 and line.split()[3].rsplit(':',1)[-1]==str(PORT)]
    require(sorted(addresses)==sorted(['127.0.0.1:2053',ip+':2053']),'从机监听地址异常。')
    api=inv.ReadAPI(url,state['token'],True)
    api.dial_host=ip
    require(registry.identity(api)==state['guid'],'TLS 透传后的面板实例不一致。')
    return True


def check_private_subscription(info,*,api=None):
    api=api if api is not None else drafts.API(info,allow_settings=True)
    settings=sub.read_settings(api)
    require(settings.get('subEnable') is False and settings.get('subListen')=='127.0.0.1',
            '从机原生订阅必须关闭且绑定回环。')
    port=settings.get('subPort')
    require(type(port) is int and 1<=port<=65535 and port!=PORT,'从机订阅端口异常。')
    addresses=[line.split()[3] for line in panel.cmd(['ss','-H','-lnt']).splitlines()
               if len(line.split())>=5 and line.split()[3].rsplit(':',1)[-1]==str(port)]
    require(not addresses,'从机原生订阅仍存在监听；停止。')
    return settings


def prepare_subscription(p,info):
    # Only a new, empty worker; no user or inbound mutation.
    require(p['role']=='node' and p['options'].get('worker_reload') is True,'未授权从机准备。')
    with drafts.lock():
        api=drafts.API(info,allow_settings=True)
        boot.empty_catalog(api)
        panel.listeners_check()
        before=sub.read_settings(api)
        patch={'subEnable':False,'subListen':'127.0.0.1'}
        if any(before.get(k)!=v for k,v in patch.items()):
            desired=sub.prepare_settings(before,patch,info)
            drafts.backup_database()
            if sub.read_settings(api)!=before:
                raise public.PublicError('从机设置在备份期间变化。')
            api.call('setting/update','POST',desired)
            sub.require_readback(desired,sub.read_settings(api))
            panel.cmd(['systemctl','restart','x-ui'],timeout=60)
            panel.tls_probe(info['domain'],cert.CONFIG/'live'/info['domain'])
            sub.require_readback(desired,sub.read_settings(api))
        check_private_subscription(info,api=api)
        panel.listeners_check()
        boot.empty_catalog(api)
    print('[成功] 从机原生订阅关闭，初始入站保持禁用及无用户。')
    return True


def install(p,info):
    cert.root_required()
    ip,peer=profile(p)
    require(not os.path.lexists(STATE) and not os.path.lexists(UNIT),'已有从机入口记录，禁止覆盖或重试。')
    _,load=cert.call(['systemctl','show','-p','LoadState','--value',UNIT.name])
    require(load=='not-found','存在同名或未知服务。')
    panel.listeners_check()
    if p['options'].get('worker_reload'):
        check_private_subscription(info)
    content=unit_text(ip,peer)
    url='https://'+info['domain']+':2053/'+info['base_path']
    guid=registry.identity(inv.ReadAPI(url,info['api_token'],True))
    output=panel.binary('setting','-getApiToken','-tokenName','vps-manager-worker-master','-tokenScope','admin')
    tokens=[x.partition(':')[2].strip() for x in output.splitlines() if x.startswith('apiToken:')]
    require(len(tokens)==1 and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]),'专用 Token 创建结果未确认。')
    require(registry.identity(inv.ReadAPI(url,tokens[0],True))==guid,'专用 Token 未通过本地认证。')
    state={'schema':1,'phase':'pending','ip':ip,'peer':peer,'region':p['options']['region'],
           'url':url,'guid':guid,'token':tokens[0]}
    boot.save_to(STATE,state,initial=True)
    init.create_exact(UNIT,content)
    cert.ok(['systemd-analyze','verify',str(UNIT)])
    cert.ok(['systemctl','daemon-reload'])
    try:
        cert.ok(['systemctl','enable','--now',UNIT.name])
        # Type=simple is active before it necessarily binds. Only retry reads.
        for attempt in range(15):
            try:
                verify(p,allow_pending=True)
                break
            except (public.PublicError,inv.InventoryError,registry.RegistryError):
                if attempt==14:
                    raise
                time.sleep(1)
        state['phase']='verified'
        boot.save_to(STATE,state)
    except BaseException:
        with contextlib.suppress(Exception):
            cert.ok(['systemctl','disable','--now',UNIT.name])
        raise
    print('[成功] 从机受限 TLS 入口本机认证通过；请从主机实际测试，凭据仅 root 可读。')
    return True


def serve(ip,peer):
    require(public.public_ip(ip)==ip and fw.checked_panel_peer(peer)==peer and peer and peer!=ip,
            '从机入口参数无效。')
    with Relay((ip,PORT),peer,('127.0.0.1',PORT)) as relay:
        relay.serve_forever()


if __name__=='__main__':
    try:
        require(len(sys.argv)==4 and sys.argv[1]=='--serve','仅允许固定 TLS 转发服务。')
        serve(sys.argv[2],sys.argv[3])
    except (OSError,ValueError,public.PublicError,fw.FirewallError):
        print('[失败] 从机入口启动失败。',file=sys.stderr)
        sys.exit(1)
