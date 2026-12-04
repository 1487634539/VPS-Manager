"""Root-only lifecycle manager for the independent online subscription service."""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

import bootstrap_client as boot
import certificate as cert
import cluster_users as cluster
import existing_inventory as inv
import online_subscription as center
import panel_install as panel
import public_entry as public
import server_registry as registry

ROOT=pathlib.Path('/etc/vps-manager/subscription-center')
CONFIG=ROOT/'center.json'
STATE=ROOT/'state.json'
LINKS=pathlib.Path('/var/backups/vps-manager/subscription-links')
UNITS=pathlib.Path('/etc/systemd/system')
NAME='vps-manager-subscription-center'
RENEW=NAME+'-cert'
SCRIPT=pathlib.Path(__file__).resolve()
SERVER=SCRIPT.with_name('online_subscription.py')

def require(ok,msg):
    center.require(ok,msg)

@contextlib.contextmanager
def locked():
    cert.root_required()
    cert.private_dir(ROOT.parent)
    cert.private_dir(ROOT)
    fd=os.open(ROOT/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise center.CenterError('订阅中心另有管理操作正在执行。') from None
        yield

def load():
    return center.validate(boot.private_json(CONFIG))

def save_config(cfg):
    center.validate(cfg)
    boot.save_to(CONFIG,cfg,initial=not os.path.lexists(CONFIG))

def unit_text(folder,*,script=None):
    folder=pathlib.Path(folder)
    script=SCRIPT if script is None else pathlib.Path(script)
    server=script.with_name('online_subscription.py')
    require(script.name=='subscription_center.py','订阅管理服务脚本路径异常。')
    # Paths come from the fixed certificate directory list and installed version.
    for p in (folder,CONFIG,script,server):
        require(p.is_absolute() and not any(c.isspace() or c in '%"\\' for c in str(p)),'服务路径异常。')
    return {NAME+'.service':f"""[Unit]
Description=VPS-Manager private subscription HTTPS service
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
DynamicUser=yes
LoadCredential=center.json:{CONFIG}
LoadCredential=fullchain.pem:{folder/'fullchain.pem'}
LoadCredential=privkey.pem:{folder/'privkey.pem'}
ExecStart=/usr/bin/python3 -B {server}
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
TasksMax=32
LimitNOFILE=256
MemoryMax=512M
TimeoutStopSec=15s
Restart=on-failure
RestartSec=5
[Install]
WantedBy=multi-user.target
""",RENEW+'.service':f"""[Unit]
Description=VPS-Manager subscription certificate check
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B {script} renew-check
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
""",RENEW+'.timer':f"""[Unit]
Description=Check subscription TLS certificate every 15 minutes
[Timer]
OnBootSec=5min
OnUnitActiveSec=15min
Unit={RENEW}.service
[Install]
WantedBy=timers.target
"""}

def call(*args,timeout=45):
    try:
        p=subprocess.run(['systemctl',*args],capture_output=True,text=True,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise center.CenterError('systemd 操作失败或超时。') from None
    require(p.returncode==0,'systemd 操作失败；请检查订阅服务状态。')
    return p.stdout.strip()

def is_active(unit=NAME+'.service'):
    try:
        p=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True,timeout=10)
    except (OSError,subprocess.TimeoutExpired):
        raise center.CenterError('无法核对 systemd 状态。') from None
    return p.returncode==0 and p.stdout.strip()=='active'

def folder_for(cfg,state):
    folders=[p for _,p in cert.cert_paths(cfg['domain'])]
    selected=pathlib.Path(state['cert_folder'])
    require(selected in folders,'证书目录不在受管范围。')
    return selected

def state_for(cfg):
    state=boot.private_json(STATE)
    require(state.get('schema')==1 and state.get('phase') in ('pending','verified','stopped'),
            '订阅中心状态异常。')
    folder_for(cfg,state)
    return state

def save_state(state):
    boot.save_to(STATE,state,initial=not os.path.lexists(STATE))

def cert_digest(folder,domain):
    require(cert.inspect_pair(folder,domain)['valid'],'订阅证书已失效。')
    # Key changes also trigger reload; only the digest is written to state.
    h=hashlib.sha256()
    for name in ('fullchain.pem','privkey.pem'):
        data=(folder/name).read_bytes()
        require(0<len(data)<=1024*1024,'证书文件大小异常。')
        h.update(len(data).to_bytes(8,'big'))
        h.update(data)
    return h.hexdigest()

def ensure_units(folder,*,create=False):
    desired=unit_text(folder)
    for name,content in desired.items():
        path=UNITS/name
        if os.path.lexists(path):
            st=path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022
                    and path.read_text()==content,'存在其他版本或手工配置的服务单元；拒绝覆盖。')
        else:
            require(create,'服务单元缺失，需人工核对。')
    if create:
        for name,content in desired.items():
            path=UNITS/name
            if not os.path.lexists(path):
                fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644)
                with os.fdopen(fd,'w') as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
        call('daemon-reload')

def check_bind(cfg):
    if cfg['bind']!='127.0.0.1':
        public.interface_check(cfg['bind'])
        public.dns_check(cfg['domain'],cfg['bind'])
    require(cfg['port'] not in (2053,2096,8443,443),'拒绝占用既有管理/代理/原生订阅常用端口。')
    for p in cfg['panels']:
        _,port,_=inv.endpoint(p['url'])
        require(cfg['port']!=port,'拒绝占用登记面板端口。')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        try:
            s.bind((cfg['bind'],cfg['port']))
        except OSError:
            raise center.CenterError('计划监听端口已占用或地址不可用。') from None

def tls_probe(cfg,*,attempts=15):
    # Confirm the service has a valid public trust chain and rejects unknown
    # capabilities. The request deliberately never contains a real token.
    import http.client
    for _ in range(attempts):
        conn=inv.DirectHTTPS(cfg['domain'],cfg['port'],dial_host=cfg['bind'],timeout=3,context=ssl.create_default_context())
        try:
            conn.request('GET','/v1/'+'0'*64+'/direct',
                         headers={'Host':cfg['domain']+':'+str(cfg['port'])})
            r=conn.getresponse()
            if (r.status==404 and r.getheader('Cache-Control')=='private, no-store, max-age=0'
                    and not r.read(1025)):
                return
        except (OSError,http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(1)
    raise center.CenterError('订阅中心 HTTPS 或未授权拒绝回读失败。')

def stop_service():
    call('disable','--now',NAME+'.service')
    require(not is_active(),'未能确认订阅服务停止。')

def activate(cfg,state):
    folder=folder_for(cfg,state)
    ensure_units(folder)
    # Reject unexpected systemd drop-ins which could change isolation or command.
    require(call('show',NAME+'.service','--property=FragmentPath','--value')==str(UNITS/(NAME+'.service'))
            and not call('show',NAME+'.service','--property=DropInPaths','--value'),
            '订阅服务实际单元或附加配置不同。')
    state['phase']='pending'
    save_state(state)
    state['cert_digest']=cert_digest(folder,cfg['domain'])
    try:
        call('start',NAME+'.service')
        tls_probe(cfg)
        call('enable',NAME+'.service')
        call('enable','--now',RENEW+'.timer')
    except BaseException:
        # Unknown restart result must not keep serving old tokens.
        with contextlib.suppress(Exception):
            call('disable','--now',NAME+'.service')
        print('[中止] 未确认 HTTPS 服务；保留 pending，请检查。')
        raise
    state['phase']='verified'
    save_state(state)
    print('[成功] 独立 HTTPS 订阅中心已通过本机 TLS 与无效 Token 拒绝检查。')

def verify_phase(cfg,state):
    require(state['phase']=='verified' and is_active(),'订阅中心未确认运行，先恢复或停止。')
    ensure_units(folder_for(cfg,state))

def choose_panels():
    master=registry.select_api('主面板')
    if master is None:
        return None
    rows=inv.rows(master.get('nodes/list'))
    require(len(rows)<=7 and all(r.get('transitive',False) is False for r in rows),'只支持直接主从节点。')
    apis=[master]
    for i in range(len(rows)):
        worker=registry.select_api('从面板 '+str(i+1)+'/'+str(len(rows)))
        if worker is None:
            return None
        apis.append(worker)
    registered={x['guid']:x['region'] for x in registry.load()}
    panels=[]
    for i,api in enumerate(apis):
        guid=registry.identity(api)
        default=registered.get(guid,'')
        label='主面板' if i==0 else '从面板 '+str(i)
        region=(input(label+'地区'+('（默认 '+default+'）' if default else '（如 JP、US-LA）')+'：').strip() or default).upper()
        panels.append({'url':'https://'+api.host+':'+str(api.port)+api.path,
                       'token':api.token,'guid':guid,'region':region,
                       'loopback':api.dial_host=='127.0.0.1'})
    return panels

def choose_cert(domain):
    choices=[]
    for label,path in cert.cert_paths(domain):
        if (path/'fullchain.pem').is_file() and (path/'privkey.pem').is_file():
            choices.append((label,path))
    require(bool(choices),'没有已签发的匹配证书；请先使用证书签发或手动配置。')
    for i,(label,_) in enumerate(choices,1):
        print(str(i)+'. '+label)
    value=boot.bounded_int(input('证书来源：').strip(),1,len(choices))
    folder=choices[value-1][1]
    cert_digest(folder,domain)
    return folder

def setup():
    cert.root_required()
    with locked():
        require(not os.path.lexists(CONFIG) and not os.path.lexists(STATE),'已有订阅中心；使用管理菜单，不覆盖。')
        require(not any(os.path.lexists(UNITS/n) for n in (NAME+'.service',RENEW+'.service',RENEW+'.timer')),
                '已存在同名服务单元；不自动接管。')
        domain=cert.domain_name(input('独立订阅域名：').strip())
        port=boot.bounded_int(input('独立 HTTPS 端口（默认 2443）：').strip() or '2443',1024,65535)
        bind=input('绑定 IPv4（默认127.0.0.1；公网须明确填写本机公网IP）：').strip() or '127.0.0.1'
        folder=choose_cert(domain)
        panels=choose_panels()
        if panels is None:
            return
        cfg=center.validate({'schema':1,'domain':domain,'port':port,'bind':bind,'panels':panels,'accounts':{}})
        print('将保存面板 API Token 于 root-only 配置（0600），供服务实时核验；上游 v3.12.0 monitor 权限不足，需要专用 admin Token。')
        print('仅独立测试面板。服务仅执行固定读取，不开放任何面板写接口；不保存用户明文订阅Token。')
        print('不修改 DNS、防火墙、现有 3X-UI 或原生订阅。若公网发布，请先自行核对端口放行与公网入口。')
        if input('确认创建独立订阅中心？[YES]：').strip()!='YES':
            return
        cluster.reg.guard()
        center.capture(cfg)
        check_bind(cfg)
        state={'schema':1,'phase':'pending','cert_folder':str(folder),'cert_digest':cert_digest(folder,domain)}
        save_config(cfg)
        save_state(state)
        ensure_units(folder,create=True)
        activate(cfg,state)

def export_urls(cfg,email,token):
    cert.private_dir(LINKS)
    path=LINKS/('subscription-'+secrets.token_hex(12)+'.json')
    base=center.base_url(cfg)+'/v1/'+token
    panel.write_private(path,{'account':email,'mihomo':base+'/mihomo','mihomo_direct':base+'/direct',
                              'sing_box':base+'/sing-box','provider_all':base+'/provider/all/all',
                              'note':'此文件含私有订阅能力；仅交付对应用户，不公开。'})
    print('私有订阅链接文件（0600）：'+str(path))
    return path

def change_account(email,op):
    with locked():
        cfg=load()
        state=state_for(cfg)
        if op=='revoke':
            # Revocation must remain possible even if the upstream is offline
            # or this service was stopped. Never restart a stopped center.
            ensure_units(folder_for(cfg,state))
        else:
            from cluster_transition import present, topology
            if present():
                topology()
            verify_phase(cfg,state)
        restart=state['phase']=='verified' and is_active()
        if op=='revoke':
            require(email in cfg['accounts'],'订阅账号不存在。')
            new=dict(cfg,accounts={k:v for k,v in cfg['accounts'].items() if k!=email})
            token=None
        else:
            require(op in ('issue','rotate'),'订阅管理操作异常。')
            require((email in cfg['accounts'])==(op=='rotate'),'订阅账号已存在或尚未签发。')
            c=center.capture(cfg)
            new,token=center.issue(cfg,email,c)
            center.validate(new)
            center.authorized_nodes(new,c,email,new['accounts'][email])
        print('操作：'+{'issue':'签发','rotate':'轮换','revoke':'吊销'}[op]+' '+email+'；会短暂停止订阅中心。')
        print('仅改变在线订阅 Token；不改变 3X-UI 代理账号或已下载的客户端凭据。')
        if input('确认执行？[YES]：').strip()!='YES':
            return
        # Stop before committing new credentials so the old token cannot be
        # served after successful revocation. Unknown outcomes stay pending.
        state['phase']='pending'
        save_state(state)
        stop_service()
        save_config(new)
        if token is not None:
            export_urls(new,email,token)
        if restart:
            activate(new,state)
        else:
            state['phase']='stopped'
            save_state(state)
            print('[成功] Token 已从私有配置移除；订阅服务保持停止。')

def reconfigure():
    with locked():
        old=load()
        state=state_for(old)
        verify_phase(old,state)
        panels=choose_panels()
        if panels is None:
            return
        require(panels[0]['guid']==old['panels'][0]['guid'],'不自动改变主面板身份。')
        new=center.validate(dict(old,panels=panels))
        from cluster_transition import present
        require(not present() or new['panels']==old['panels'],
                '本机主从受管迁移已固定连接；当前版本不允许独立改变面板列表、地区或 Token。')
        c=center.capture(new)
        for email,entry in new['accounts'].items():
            # A deleted/recreated account does not silently acquire an old URL.
            if email in c['au']:
                require(center.account_binding(c['master'][0],c['au'][email]['client'])==entry['binding'],
                        '发现已变化的账户身份，先吊销原Token。')
        print('更新所有面板连接、API Token 与地区；保留现有用户订阅地址。')
        if input('确认更新？[YES]：').strip()!='YES':
            return
        state['phase']='pending'
        save_state(state)
        stop_service()
        save_config(new)
        activate(new,state)

def status():
    with locked():
        if not os.path.lexists(CONFIG):
            print('尚未配置独立在线订阅中心。')
            return
        cfg=load()
        state=state_for(cfg)
        print(json.dumps({'domain':cfg['domain'],'port':cfg['port'],'bind':cfg['bind'],
                          'panels':len(cfg['panels']),'accounts':sorted(cfg['accounts']),
                          'phase':state['phase'],'active':is_active(),
                          'cert_timer':is_active(RENEW+'.timer')},ensure_ascii=False,indent=2))
        print('当前状态仅代表管理服务，不代表真实公网或全部代理可达。')

def stop():
    with locked():
        cfg=load()
        state=state_for(cfg)
        ensure_units(folder_for(cfg,state))
        if input('停止并取消订阅中心开机启动？[YES]：').strip()!='YES':
            return
        state['phase']='pending'
        save_state(state)
        public.stop_center_proxy()
        call('disable','--now',RENEW+'.timer')
        call('disable','--now',NAME+'.service')
        require(not is_active(),'服务仍运行。')
        state['phase']='stopped'
        save_state(state)
        print('[成功] 已停止；保留私有配置，未修改任何代理节点。')

def resume():
    with locked():
        from cluster_transition import present, topology
        if present():
            topology()
        cfg=load()
        state=state_for(cfg)
        folder=folder_for(cfg,state)
        ensure_units(folder)
        print('使用当前磁盘配置恢复；未确认的旧操作不会自动回滚或重新签发Token。')
        if input('确认恢复当前配置？[YES]：').strip()!='YES':
            return
        stop_service()
        center.capture(cfg)
        check_bind(cfg)
        activate(cfg,state)
        try:
            public.resume_center_proxy()
        except BaseException:
            state['phase']='pending'
            save_state(state)
            with contextlib.suppress(Exception):
                call('disable','--now',RENEW+'.timer')
            with contextlib.suppress(Exception):
                stop_service()
            raise

def renew_check():
    with locked():
        cfg=load()
        state=state_for(cfg)
        if state['phase']!='verified' or not is_active():
            print('[跳过] 订阅中心未处于已确认运行状态。')
            return
        folder=folder_for(cfg,state)
        ensure_units(folder)
        current=cert_digest(folder,cfg['domain'])
        if current==state.get('cert_digest'):
            print('[跳过] 订阅证书未变化。')
            return
        state['phase']='pending'
        save_state(state)
        stop_service()
        activate(cfg,state)


def private_file_ok(path):
    """Only root-owned regular files without group/other access are acceptable."""
    st=path.lstat()
    return stat.S_ISREG(st.st_mode) and st.st_uid==0 and not (st.st_mode & 0o077)

def audit():
    """Read-only deployment audit; never logs credentials, URLs or user identifiers."""
    with locked():
        if not os.path.lexists(CONFIG):
            print('[诊断] 尚未配置在线订阅中心；没有执行任何写入。')
            return False
        cfg=load()
        state=state_for(cfg)
        folder=folder_for(cfg,state)
        checks=[]
        def check(title,operation):
            try:
                result=operation()
                checks.append((title,'通过',result if isinstance(result,str) else ''))
            except Exception:
                # Exceptions may contain remote responses or private paths.
                checks.append((title,'失败','请检查对应服务和私有配置；详细内容不在诊断中输出'))
        def private_files():
            require(private_file_ok(CONFIG) and private_file_ok(STATE),
                    '私有文件权限不符合要求。')
            for directory in (ROOT,ROOT.parent):
                st=directory.lstat()
                require(stat.S_ISDIR(st.st_mode) and st.st_uid==0 and
                        not st.st_mode&0o077,'私有目录权限不符合要求。')
        def certificates():
            current=cert_digest(folder,cfg['domain'])
            require(current==state.get('cert_digest'),'证书摘要未匹配。')
        def service_state():
            active=is_active()
            timer=is_active(RENEW+'.timer')
            require((state['phase']=='verified' and active and timer) or
                    (state['phase']=='stopped' and not active and not timer),
                    '订阅中心运行状态和管理记录不一致。')
        def upstream():
            first=center.capture(cfg)
            second=center.capture(cfg)
            require(center.signature(first)==center.signature(second),
                    '两次授权快照不一致。')
            passed=0
            for email,entry in cfg['accounts'].items():
                center.authorized_nodes(cfg,second,email,entry)
                passed+=1
            return '已核验账号 '+str(passed)+' / '+str(len(cfg['accounts']))
        check('私有配置与目录权限',private_files)
        check('证书有效性及摘要',certificates)
        check('systemd 单元和附加配置',lambda:(
            ensure_units(folder),
            require(call('show',NAME+'.service','--property=FragmentPath','--value')
                    ==str(UNITS/(NAME+'.service')) and
                    not call('show',NAME+'.service','--property=DropInPaths','--value'),
                    '单元路径或附加配置异常。')))
        check('服务与证书定时器状态',service_state)
        try:
            running=is_active()
        except Exception:
            running=False
        if state['phase']=='verified' and running:
            check('本机 HTTPS 与无效 Token 拒绝',lambda:tls_probe(cfg,attempts=1))
            if os.path.lexists(public.CENTER_PROXY_STATE):
                check('公网 TLS 反代单元与监听',lambda:public.center_proxy_runtime(public.center_proxy_deploy_plan()))
        else:
            checks.append(('本机 HTTPS 与无效 Token 拒绝','跳过','订阅中心未运行'))
        check('真实主从拓扑与账号授权',upstream)
        print('【在线订阅中心只读诊断】')
        print('主从面板数：'+str(len(cfg['panels']))+'；已签发账号数：'+str(len(cfg['accounts'])))
        for name,result,note in checks:
            print('['+result+'] '+name+('：'+note if note else ''))
        success=all(result!='失败' for _,result,_ in checks)
        print('[完成] '+('本机诊断项目全部通过。' if success else '存在未通过项目；未执行修复或写入。'))
        print('[提示] 本机诊断不等于真实公网、生产客户端、负载及故障切换验收。')
        return success

def menu():
    while True:
        print('\n【在线订阅中心（测试）】\n1. 初始化并启动\n2. 查看状态\n3. 为用户签发订阅Token\n4. 轮换Token\n5. 吊销Token\n6. 更新面板连接/地区\n7. 停止服务\n8. 恢复当前配置\n9. 一键只读诊断\n0. 返回')
        choice=input('请选择：').strip()
        if choice=='0':
            return
        if choice in ('3','4','5'):
            email=boot.name(input('用户标识：').strip())
            change_account(email,{'3':'issue','4':'rotate','5':'revoke'}[choice])
        elif choice in ('1','2','6','7','8','9'):
            {'1':setup,'2':status,'6':reconfigure,'7':stop,'8':resume,'9':audit}[choice]()
        else:
            print('无效选项。')

if __name__=='__main__':
    try:
        if sys.argv[1:]==['renew-check']:
            renew_check()
        else:
            raise center.CenterError('仅允许内部证书检查入口。')
    except Exception:
        print('[失败] 证书检查或订阅服务重载未确认；请在管理菜单检查状态。',file=sys.stderr)
        raise SystemExit(1)
