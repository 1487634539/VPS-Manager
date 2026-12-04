"""3X-UI v3.12.0 固定版本安装。先配置再启动，仅新机器。"""
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import platform
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import tarfile
import tempfile
import time

import certificate
import preflight
import system_init

VERSION = '3.12.0'
TAG = 'v'+VERSION
UPSTREAM = 'https://github.com/MHSanaei/3x-ui/releases/download/'+TAG
RAW = 'https://raw.githubusercontent.com/MHSanaei/3x-ui/'+TAG
MAIN = pathlib.Path('/usr/local/x-ui')
DB = pathlib.Path('/etc/x-ui')
CLI = pathlib.Path('/usr/bin/x-ui')
UNIT = pathlib.Path('/etc/systemd/system/x-ui.service')
RESULT = DB/'vps-manager-install.json'
PANEL_PORT = 2053
SCRIPT_BLOB = 'a2ba4170b316f742284ff28cdd1e6aef1a5db5df'
UNIT_BLOB = '87863fe089cbcfaeb4ef0ab7ee955957ee33da88'
MAX_ARCHIVE = 256*1024**2
MAX_UNPACKED = 1024**3


class PanelError(Exception):
    pass


def arch_name(machine):
    names = {'x86_64':'amd64','amd64':'amd64','aarch64':'arm64','arm64':'arm64'}
    if machine not in names:
        raise PanelError('本版仅支持 amd64/arm64。')
    return names[machine]


def clean_env():
    # 禁止继承外部 XUI_* 路径/数据库覆盖参数。
    return {**{k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_'))},
            'LC_ALL':'C','HOME':'/root'}


def cmd(args, timeout=60, cwd=None):
    try:
        p=subprocess.run(args,cwd=cwd,env=clean_env(),capture_output=True,text=True,
                         check=False,timeout=timeout)
    except (OSError,subprocess.TimeoutExpired):
        raise PanelError('命令不可用或超时：'+pathlib.Path(args[0]).name) from None
    if p.returncode:
        raise PanelError('命令执行失败：'+pathlib.Path(args[0]).name+'（退出码 '+str(p.returncode)+'）')
    # 调用方仅检查预期字段，禁止打印完整输出。
    return p.stdout.strip()


def guard():
    issues=preflight.assess(preflight.collect(),'master')
    if issues:
        raise PanelError('全新安装预检未通过：'+'；'.join(issues))
    paths=(MAIN,DB,CLI,UNIT,UNIT.parent/'x-ui.service.d',
           pathlib.Path('/etc/default/x-ui'),pathlib.Path('/usr/local/bin/x-ui'),
           pathlib.Path('/var/log/x-ui'))
    if any(os.path.lexists(p) for p in paths) or shutil.which('x-ui'):
        raise PanelError('检测到已有或未完成的 3X-UI 安装，禁止覆盖。')
    if shutil.disk_usage('/').free < 1536*1024**2:
        raise PanelError('安装前要求至少 1536 MiB 可用空间。')
    return arch_name(platform.machine())


def download(url,path,limit):
    cmd(['curl','--proto','=https','--proto-redir','=https','--tlsv1.2',
         '-fsSL','--connect-timeout','15','--max-time','240',
         '--max-filesize',str(limit),'-o',str(path),url],timeout=260)
    if not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise PanelError('下载文件缺失或超出大小限制。')


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def check_sidecar(path,checksum):
    parts=checksum.strip().split()
    if not parts or not re.fullmatch(r'[a-fA-F0-9]{64}',parts[0]):
        raise PanelError('官方 SHA256 文件格式异常。')
    if file_sha(path)!=parts[0].lower():
        raise PanelError('发布包 SHA256 校验失败。')
    return parts[0].lower()


def verify_blob(path,expected):
    data=path.read_bytes()
    # Git blob id 用于锁定已审查的上游脚本/单元内容，不是发布签名。
    actual=hashlib.sha1(('blob '+str(len(data))+'\0').encode()+data).hexdigest()
    if actual!=expected:
        raise PanelError('上游文件内容与已审查版本不一致。')


def unpack(archive,dest):
    """仅接受 x-ui/ 内普通文件及目录；拒绝链接、设备、穿越和重复文件。"""
    with tarfile.open(archive,'r:gz') as t:
        members=t.getmembers()
        if len(members)>10000:
            raise PanelError('归档条目过多。')
        total=0
        seen=set()
        for m in members:
            p=pathlib.PurePosixPath(m.name)
            if p.is_absolute() or '..' in p.parts or not p.parts or p.parts[0]!='x-ui':
                raise PanelError('归档路径不安全。')
            if not (m.isdir() or m.isfile()) or m.issparse():
                raise PanelError('归档包含不支持的链接或特殊文件。')
            if p in seen:
                raise PanelError('归档存在重复路径。')
            seen.add(p)
            total+=m.size
            if total>MAX_UNPACKED:
                raise PanelError('归档解压大小超限。')
        for m in members:
            path=dest/pathlib.PurePosixPath(m.name)
            if m.isdir():
                path.mkdir(mode=0o755,parents=True,exist_ok=True)
            else:
                path.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
                with t.extractfile(m) as source, path.open('xb') as target:
                    shutil.copyfileobj(source,target)
                # 不保留归档所有者、setuid 或其他特殊权限。
                path.chmod(0o755 if m.mode & 0o111 else 0o644)
    return dest/'x-ui'


def credentials():
    return {'username':'u'+secrets.token_hex(8),
            'password':secrets.token_hex(24),
            'base_path':secrets.token_hex(16)}


def write_private(path,obj):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump(obj,f,ensure_ascii=False,indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def binary(*args):
    return cmd([str(MAIN/'x-ui'),*args],cwd=MAIN)


def expect_lines(output,lines):
    if not set(lines).issubset(set(output.splitlines())):
        raise PanelError('3X-UI CLI 返回值未达到预期，停止。')


def check_version(output):
    if output.strip() not in (VERSION,TAG):
        raise PanelError('3X-UI 二进制版本不匹配。')


def configure(info,folder):
    out=binary('setting','-username',info['username'],'-password',info['password'],
               '-port',str(PANEL_PORT),'-webBasePath',info['base_path'],
               '-listenIP','127.0.0.1')
    expect_lines(out,['Port set successfully: '+str(PANEL_PORT),
                      'Username and password updated successfully',
                      'Base URI path set successfully','listen 127.0.0.1 set successfully'])
    cert,key=str(folder/'fullchain.pem'),str(folder/'privkey.pem')
    out=binary('cert','-webCert',cert,'-webCertKey',key)
    # v3.12.0 CLI 同时设置面板及订阅证书；后续单独配置订阅证书。
    expect_lines(out,['set certificate public key success','set certificate private key success',
                      'set certificate for subscription public key success',
                      'set certificate for subscription private key success'])
    settings=binary('setting','-show','-getListen','-getCert')
    expect_lines(settings,['port: '+str(PANEL_PORT),'listenIP: 127.0.0.1',
                           'cert: '+cert,'key: '+key,'hasDefaultCredential: false'])
    paths=[x.partition(':')[2].strip().strip('/') for x in settings.splitlines() if x.startswith('webBasePath:')]
    if paths!=[info['base_path']]:
        raise PanelError('面板路径回读失败。')


def create_token():
    out=binary('setting','-getApiToken','-tokenName','vps-manager','-tokenScope','admin')
    tokens=[x.partition(':')[2].strip() for x in out.splitlines() if x.startswith('apiToken:')]
    if len(tokens)!=1 or not re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]):
        raise PanelError('API Token 创建结果不符合预期。')
    return tokens[0]


def tls_probe(domain,folder,attempts=15):
    # 验证系统信任链、域名及实际加载的叶证书，不发送认证信息。
    pem=(folder/'fullchain.pem').read_text().split('-----END CERTIFICATE-----',1)[0]+'-----END CERTIFICATE-----\n'
    wanted=ssl.PEM_cert_to_DER_cert(pem)
    context=ssl.create_default_context()
    for i in range(attempts):
        try:
            with socket.create_connection(('127.0.0.1',PANEL_PORT),timeout=3) as sock:
                with context.wrap_socket(sock,server_hostname=domain) as tls:
                    if tls.getpeercert(binary_form=True)==wanted:
                        return
        except (OSError,ssl.SSLError):
            pass
        if i+1<attempts:
            time.sleep(1)
    raise PanelError('本机面板 TLS 验证失败，不保留运行中的面板。')


def listeners_check():
    raw=cmd(['ss','-H','-lnt'])
    addresses=[]
    for line in raw.splitlines():
        fields=line.split()
        if len(fields)>=5 and fields[3].rsplit(':',1)[-1]==str(PANEL_PORT):
            addresses.append(fields[3])
    if addresses!=['127.0.0.1:'+str(PANEL_PORT)]:
        raise PanelError('面板监听地址与预期不一致。')


def status():
    if not (MAIN/'x-ui').is_file():
        print('[提示] 未在默认路径发现 3X-UI。')
        return
    version=binary('-v')
    print('版本：'+(version if re.fullmatch(r'v?\d+\.\d+\.\d+',version) else '其他构建（需人工确认）'))
    for flag in ('is-active','is-enabled'):
        try:
            value=cmd(['systemctl',flag,'x-ui'])
            print(flag+'：'+value if value in ('active','enabled') else flag+'：其他状态')
        except PanelError:
            print(flag+'：未通过')
    print('[完成] 只读版本及服务状态检查；不读取/轮换已有 Token。')


def manual():
    print('【半自动安装指引】仅全新服务器。固定 v3.12.0，先准备可信域名证书。')
    print('官方安装入口：https://raw.githubusercontent.com/MHSanaei/3x-ui/v3.12.0/install.sh')
    print('在隔离测试机审查并下载官方脚本；交互运行 bash install.sh v3.12.0。')
    print('选择自定义面板端口 2053、SQLite、SSL 选项 3（现有证书），填写域名、fullchain.pem 与 privkey.pem 绝对路径。')
    print('拒绝可选 Fail2ban/IP 限制安装，保留现有安全配置。核对实际提示；不同则停止。')
    print('安装完成后只在 HTTPS 验证通过后登录；保存凭据，不发送截图或 Token。')
    print('如需仅通过 SSH 管理，请检查面板监听地址为 127.0.0.1。已有服务器不可运行安装器。')


@contextlib.contextmanager
def lock():
    certificate.root_required()
    folder=pathlib.Path('/etc/vps-manager')
    certificate.private_dir(folder)
    fd=os.open(folder/'panel-install.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise PanelError('已有面板安装任务。') from None
        yield


def install_panel(*, ask=None):
    ask = input if ask is None else ask
    print('【3X-UI 固定版本安装】'+TAG+'；仅新服务器。')
    mode=ask('模式 [1 自动安装/2 半自动指引/3 退出]（默认 2）：').strip() or '2'
    if mode=='2':
        manual()
        return
    if mode=='3':
        return
    if mode!='1':
        raise PanelError('无效模式。')
    arch=guard()
    domain=certificate.domain_name(ask('面板证书域名：'))
    folder=certificate.CONFIG/'live'/domain
    if not certificate.inspect_pair(folder,domain)['valid']:
        raise PanelError('证书无效，停止。')
    print('版本：'+TAG+'；架构：'+arch+'；SQLite；TCP 2053；初始监听 127.0.0.1。')
    print('使用官方发布包和 SHA256，启动前设置随机账号、密码、路径及证书。')
    print('不运行官方自动安装脚本，不安装 Fail2ban，不修改防火墙或现有代理。')
    print('管理 API Token 将保存至 root 私有 JSON；CLI 设置密码时上游要求命令参数，安装期间不能有不可信本地用户。')
    print('暂不开放公网面板，先经 SSH 隧道访问。订阅专用证书、自动重载和节点部署尚未配置。')
    if ask('仅在可重装测试机执行？[YES]：').strip()!='YES':
        print('[取消] 未安装。')
        return
    with lock():
        if guard()!=arch or not certificate.inspect_pair(folder,domain)['valid']:
            raise PanelError('环境或证书发生变化。')
        missing=[p for p in ('curl','ca-certificates','openssl','tar','tzdata','cron','socat')
                 if not system_init.installed(p)]
        system_init.apply_packages(missing)
        if guard()!=arch:
            raise PanelError('依赖安装后环境发生变化。')
        with tempfile.TemporaryDirectory(prefix='.vps-manager-xui-',dir='/usr/local') as temp:
            d=pathlib.Path(temp)
            archive=d/'release.tar.gz'
            sums=d/'release.sha256'
            script=d/'cli.sh'
            unit=d/'x-ui.service'
            url=UPSTREAM+'/x-ui-linux-'+arch+'.tar.gz'
            download(url,archive,MAX_ARCHIVE)
            download(url+'.sha256',sums,4096)
            digest=check_sidecar(archive,sums.read_text())
            download(RAW+'/x-ui.sh',script,1024**2)
            verify_blob(script,SCRIPT_BLOB)
            download(RAW+'/x-ui.service.debian',unit,65536)
            verify_blob(unit,UNIT_BLOB)
            source=unpack(archive,d/'unpacked')
            for rel in ('x-ui','bin/xray-linux-'+arch):
                if not (source/rel).is_file():
                    raise PanelError('官方归档缺少必要二进制。')
                (source/rel).chmod(0o755)
            check_version(cmd([str(source/'x-ui'),'-v'],cwd=source))
            if guard()!=arch:
                raise PanelError('安装前环境发生变化。')
            info=credentials()
            info.update({'version':VERSION,'domain':domain,'port':PANEL_PORT,'listen':'127.0.0.1',
                         'archive_sha256':digest,'phase':'installing'})
            # 仅在新路径安装；出现中断保留文件和状态，禁止盲目重装。
            DB.mkdir(mode=0o700)
            write_private(RESULT,info)
            os.rename(source,MAIN)
            started=False
            try:
                configure(info,folder)
                info['api_token']=create_token()
                info['phase']='configured'
                temp_result=DB/'vps-manager-install.pending.json'
                write_private(temp_result,info)
                os.replace(temp_result,RESULT)
                # CLI 及单元采用审核过的上游文件，拒绝覆盖。
                system_init.create_exact(CLI,script.read_text(),0o755)
                CLI.chmod(0o755)
                system_init.create_exact(UNIT,unit.read_text(),0o644)
                cmd(['systemctl','daemon-reload'])
                started=True
                cmd(['systemctl','start','x-ui'])
                if cmd(['systemctl','is-active','x-ui'])!='active':
                    raise PanelError('面板服务未运行。')
                listeners_check()
                tls_probe(domain,folder)
                cmd(['systemctl','enable','x-ui'])
            except BaseException:
                if started:
                    try:
                        cmd(['systemctl','disable','--now','x-ui'])
                    except PanelError:
                        print('[警告] 停止服务未成功，请立即使用控制台人工检查。')
                print('[中止] 保留已写文件及私有安装记录，禁止自动删除或重装；先排查。')
                raise
            info['phase']='tls-verified'
            temp_result=DB/'vps-manager-install.complete.json'
            write_private(temp_result,info)
            os.replace(temp_result,RESULT)
    print('[成功] 固定版本安装、服务及本机 HTTPS 验证通过。')
    print('本地访问：HTTPS '+domain+':2053（使用 SSH 隧道及正确域名/SNI）。')
    print('管理员凭据、随机路径及 API Token 仅在 '+str(RESULT)+'（0600）中查看，不要发送给他人。')
    print('公网管理、独立订阅证书及续签重载未配置。')
    return True
