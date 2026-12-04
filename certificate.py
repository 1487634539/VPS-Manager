"""隔离的 Certbot 证书管理；不接管现有 ACME、不自动重启代理。"""
import contextlib
import fcntl
import getpass
import ipaddress
import os
import pathlib
import re
import socket
import stat
import subprocess
import sys
import tempfile

import preflight
import system_init

ROOT = pathlib.Path('/etc/vps-manager/acme')
CONFIG = ROOT / 'config'
WORK = ROOT / 'work'
LOGS = ROOT / 'logs'
CREDS = ROOT / 'credentials'
CERTBOT = '/usr/bin/certbot'
LE = 'https://acme-v02.api.letsencrypt.org/directory'
UNIT = 'vps-manager-cert-renew'
UNITDIR = pathlib.Path('/etc/systemd/system')


class CertError(Exception):
    pass


def domain_name(value):
    value = value.strip().lower().rstrip('.')
    if len(value) > 253 or '.' not in value or not all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')
    ):
        raise CertError('请输入 ASCII 完整域名（国际化域名请使用 Punycode），不支持通配符。')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise CertError('本模块仅支持域名证书。')


def call(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           check=False, env={**os.environ, 'LC_ALL': 'C'})
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        raise CertError('检查命令不可用或超时：' + args[0]) from None


def ok(args, timeout=20):
    rc, out = call(args, timeout)
    if rc != 0:
        raise CertError('命令失败：' + args[0] + '（退出码 ' + str(rc) + '）；未输出原始响应。')
    return out


def root_required():
    if os.geteuid() != 0:
        raise CertError('请以 root 执行。')
    if preflight.read_os() not in ({'ID':'debian','VERSION_ID':'12'}, {'ID':'debian','VERSION_ID':'13'}):
        raise CertError('仅适配 Debian 12/13。')


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise CertError('私有目录权限异常：' + str(path))


@contextlib.contextmanager
def locked():
    root_required()
    for p in (ROOT.parent, ROOT, CONFIG, WORK, LOGS, CREDS):
        private_dir(p)
    fd = os.open(ROOT/'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CertError('已有证书管理操作在运行。') from None
        yield


def cert_paths(domain):
    domain = domain_name(domain)
    return [
        ('本工具 Certbot', CONFIG/'live'/domain),
        ('原有 acme.sh 安装路径', pathlib.Path('/root/cert')/domain),
        ('系统 Certbot', pathlib.Path('/etc/letsencrypt/live')/domain),
    ]


def inspect_pair(folder, domain):
    cert, key = folder/'fullchain.pem', folder/'privkey.pem'
    if not cert.is_file() or not key.is_file():
        raise CertError('证书或私钥文件缺失；请人工检查。')
    out = ok(['openssl','x509','-in',str(cert),'-noout','-checkhost',domain])
    if 'does match certificate' not in out:
        raise CertError('证书不匹配域名。')
    # 只在内存中比较公钥，不输出任何密钥内容。
    pub1 = ok(['openssl','x509','-in',str(cert),'-noout','-pubkey'])
    pub2 = ok(['openssl','pkey','-in',str(key),'-passin','pass:','-pubout'])
    if not pub1 or pub1 != pub2:
        raise CertError('证书与私钥不匹配。')
    dates = ok(['openssl','x509','-in',str(cert),'-noout','-dates','-issuer'])
    valid = call(['openssl','x509','-in',str(cert),'-noout','-checkend','0'])[0] == 0
    warning = call(['openssl','x509','-in',str(cert),'-noout','-checkend','1296000'])[0] != 0
    return {'dates':dates,'valid':valid,'warning':warning}


def show_pair(folder, domain):
    result = inspect_pair(folder, domain)
    print('证书：'+str(folder/'fullchain.pem'))
    print('私钥路径：'+str(folder/'privkey.pem')+'（不输出私钥）')
    print(result['dates'])
    if not result['valid']:
        print('[警告] 证书已过期或检查失败。')
    elif result['warning']:
        print('[警告] 证书将在 15 天内到期。')
    else:
        print('[通过] 域名与密钥匹配，剩余有效期超过 15 天。')
    print('[提示] 本地文件检查不等于验证 CA 信任链或服务实际加载的证书。')
    return result


def cert_check():
    domain = domain_name(input('检查域名：'))
    found = False
    for label, folder in cert_paths(domain):
        if os.path.lexists(folder):
            found = True
            print('【'+label+'】')
            show_pair(folder, domain)
    if not found:
        print('[提示] 未在标准路径找到证书。自定义路径及 acme.sh 内部账户目录需人工检查。')


def existing_lineage(domain):
    for _, path in cert_paths(domain):
        if os.path.lexists(path):
            return True
    for path in (CONFIG/'archive'/domain, CONFIG/'renewal'/(domain+'.conf'),
                 pathlib.Path('/root/.acme.sh')/domain, pathlib.Path('/root/.acme.sh')/(domain+'_ecc')):
        if os.path.lexists(path):
            return True
    return False


def issuance_guard(domain):
    root_required()
    issues = preflight.assess(preflight.collect(), 'master')
    if issues:
        raise CertError('已有服务器或预检未通过，禁止签发：'+'；'.join(issues))
    # 不自动接管已安装的其他 ACME 管理器。
    if any(os.path.lexists(p) for p in ('/root/.acme.sh','/etc/letsencrypt/renewal',
                                        '/var/snap/certbot','/root/cert')):
        # Debian certbot 安装可能建立空的 renewal 目录，允许空目录。
        renewal = pathlib.Path('/etc/letsencrypt/renewal')
        if any(os.path.lexists(p) for p in ('/root/.acme.sh','/var/snap/certbot','/root/cert')) or (
            os.path.lexists(renewal) and (not renewal.is_dir() or renewal.is_symlink() or any(renewal.iterdir()))
        ):
            raise CertError('检测到已有 ACME 配置；保留原管理器，本模块不接管。')
    if existing_lineage(domain):
        raise CertError('已存在证书或签发记录，禁止重复申请；请使用检查或续签。')


def http_dns(domain, expected):
    try:
        target = {str(ipaddress.ip_address(x.strip())) for x in expected.split(',') if x.strip()}
    except ValueError:
        raise CertError('公网 IP 格式不正确。') from None
    if not target or not all(ipaddress.ip_address(x).is_global for x in target):
        raise CertError('请填写实际公网 IP。')
    try:
        actual = {str(ipaddress.ip_address(x[4][0])) for x in socket.getaddrinfo(domain,80,type=socket.SOCK_STREAM)}
    except (OSError, ValueError):
        raise CertError('本机 DNS 解析失败。') from None
    if actual != target:
        raise CertError('域名解析与指定公网 IP 集合不一致（包括 AAAA），请检查灰云及 DNS。')
    # 预检同时拦截 TCP 80 监听；本地 DNS 一致不代表公网可达。
    return actual


def base_args():
    return [CERTBOT,'--config-dir',str(CONFIG),'--work-dir',str(WORK),
            '--logs-dir',str(LOGS),'--no-directory-hooks']


def issue_args(domain, email, method, dry=False, credential=None):
    domain = domain_name(domain)
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email) or email.startswith('-'):
        raise CertError('邮箱格式不正确。')
    args = base_args()+['certonly','--non-interactive','--agree-tos','--email',email,
                        '--server',LE,'--cert-name',domain,'-d',domain,'--key-type','ecdsa',
                        '--keep-until-expiring']
    if method == 'http':
        args += ['--standalone','--preferred-challenges','http']
    elif method == 'dns' and credential:
        args += ['--dns-cloudflare','--dns-cloudflare-credentials',str(credential),
                 '--dns-cloudflare-propagation-seconds','60','--preferred-challenges','dns']
    else:
        raise CertError('未知验证方式或缺少凭据。')
    if dry:
        # --dry-run 自行选择 staging，不传入生产 --server。
        pos = args.index('--server')
        del args[pos:pos+2]
        args += ['--dry-run']
    return args


def credentials(path, token):
    # Cloudflare API Token（不是 Global API Key）；拒绝换行/INI 注入。
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,200}',token):
        raise CertError('Token 格式不正确。')
    value = 'dns_cloudflare_api_token = '+token+'\n'
    if os.path.lexists(path):
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
            raise CertError('凭据文件权限异常。')
        if path.read_text() != value:
            raise CertError('已有不同凭据；本版本不自动覆盖，请人工轮换。')
        return
    fd = os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())


def install_deps(method):
    packages = ['certbot','openssl'] + (['python3-certbot-dns-cloudflare'] if method=='dns' else [])
    system_init.apply_packages([x for x in packages if not system_init.installed(x)])
    if not pathlib.Path(CERTBOT).is_file():
        raise CertError('没有找到 Debian 版 Certbot。')


def certbot_run(args):
    # 不打印命令行、原始 stdout/stderr；详细 ACME 日志仅保留在私有目录。
    print('[执行] Certbot（可能需要等待 DNS 传播及 CA 验证）',flush=True)
    ok(args, timeout=900)


def cert_issue(*, ask=None, secret=None):
    ask = input if ask is None else ask
    print('【新服务器证书申请】现有 acme.sh/Certbot 不接管。')
    method = ask('验证方式 [1 HTTP-01/2 Cloudflare DNS-01/3 手动指引]（默认 1）：').strip() or '1'
    if method == '3':
        print('手动模式：在 3X-UI SSL 管理或既有 ACME 工具中申请独立域名证书。HTTP-01 需公网 TCP80 可达；手动 DNS-01 按 CA 提示添加 TXT，不能保证无人值守续签。申请后用 cert-check 检查，不上传私钥。')
        return
    if method not in ('1','2'):
        raise CertError('无效验证方式。')
    method = 'http' if method=='1' else 'dns'
    domain = domain_name(ask('证书域名：'))
    issuance_guard(domain)
    email = ask('ACME 联系邮箱：').strip()
    dry_choice = ask('申请类型 [1 测试签发（不保存正式证书）/2 正式签发]（默认 1）：').strip() or '1'
    if dry_choice not in ('1','2'):
        raise CertError('无效申请类型。')
    dry = dry_choice=='1'
    expected = ''
    if method == 'http':
        expected = ask('域名应解析的公网 IP（IPv4/IPv6 用英文逗号分隔）：').strip()
        http_dns(domain,expected)
    cred = CREDS/(domain+'.ini')
    issue_args(domain,email,method,dry,cred)
    print('【执行计划】域名：'+domain+'；验证：'+method+'；'+('测试签发' if dry else '正式签发'))
    print('按需安装 Debian certbot/插件，不执行全量升级。不绑定或重启 x-ui，不修改防火墙。')
    if method=='http':
        print('公网 TCP80 必须可达，DNS 不能指向其他主机；本地检查不能验证公网入站。')
    else:
        print('使用限制到目标 Zone 的 DNS Edit（以及必要的 Zone Read）Token。正式签发将以 0600 保存 Token 供无人值守续签；测试仅临时保存。')
    if ask('执行上述计划？[YES]：').strip()!='YES':
        print('[取消] 未执行签发。')
        return
    token = None
    if method=='dns':
        if not sys.stdin.isatty():
            raise CertError('请在交互式终端输入 Token。')
        token = (secret or getpass.getpass)('Cloudflare API Token（不回显）：').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{20,200}',token):
            raise CertError('Token 格式不正确。')
    with locked():
        issuance_guard(domain)
        if method=='http':
            http_dns(domain,expected)
        install_deps(method)
        issuance_guard(domain)
        # certbot dry-run 也可能保存 staging 账户和日志；不保存生产证书。
        with tempfile.TemporaryDirectory(dir=CREDS) as td:
            path = pathlib.Path(td)/'cloudflare.ini' if dry else cred
            if method=='dns':
                credentials(path,token)
            certbot_run(issue_args(domain,email,method,dry,path))
        if dry:
            print('[成功] CA 测试签发完成；未生成正式可用证书。')
            return True
        result = show_pair(CONFIG/'live'/domain,domain)
        if not result['valid']:
            raise CertError('签发后的有效期检查失败。')
        print('[成功] 正式证书文件已检查。请在面板中绑定路径；尚未配置定时续签或服务重载。')
        return True


def renew_args(domain=None, dry=False):
    args = base_args()+['renew','--non-interactive']
    if domain:
        args += ['--cert-name',domain_name(domain)]
    if dry:
        args += ['--dry-run']
    return args


def cert_renew_test(*, ask=None):
    ask = input if ask is None else ask
    domain = domain_name(ask('本工具管理的证书域名：'))
    if not (CONFIG/'renewal'/(domain+'.conf')).is_file():
        raise CertError('没有本工具管理的续签记录；不会操作原有证书。')
    if ask('执行 CA 测试续签？[YES]：').strip()!='YES':
        print('[取消]')
        return
    with locked():
        certbot_run(renew_args(domain,True))
    print('[成功] 测试续签完成；没有替换生产证书，没有重载服务。')
    return True


def unit_contents():
    command = ' '.join(renew_args())
    service = '[Unit]\nDescription=VPS Manager certificate renewal\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nUMask=0077\nExecStart='+command+'\n'
    timer = '[Unit]\nDescription=VPS Manager certificate renewal timer\n\n[Timer]\nOnCalendar=*-*-* 03,15:00:00\nRandomizedDelaySec=30m\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n'
    return {UNIT+'.service':service,UNIT+'.timer':timer}


def cert_timer(*, ask=None):
    ask = input if ask is None else ask
    root_required()
    records = sorted((CONFIG/'renewal').glob('*.conf'))
    if not records:
        raise CertError('没有本工具管理的证书，不能启用续签任务。')
    print('【续签定时器】每天 03:00、15:00（服务器时区），随机延迟最多 30 分钟。Certbot 仅对到期窗口内证书续签。')
    print('仅管理独立目录下的证书；不会自动重启 x-ui。证书更新后需手动检查服务加载状态。建议先逐个执行 cert-renew-test。')
    if ask('安装并启用独立续签定时器？[YES]：').strip()!='YES':
        print('[取消]')
        return
    with locked():
        if not pathlib.Path(CERTBOT).is_file():
            raise CertError('Certbot 不存在。')
        units = unit_contents()
        for name, value in units.items():
            path = UNITDIR/name
            if os.path.lexists(path) and system_init.read_regular(path)!=value:
                raise CertError('已有不同的同名 systemd 单元，拒绝覆盖。')
        for name,value in units.items():
            system_init.create_exact(UNITDIR/name,value)
        ok(['systemctl','daemon-reload'])
        ok(['systemctl','enable','--now',UNIT+'.timer'])
        if ok(['systemctl','is-active',UNIT+'.timer'])!='active':
            raise CertError('续签定时器未激活。')
    print('[成功] 独立续签定时器 active；不代表 CA 续签已成功。')
    print('检查：systemctl list-timers '+UNIT+'.timer')
    print('日志：journalctl -u '+UNIT+'.service')
    return True
