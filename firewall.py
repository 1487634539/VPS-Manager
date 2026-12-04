"""nftables 运行时试部署；不更改开机配置或其他规则表。"""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

import preflight

TABLE = 'vps_manager_filter'
RUNDIR = pathlib.Path('/run/vps-manager')
STATE = RUNDIR / 'firewall-trial.json'
LOCK = RUNDIR / 'firewall.lock'
BOOT_STATE = pathlib.Path('/etc/vps-manager/firewall-boot.json')
TIMEOUT = 180
TCP = {80, 443, 8443, 2053, 2096}
UDP = {443, 8443}


class FirewallError(Exception):
    """仅使用可公开的错误消息。"""


def run(args, stdin=None, timeout=20):
    try:
        result = subprocess.run(args, input=stdin, text=True, capture_output=True,
                                timeout=timeout, check=False,
                                env={**os.environ, 'LC_ALL': 'C'})
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        raise FirewallError('命令无法执行或超时：' + args[0]) from None


def checked(args, stdin=None):
    rc, out = run(args, stdin)
    if rc:
        raise FirewallError('命令执行失败：' + ' '.join(args[:3]) + f'（退出码 {rc}）')
    return out


def nft_binary():
    # 使用 Debian 系统路径，避免 PATH 中的同名程序。
    p = pathlib.Path('/usr/sbin/nft')
    if not p.is_file():
        raise FirewallError('未安装 nftables；本版本不自动安装或启动 nftables.service。')
    return str(p)


def parse_session(value):
    parts = value.split()
    if len(parts) != 4:
        raise FirewallError('必须通过 SSH 登录；无法识别 SSH_CONNECTION。')
    try:
        ipaddress.ip_address(parts[0])
        ipaddress.ip_address(parts[2])
        if not all(x.isascii() and x.isdecimal() and 1 <= int(x) <= 65535 for x in (parts[1], parts[3])):
            raise ValueError
    except ValueError:
        raise FirewallError('SSH_CONNECTION 格式异常。') from None
    return int(parts[3]), hashlib.sha256(' '.join(parts).encode()).hexdigest()


def parse_listeners(raw):
    ports = set()
    ssh_ports = set()
    for line in raw.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] != 'LISTEN':
            raise FirewallError('无法识别 TCP 监听列表。')
        port = cols[3].rsplit(':', 1)[-1]
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise FirewallError('无法识别 TCP 端口。')
        ports.add(int(port))
        if re.search(r'"sshd(?:-session)?"', line):
            ssh_ports.add(int(port))
    return ports, ssh_ports


def ssh_ports():
    current, digest = parse_session(os.environ.get('SSH_CONNECTION', ''))
    ports, ssh = parse_listeners(checked(['ss', '-H', '-lntp']))
    if current not in ports:
        raise FirewallError('当前 SSH 服务端口未出现在监听列表，拒绝应用。')
    return ssh | {current}, digest


def checked_extra_tcp(value):
    # Only the explicitly reviewed optional HTTPS subscription port. No
    # arbitrary firewall openings, and old manifests keep their exact rules.
    if not isinstance(value,(list,tuple)) or list(value) not in ([],[2443]) or any(type(x) is not int for x in value):
        raise FirewallError('仅允许明确选择的 TCP 2443 订阅中心端口。')
    return set(value)


def checked_panel_peer(value):
    if value=='':
        return ''
    try:
        ip=ipaddress.IPv4Address(value)
        if not isinstance(value,str) or str(ip)!=value or not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError
    except (ValueError,TypeError):
        raise FirewallError('从机管理入口仅接受一个主服务器公网 IPv4。') from None
    return value


def render(ssh,extra_tcp=(),panel_peer=''):
    if not ssh or any(type(p) is not int or not 1 <= p <= 65535 for p in ssh):
        raise FirewallError('SSH 端口不合法或为空。')
    peer=checked_panel_peer(panel_peer)
    if peer and 2053 in ssh:
        raise FirewallError('SSH 使用 2053，不能限制面板入口。')
    ports=TCP | set(ssh) | checked_extra_tcp(extra_tcp)
    if peer:
        ports=ports-{2053}
    allow_peer=f'add rule inet {TABLE} input ip saddr {peer} tcp dport 2053 accept\n' if peer else ''
    tcp = ', '.join(map(str, sorted(ports)))
    udp = ', '.join(map(str, sorted(UDP)))
    # create 在表已存在时失败，整个事务不生效；不删除、刷新其他表。
    return f'''create table inet {TABLE}
add chain inet {TABLE} input {{ type filter hook input priority filter; policy drop; }}
add rule inet {TABLE} input iifname "lo" accept
add rule inet {TABLE} input ct state invalid drop
add rule inet {TABLE} input ct state established,related accept
add rule inet {TABLE} input ip protocol icmp accept
add rule inet {TABLE} input meta l4proto ipv6-icmp accept
add rule inet {TABLE} input udp sport 67 udp dport 68 accept
add rule inet {TABLE} input udp sport 547 udp dport 546 accept
{allow_peer}add rule inet {TABLE} input tcp dport {{ {tcp} }} accept
add rule inet {TABLE} input udp dport {{ {udp} }} accept
add rule inet {TABLE} input counter drop
'''


def parse_tables(raw):
    try:
        obj = json.loads(raw)
        rows = obj['nftables']
        if not isinstance(rows, list):
            raise ValueError
        tables = set()
        for row in rows:
            if 'metainfo' in row:
                continue
            t = row['table']
            tables.add((t['family'], t['name']))
        return tables
    except (ValueError, KeyError, TypeError):
        raise FirewallError('无法解析 nftables 规则表，停止。') from None


def tables():
    return parse_tables(checked([nft_binary(), '-j', 'list', 'tables']))


def rule_digest(raw):
    """Canonical nft JSON; ignore volatile handles and counter values only."""
    try:
        rows=json.loads(raw)['nftables']
        if not isinstance(rows,list) or not rows:
            raise ValueError
        def clean(v):
            if isinstance(v,list):
                return [clean(x) for x in v]
            if isinstance(v,dict):
                return {k:clean(x) for k,x in v.items() if k not in ('handle','index','packets','bytes')}
            return v
        stable=[clean(x) for x in rows if 'metainfo' not in x]
        if not stable:
            raise ValueError
        return hashlib.sha256(json.dumps(stable,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    except (ValueError,KeyError,TypeError):
        raise FirewallError('无法计算规则摘要。') from None


def fingerprint():
    return rule_digest(checked([nft_binary(),'-j','list','table','inet',TABLE]))


def replace_state(state):
    temp=STATE.with_name('firewall-'+state['id']+'.tmp')
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(state,f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp,STATE)
    finally:
        temp.unlink(missing_ok=True)


def allowed_tables(items):
    # 仅允许常见的 Fail2ban 原生 nft 表；其他自定义表需人工审查。
    return all(family in ('inet', 'ip', 'ip6') and name == 'f2b-table'
               for family, name in items)


def safety_check():
    if os.geteuid() != 0:
        raise FirewallError('需要 root。')
    issues = preflight.assess(preflight.collect(), 'master')
    if issues:
        raise FirewallError('全新服务器预检未通过：' + '；'.join(issues))
    for cmd in ('systemd-run', 'systemctl', 'ss'):
        if not shutil.which(cmd):
            raise FirewallError('缺少依赖：' + cmd)
    items = tables()
    if not allowed_tables(items):
        raise FirewallError('检测到已有防火墙表（含本工具表），禁止自动叠加或覆盖。')
    # 禁止已启用的其他常见防火墙管理器；不尝试接管其规则。
    for name in ('ufw', 'firewalld', 'netfilter-persistent'):
        rc, load = run(['systemctl', 'show', '-p', 'LoadState', '--value', name+'.service'])
        if load != 'not-found':
            raise FirewallError('存在或无法排除其他防火墙管理器：' + name)
    # legacy iptables 不在 nft 表列表中；如可检测到有效规则则停止。
    for cmd in ('iptables-legacy-save', 'ip6tables-legacy-save'):
        path = shutil.which(cmd)
        if path:
            raw = checked([path])
            for line in raw.splitlines():
                if line.startswith('-A ') or line.startswith(':') and len(line.split()) > 1 and line.split()[1] not in ('ACCEPT', '-'):
                    raise FirewallError('检测到 legacy iptables 规则，请人工审查。')
    ssh, digest = ssh_ports()
    return items, ssh, digest


@contextlib.contextmanager
def locked():
    if os.geteuid() != 0:
        raise FirewallError('需要 root。')
    RUNDIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = RUNDIR.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise FirewallError('运行目录权限异常。')
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def write_state(obj):
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())


def read_state():
    if not STATE.exists():
        return None
    if STATE.is_symlink():
        raise FirewallError('状态文件异常。')
    try:
        obj = json.loads(STATE.read_text())
        if not re.fullmatch(r'[0-9a-f]{16}', obj['id']) or obj['phase'] not in ('pending', 'kept'):
            raise ValueError
        checked_extra_tcp(obj.get('extra_tcp',[]))
        checked_panel_peer(obj.get('panel_peer',''))
        return obj
    except (ValueError, KeyError, TypeError):
        raise FirewallError('试运行状态文件异常，请人工处理。') from None


def unit(trial):
    return 'vps-manager-fw-' + trial


def remove_own_table():
    if ('inet', TABLE) in tables():
        checked([nft_binary(), 'delete', 'table', 'inet', TABLE])
    if ('inet', TABLE) in tables():
        raise FirewallError('独立表删除后仍存在，请使用云控制台人工检查。')


def rollback(trial=None):
    # 定时任务与保留操作共用锁，避免确认和自动回滚同时执行。
    with locked():
        if trial is None and os.path.lexists(BOOT_STATE):
            raise FirewallError('已存在开机持久化记录，请先运行 firewall-persist-disable。')
        state = read_state()
        if not state:
            print('[跳过] 无试运行状态。')
            return
        if trial is not None and (state['id'] != trial or state['phase'] != 'pending'):
            print('[跳过] 非当前待回滚任务。')
            return
        remove_own_table()
        STATE.unlink()
        print('[成功] 已移除本工具的规则表；未修改其他表。')


def firewall_rollback():
    if input('移除本工具当前运行规则？[输入 YES 确认]：').strip() != 'YES':
        print('[取消]')
        return
    rollback()


def firewall(*, ask=None,extra_tcp=(),panel_peer=''):
    ask = input if ask is None else ask
    extra=checked_extra_tcp(extra_tcp)
    peer=checked_panel_peer(panel_peer)
    print('【防火墙试运行】仅适用通过预检的新服务器，不修改开机规则。')
    if ask('模式 [1 预览/2 试运行]（默认 1）：').strip() != '2':
        print(render({22},sorted(extra),peer))
        print('[预览] SSH 22 仅示例。实际试运行将重新检测 SSH 端口。')
        return
    if os.path.lexists(BOOT_STATE):
        raise FirewallError('已有持久化记录，禁止再次试运行。')
    old_tables, ssh, digest = safety_check()
    if extra:
        ports,_=parse_listeners(checked(['ss','-H','-lntp']))
        if extra & ports:
            raise FirewallError('独立订阅中心端口已占用。')
    rules = render(ssh,sorted(extra),peer)
    print(rules)
    print('【重要】保留当前 SSH 会话，确认可用云控制台；新 SSH 登录成功后才保留规则。')
    print('未确认将在约 180 秒后删除本工具表。仅保护运行时，不写开机规则。')
    if ask('开始试运行？[输入 YES 确认]：').strip() != 'YES':
        print('[取消] 未加载规则。')
        return
    with locked():
        if read_state() or os.path.lexists(BOOT_STATE):
            raise FirewallError('已有试运行、已保留规则或持久化记录，先检查或移除。')
        if safety_check() != (old_tables, ssh, digest):
            raise FirewallError('预检状态变化，重新执行。')
        nft = nft_binary()
        checked([nft, '-c', '-f', '-'], rules)
        trial = secrets.token_hex(8)
        state = {'id': trial, 'phase': 'pending', 'session': digest,
                 'deadline': time.monotonic() + TIMEOUT, 'ssh_ports': sorted(ssh)}
        if extra:
            state['extra_tcp']=sorted(extra)
        if peer:
            state['panel_peer']=peer
        write_state(state)
        service = unit(trial)
        armed = False
        applied = False
        try:
            checked(['systemd-run', '--unit='+service, '--on-active='+str(TIMEOUT)+'s',
                     '--timer-property=AccuracySec=1s', '/usr/bin/python3',
                     str(pathlib.Path(__file__).resolve()), '--rollback', trial])
            if checked(['systemctl', 'is-active', service+'.timer']) != 'active':
                raise FirewallError('回滚定时器未激活。')
            armed = True
            # 若此时出现外部表则停止。若 create 事务失败，不删除非本工具表。
            if tables() != old_tables:
                raise FirewallError('规则表发生变化，停止试运行。')
            # nft 超时/被打断时提交结果可能未知；定时器继续保留。
            checked([nft, '-f', '-'], rules)
            applied = True
            if ('inet', TABLE) not in tables() or not old_tables.issubset(tables()):
                raise FirewallError('规则表回读失败。')
            state['rule_digest'] = fingerprint()
            replace_state(state)
        except BaseException:
            # 未启用定时器时尚未提交任何防火墙变更。
            # 已启动定时器则保留状态，让独立定时任务清理未知提交结果。
            if not armed:
                STATE.unlink(missing_ok=True)
            else:
                print('[警告] 保留回滚定时器；请勿立即重试，必要时使用云控制台。')
            raise
        if applied:
            print('[成功] 已加载独立表；回滚计时中。')
            print('在新的 SSH 连接（禁止复用旧连接）执行 vps-manager firewall-keep。')
            print('不确认则自动移除；可用 vps-manager firewall-rollback 提前移除。')
            return True


def firewall_keep():
    print('【保留运行时规则】必须在新建立的 SSH 会话中执行。')
    _, digest = parse_session(os.environ.get('SSH_CONNECTION', ''))
    if input('确认当前新 SSH 已正常连接并保留规则？[YES]：').strip() != 'YES':
        print('[取消] 回滚定时器继续运行。')
        return
    with locked():
        state = read_state()
        if not state or state['phase'] != 'pending':
            raise FirewallError('没有等待确认的试运行。')
        if digest == state['session']:
            raise FirewallError('检测到原 SSH 连接，请新建独立连接后重试。')
        if time.monotonic() >= state['deadline'] - 10:
            raise FirewallError('已接近回滚时限，不再接受确认。')
        if ('inet', TABLE) not in tables():
            raise FirewallError('未找到试运行表。')
        if checked(['systemctl', 'is-active', unit(state['id'])+'.timer']) != 'active':
            raise FirewallError('回滚定时器状态异常，不能确认。')
        if not state.get('rule_digest') or fingerprint()!=state['rule_digest']:
            raise FirewallError('运行规则摘要缺失或发生变化，不能确认。')
        # 定时任务即使已经排队，也会读到 kept。
        state['phase'] = 'kept'
        replace_state(state)
        rc, _ = run(['systemctl', 'stop', unit(state['id'])+'.timer'])
        if rc:
            print('[提示] 定时器停止失败；已标记保留，定时任务将检查状态后跳过。')
        print('[成功] 已保留运行时规则。未写入开机配置，重启后不会由本工具恢复。')


if __name__ == '__main__':
    # 供 systemd 独立回滚任务使用；非交互入口不会创建规则。
    try:
        if len(sys.argv) != 3 or sys.argv[1] != '--rollback' or not re.fullmatch(r'[0-9a-f]{16}', sys.argv[2]):
            raise FirewallError('无效回滚参数。')
        rollback(sys.argv[2])
    except (FirewallError, OSError) as e:
        print('[失败] 自动回滚失败，请通过控制台检查独立规则表。', file=sys.stderr)
        sys.exit(1)
