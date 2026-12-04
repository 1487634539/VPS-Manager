"""Debian 12/13 初始化：只允许通过全新服务器预检的机器执行。"""
import fcntl
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile

import preflight

PACKAGES = ('curl', 'wget', 'ca-certificates', 'openssl', 'socat', 'iproute2',
            'procps', 'kmod', 'cron')
NTP_ALTERNATIVES = ('chrony', 'ntp', 'ntpsec', 'openntpd')
SWAP = pathlib.Path('/swapfile.vps-manager')
FSTAB = pathlib.Path('/etc/fstab')
BBR_MODULE = pathlib.Path('/etc/modules-load.d/99-vps-manager-bbr.conf')
BBR_SYSCTL = pathlib.Path('/etc/sysctl.d/99-vps-manager-bbr.conf')
BBR_VALUES = {'net.core.default_qdisc': 'fq', 'net.ipv4.tcp_congestion_control': 'bbr'}


class InitError(Exception):
    """不包含敏感数据的用户可读错误。"""


def capture(args):
    try:
        p = subprocess.run(args, text=True, capture_output=True, timeout=20, check=False,
                           env={**os.environ, 'LC_ALL': 'C'})
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        raise InitError('无法执行检查：' + args[0]) from None


def execute(args):
    print('[执行] ' + ' '.join(args), flush=True)
    env = {**os.environ, 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive',
           'NEEDRESTART_MODE': 'l'}
    try:
        result = subprocess.run(args, env=env, check=False)
    except OSError:
        raise InitError('命令无法执行：' + args[0]) from None
    if result.returncode:
        raise InitError(f'{args[0]} 执行失败（退出码 {result.returncode}）。之前成功的步骤可能已生效。')


def installed(package):
    rc, out = capture(['dpkg-query', '-W', '-f=${Status}', package])
    if rc == 0:
        return out == 'install ok installed'
    if rc == 1 and not out:
        return False
    raise InitError('无法确定软件包状态：' + package)


def service_property(name, prop):
    rc, out = capture(['systemctl', 'show', '--property='+prop, '--value', name+'.service'])
    if rc != 0 or not out:
        raise InitError('无法检查服务：' + name)
    return out


def ntp_plan():
    # 已安装的其他 NTP 实现不替换；禁用或失效的也不擅自启用。
    alternatives = [name for name in NTP_ALTERNATIVES if installed(name)]
    for name in ('chrony', 'ntp', 'ntpsec', 'openntpd', 'chronyd', 'ntpd'):
        rc, out = capture(['systemctl', 'show', '--property=LoadState', '--value', name+'.service'])
        if out in ('loaded', 'masked'):
            alternatives.append(name)
        elif out != 'not-found' and (rc != 0 or out not in ('loaded', 'masked')):
            raise InitError('无法排除其他 NTP 服务：' + name)
    if alternatives:
        return 'preserve'
    rc, out = capture(['systemctl', 'show', '--property=LoadState', '--value', 'systemd-timesyncd.service'])
    if out == 'masked':
        raise InitError('systemd-timesyncd 已被屏蔽，请人工检查。')
    if out not in ('loaded', 'not-found'):
        raise InitError('无法确认 systemd-timesyncd 状态。')
    return 'timesyncd'


def check_timezone(zone):
    # 仅使用系统已存在的 IANA 时区文件；禁止绝对路径及路径穿越。
    if not re.fullmatch(r'[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*', zone):
        raise InitError('时区格式不正确。')
    rc, zones = capture(['timedatectl', 'list-timezones'])
    if rc != 0 or zone not in zones.splitlines():
        raise InitError('时区不存在或系统无法列出时区。')
    return zone


def check_swap_size(value):
    if type(value) is not int or not (value == 0 or 128 <= value <= 4096):
        raise InitError('Swap 请填写 0（跳过）或 128～4096 MiB。')
    return value


def existing_swap(active, fstab):
    if active.splitlines()[1:]:
        return 'active'
    for line in fstab.splitlines():
        fields = line.split('#', 1)[0].split()
        if len(fields) >= 3 and fields[2] == 'swap':
            return 'configured'
    return 'none'


def read_regular(path):
    if path.is_symlink() or not path.is_file():
        raise InitError('不是普通文件或存在符号链接，拒绝修改：' + str(path))
    return path.read_text()


def swap_plan(size):
    if not size:
        return 'skip'
    state = existing_swap(pathlib.Path('/proc/swaps').read_text(), read_regular(FSTAB))
    if state != 'none':
        return state
    if os.path.lexists(SWAP):
        raise InitError('目标 Swap 文件已存在但未启用，请人工检查；不会覆盖。')
    rc, fs = capture(['findmnt', '-n', '-o', 'FSTYPE', '-T', '/'])
    if rc != 0 or fs not in ('ext4', 'xfs'):
        raise InitError('自动创建 Swap 仅支持 ext4/xfs；其他文件系统请手动配置。')
    if shutil.disk_usage('/').free < (size + 512) * 1024**2:
        raise InitError('创建 Swap 后至少需保留 512 MiB 根分区空间。')
    return 'create'


def sysctl_conflicts(text):
    conflicts = []
    for line in text.splitlines():
        line = line.split('#', 1)[0].split(';', 1)[0].strip()
        key, sep, value = line.partition('=')
        key = key.strip().lstrip('-').replace('/', '.')
        if sep and key in BBR_VALUES and value.strip() != BBR_VALUES[key]:
            conflicts.append(key)
    return conflicts


def check_bbr_files():
    local = [pathlib.Path('/etc/sysctl.conf')]
    for folder in ('/etc/sysctl.d', '/run/sysctl.d', '/usr/local/lib/sysctl.d'):
        local.extend(pathlib.Path(folder).glob('*.conf'))
    for path in local:
        # Debian may link 99-sysctl.conf to /etc/sysctl.conf.
        if path.is_file() and sysctl_conflicts(path.read_text()):
            raise InitError('检测到已有 BBR/qdisc 冲突配置：' + str(path))
    for path, content in bbr_files():
        if os.path.lexists(path) and read_regular(path) != content:
            raise InitError('已有同名配置不同，拒绝覆盖：' + str(path))


def bbr_files():
    return [(BBR_MODULE, 'tcp_bbr\n'),
            (BBR_SYSCTL, ''.join(k + ' = ' + v + '\n' for k, v in BBR_VALUES.items()))]


def create_exact(path, content, mode=0o644):
    """仅创建新文件，或接受内容一致的既有普通文件。"""
    if os.path.lexists(path):
        if read_regular(path) != content:
            raise InitError('拒绝覆盖不同配置：' + str(path))
        return False
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return True


def plan(zone, size, use_bbr):
    check_timezone(zone)
    check_swap_size(size)
    ntp = ntp_plan()
    packages = list(PACKAGES)
    if ntp == 'timesyncd':
        packages.append('systemd-timesyncd')
    missing = [name for name in packages if not installed(name)]
    swap = swap_plan(size)
    if use_bbr:
        check_bbr_files()
    return {'zone': zone, 'size': size, 'bbr': use_bbr,
            'ntp': ntp, 'missing': missing, 'swap': swap}


def apply_packages(missing):
    if not missing:
        print('[跳过] 基础依赖已经安装。')
        return
    execute(['apt-get', 'update'])
    # 禁止包移除、禁止主动升级已安装目标包。不执行 upgrade/dist-upgrade。
    # APT 仍可能为满足依赖而更新其他包。
    execute(['apt-get', '-y', '--no-remove', '--no-upgrade',
             '--no-install-recommends', '-o', 'Dpkg::Options::=--force-confold',
             'install', *missing])
    if any(not installed(name) for name in missing):
        raise InitError('基础依赖回读失败。')
    print('[成功] 基础依赖已安装。')


def apply_time(zone, ntp):
    rc, current = capture(['timedatectl', 'show', '-p', 'Timezone', '--value'])
    if rc != 0:
        raise InitError('无法读取当前时区。')
    if current != zone:
        execute(['timedatectl', 'set-timezone', zone])
    if capture(['timedatectl', 'show', '-p', 'Timezone', '--value']) != (0, zone):
        raise InitError('时区回读不一致。')
    print('[成功] 时区：' + zone)
    if ntp == 'preserve':
        print('[跳过] 已有其他 NTP 实现，不替换；需人工确认其同步状态。')
        return
    if ntp_plan() != 'timesyncd':
        raise InitError('NTP 环境已改变，停止。')
    execute(['systemctl', 'enable', '--now', 'systemd-timesyncd.service'])
    if capture(['systemctl', 'is-active', 'systemd-timesyncd.service']) != (0, 'active'):
        raise InitError('NTP 服务未正常启动。')
    rc, synchronized = capture(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'])
    if rc == 0 and synchronized == 'yes':
        print('[成功] NTP 服务运行中，时钟已同步。')
    else:
        print('[提示] NTP 服务已启动，尚未确认时钟同步；稍后执行 timedatectl status。')


def apply_bbr():
    check_bbr_files()
    execute(['modprobe', 'tcp_bbr'])
    old = {}
    for key in BBR_VALUES:
        rc, val = capture(['sysctl', '-n', key])
        if rc != 0 or not val:
            raise InitError('无法读取原内核参数：' + key)
        old[key] = val
    created = []
    changed = []
    try:
        for path, content in bbr_files():
            if create_exact(path, content):
                created.append(path)
        for key, val in BBR_VALUES.items():
            if old[key] != val:
                # 即使写命令报错也尝试恢复该参数。
                changed.append(key)
                execute(['sysctl', '-w', key+'='+val])
            if capture(['sysctl', '-n', key]) != (0, val):
                raise InitError('内核参数回读失败：' + key)
    except BaseException:
        print('[警告] BBR 步骤失败，尝试恢复本步骤的修改。')
        for key in reversed(changed):
            try:
                execute(['sysctl', '-w', key+'='+old[key]])
            except (InitError, OSError):
                print('[警告] 参数恢复失败：' + key)
        for path in created:
            try:
                if read_regular(path) == dict(bbr_files())[path]:
                    path.unlink()
            except (OSError, InitError):
                print('[警告] 文件恢复失败：' + str(path))
        raise
    print('[成功] BBR + fq 当前值已回读；已写持久化配置，重启后仍需验收。')


def replace_fstab(expected, new):
    # 仅在当前文件与预期一致时替换；保存原权限及所有者。
    if read_regular(FSTAB) != expected:
        raise InitError('fstab 在操作过程中发生变化，请人工处理。')
    st = FSTAB.stat()
    fd, temp = tempfile.mkstemp(prefix='.vps-manager-fstab-', dir=FSTAB.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            os.fchmod(f.fileno(), stat.S_IMODE(st.st_mode))
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            f.write(new)
            f.flush()
            os.fsync(f.fileno())
        if read_regular(FSTAB) != expected:
            raise InitError('fstab 内容发生变化，拒绝替换。')
        os.replace(temp, FSTAB)
    finally:
        pathlib.Path(temp).unlink(missing_ok=True)


def apply_swap(size):
    state = swap_plan(size)
    if state != 'create':
        print({'skip': '[跳过] 未选择创建 Swap。',
               'active': '[跳过] 已有活动 Swap，保持原样；持久化请人工确认。',
               'configured': '[跳过] fstab 已配置但未启用 Swap，请人工确认。'}[state])
        return
    original = read_regular(FSTAB)
    new = original.rstrip('\n') + '\n' + str(SWAP) + ' none swap sw 0 0\n'
    backupdir = pathlib.Path('/var/backups/vps-manager')
    backupdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, backup = tempfile.mkstemp(prefix='fstab-before-swap-', dir=backupdir)
    with os.fdopen(fd, 'w') as f:
        f.write(original)
        f.flush()
        os.fsync(f.fileno())
    print('[备份] ' + backup)
    fd = os.open(SWAP, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    fstab_written = False
    try:
        # dd 真正分配块，不使用 sparse 文件。
        execute(['dd', 'if=/dev/zero', 'of='+str(SWAP), 'bs=1M',
                 'count='+str(size), 'conv=fsync', 'status=none'])
        execute(['mkswap', str(SWAP)])
        replace_fstab(original, new)
        fstab_written = True
        execute(['swapon', str(SWAP)])
        if not any(line.split()[0] == str(SWAP)
                   for line in pathlib.Path('/proc/swaps').read_text().splitlines()[1:] if line.split()):
            raise InitError('Swap 启用后回读失败。')
    except BaseException:
        # 不自动 swapoff 活动文件，避免内存不足；状态未知也保留。
        try:
            active = any(line.split()[0] == str(SWAP)
                         for line in pathlib.Path('/proc/swaps').read_text().splitlines()[1:] if line.split())
            if active:
                print('[警告] Swap 可能正在使用，保留文件及配置，请人工检查。')
            else:
                if fstab_written:
                    replace_fstab(new, original)
                if str(SWAP) not in read_regular(FSTAB):
                    SWAP.unlink(missing_ok=True)
        except (OSError, InitError):
            print('[警告] Swap 自动清理未完成，请根据备份人工处理。')
        raise
    print(f'[成功] 已启用 {size} MiB Swap，已写入 fstab。未修改其他 Swap 或 swappiness。')


def ensure_fresh(role):
    issues = preflight.assess(preflight.collect(), role)
    if issues:
        print('【初始化阻止原因】')
        for issue in issues:
            print(' - ' + issue)
        raise InitError('预检未通过，未开始初始化。')


def system_init(*, ask=None):
    ask = input if ask is None else ask
    print('【系统初始化】仅适用于无已有代理服务的 Debian 12/13。')
    role = {'1': 'master', '2': 'node', '3': 'existing'}.get(
        ask('角色 [1 新主/2 新从/3 已有服务器]（默认 3）：').strip() or '3')
    if role is None:
        raise InitError('无效角色。')
    if role == 'existing':
        preflight.preflight_report(preflight.collect(), role)
        print('[跳过] 已有服务器只允许预检，本模块不修改已有服务器。')
        return
    ensure_fresh(role)
    zone = ask('系统时区（默认 Asia/Shanghai）：').strip() or 'Asia/Shanghai'
    size = check_swap_size(int(ask('Swap 大小 MiB（默认 512，0 跳过）：').strip() or '512'))
    bbr = ask('配置 BBR + fq？[Y/n]：').strip().lower()
    if bbr not in ('', 'y', 'n'):
        raise InitError('请输入 Y 或 n。')
    p = plan(zone, size, bbr != 'n')
    print('【执行计划】')
    print('角色：' + role + '；时区：' + p['zone'])
    print('待安装依赖：' + ('、'.join(p['missing']) or '无'))
    print('时间同步：' + ('保留现有 NTP' if p['ntp']=='preserve' else 'systemd-timesyncd'))
    print('BBR + fq：' + ('配置' if p['bbr'] else '跳过'))
    print('Swap：' + {'create': f'创建 {size} MiB', 'skip': '跳过',
                       'active': '保留现有活动 Swap', 'configured': '保留现有 fstab 配置'}[p['swap']])
    print('不修改 SSH、防火墙、DNS 或代理配置；不进行全量系统升级。APT 可能更新所需依赖并启动包自带服务。')
    if ask('执行初始化？[输入 YES 确认；其他取消]：').strip() != 'YES':
        print('[取消] 未执行初始化。')
        return
    if os.geteuid() != 0:
        raise InitError('请使用 root。')
    with open('/run/lock/vps-manager-init.lock', 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InitError('另一个初始化任务正在运行。') from None
        ensure_fresh(role)
        if plan(zone, size, p['bbr']) != p:
            raise InitError('执行计划已发生变化，请重新运行并确认。')
        try:
            apply_packages(p['missing'])
            apply_time(zone, p['ntp'])
            if p['bbr']:
                apply_bbr()
            apply_swap(size)
        except BaseException:
            print('[中止] 初始化未完整结束；已成功的 APT、时区等步骤不会整体回滚。修复后可重跑预检。')
            raise
    print('[完成] 初始化操作结束。请查看上述跳过、警告和待验证项；未安装 3X-UI。')
    return True
