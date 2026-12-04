"""只读部署预检：不安装软件、不写配置、不启动或停止服务。"""
import os
import pathlib
import shutil
import subprocess

PORTS = {('tcp', 80), ('tcp', 443), ('udp', 443), ('tcp', 8443),
         ('udp', 8443), ('tcp', 2053), ('tcp', 2096)}
SERVICES = ('x-ui', 'sing-box', 'h-ui', 'hysteria', 'xray', 'v2ray', 'nginx', 'caddy', 'traefik', 'docker')
PATHS = ('/etc/x-ui/x-ui.db', '/usr/local/x-ui', '/etc/sing-box', '/etc/hysteria', '/usr/local/h-ui', '/etc/xray', '/usr/local/etc/xray')


def command(args):
    """返回 (成功, stdout)，绝不输出原始命令异常或日志。"""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10, check=False)
        return p.returncode == 0, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False, ''


def read_os(path='/etc/os-release'):
    result = {}
    for line in pathlib.Path(path).read_text().splitlines():
        key, sep, val = line.partition('=')
        if sep and key in ('ID', 'VERSION_ID'):
            result[key] = val.strip().strip('"\'')
    return result


def parse_ports(raw):
    found = set()
    for line in raw.splitlines():
        cols = line.split()
        if not cols:
            continue
        if len(cols) < 6 or cols[0] not in ('tcp', 'udp'):
            raise ValueError('无法识别 ss 输出')
        port = cols[4].rsplit(':', 1)[-1]
        if not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError('无法识别监听端口')
        found.add((cols[0], int(port)))
    return found


def collect():
    osinfo = read_os()
    ok, raw = command(['ss', '-H', '-lntu'])
    try:
        ports = parse_ports(raw) if ok else None
    except ValueError:
        ports = None
    services = {}
    for name in SERVICES:
        good, state = command(['systemctl', 'show', '--property=LoadState', '--value', name + '.service'])
        state = state.strip()
        services[name] = state if (state == 'not-found' or good and state in ('loaded', 'masked')) else 'unknown'
    return {'os': osinfo, 'root': os.geteuid() == 0, 'ports': ports,
            'services': services, 'paths': [p for p in PATHS if os.path.lexists(p)],
            'systemd': pathlib.Path('/run/systemd/system').is_dir(),
            'free_bytes': shutil.disk_usage('/').free}


def assess(data, role):
    if role not in ('master', 'node', 'existing'):
        raise ValueError('无效服务器角色')
    issues = []
    if data['os'].get('ID') != 'debian' or data['os'].get('VERSION_ID') not in ('12', '13'):
        issues.append('仅 Debian 12/13 纳入首期适配范围。')
    if not data['root']:
        issues.append('后续部署需要 root。')
    if not data['systemd']:
        issues.append('未检测到运行中的 systemd 环境。')
    if data['free_bytes'] < 512 * 1024**2:
        issues.append('根分区剩余空间不足 512 MiB，需先评估磁盘。')
    if data['ports'] is None:
        issues.append('无法确认端口占用，不能自动部署。')
    occupied = sorted(PORTS & (data['ports'] or set()))
    installed = sorted(k for k, v in data['services'].items() if v in ('loaded', 'masked'))
    unknown = sorted(k for k, v in data['services'].items() if v == 'unknown')
    if unknown:
        issues.append('服务状态无法确认：' + '、'.join(unknown))
    if occupied:
        issues.append('标准部署端口已占用：' + '、'.join(f'{p.upper()} {n}' for p, n in occupied))
    if installed or data['paths']:
        issues.append('检测到已有服务或配置，必须采用接入/迁移方案，禁止覆盖。')
    if role == 'existing':
        issues.append('已有服务器模式仅允许检查及规划，不执行全新部署。')
    return issues


def preflight():
    print('【只读部署预检】不修改服务器。')
    choice = input('角色 [1 新主服务器/2 新从服务器/3 已有服务器]（默认 3）：').strip() or '3'
    role = {'1': 'master', '2': 'node', '3': 'existing'}.get(choice)
    if role is None:
        raise ValueError('无效角色')
    preflight_report(collect(), role)


def preflight_report(data, role):
    issues = assess(data, role)
    print('系统：', data['os'].get('ID', '未知'), data['os'].get('VERSION_ID', '未知'))
    print('根分区可用空间：%.1f MiB' % (data['free_bytes'] / 1024**2))
    print('已存在服务：', '、'.join(k for k, v in data['services'].items() if v in ('loaded', 'masked')) or '未发现')
    print('已存在配置：', '、'.join(data['paths']) or '未发现')
    if issues:
        print('【需人工处理】')
        for issue in issues:
            print(' - ' + issue)
    else:
        print('[通过] 当前只读预检未发现上述冲突。并不代表已完成部署或所有环境均兼容。')
    print('【下一阶段】备份 → 系统初始化 → DNS → 防火墙 → 证书 → 3X-UI → 入站及订阅。')
    print('[完成] 本次仅生成预检报告，未执行任何部署或迁移。')
