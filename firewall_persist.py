"""仅将经过 SSH 确认且未变化的独立 nft 表保存为开机任务。"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import sys

import firewall as fw
import preflight
import system_init

STATE=fw.BOOT_STATE
UNIT=pathlib.Path('/etc/systemd/system/vps-manager-firewall.service')
NAME=UNIT.name
SCRIPT=pathlib.Path(__file__).resolve()
SSH_FILES=(pathlib.Path('/etc/ssh/sshd_config'),pathlib.Path('/etc/default/ssh'))
SSH_DIRS=(pathlib.Path('/etc/ssh/sshd_config.d'),
          pathlib.Path('/etc/systemd/system/ssh.service.d'),
          pathlib.Path('/etc/systemd/system/sshd.service.d'),
          pathlib.Path('/etc/systemd/system/ssh.socket.d'))


def unit_text(script):
    if not re.fullmatch(r'/opt/vps-manager/releases/[0-9]+\.[0-9]+\.[0-9]+/firewall_persist\.py',str(script)):
        raise fw.FirewallError('必须使用已安装的固定版本程序路径。')
    return ('[Unit]\nDescription=VPS Manager isolated firewall\nDefaultDependencies=no\n'
            'Wants=network-pre.target\nAfter=local-fs.target systemd-modules-load.service\n'
            'Before=network-pre.target fail2ban.service x-ui.service shutdown.target\n'
            'Conflicts=shutdown.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'UMask=0077\nExecStart=/usr/bin/python3 '+str(script)+' --boot\n'
            '\n[Install]\nWantedBy=multi-user.target\n')


def system_unit_idle(name):
    rc,load=fw.run(['systemctl','show','-p','LoadState','--value',name])
    if load=='not-found':
        return
    if rc or load not in ('loaded','masked'):
        raise fw.FirewallError('无法确认服务状态：'+name)
    _,enabled=fw.run(['systemctl','is-enabled',name])
    _,active=fw.run(['systemctl','is-active',name])
    if enabled not in ('disabled','masked') or active!='inactive':
        raise fw.FirewallError('存在启用或非 inactive 的冲突服务：'+name)


def conflicts():
    for n in ('nftables.service','ufw.service','firewalld.service',
              'netfilter-persistent.service','ssh.socket'):
        system_unit_idle(n)
    for n in ('iptables-legacy-save','ip6tables-legacy-save'):
        import shutil
        path=shutil.which(n)
        if path:
            for line in fw.checked([path]).splitlines():
                if line.startswith('-A ') or (line.startswith(':') and len(line.split())>1 and line.split()[1] not in ('ACCEPT','-')):
                    raise fw.FirewallError('发现 legacy iptables 规则。')


def ssh_config_digest():
    # 常见 Debian SSH 配置与 drop-in 的保守变更检查；非任意 Include 的完整解析。
    paths=list(SSH_FILES)
    for folder in SSH_DIRS:
        if folder.is_symlink():
            raise fw.FirewallError('SSH 配置目录为符号链接，请人工处理。')
        if folder.exists():
            if not folder.is_dir():
                raise fw.FirewallError('SSH 配置目录异常。')
            paths.extend(sorted(folder.glob('*.conf')))
    h=hashlib.sha256()
    for path in sorted(set(paths)):
        h.update(str(path).encode()+b'\0')
        if not os.path.lexists(path):
            h.update(b'absent\0')
            continue
        if path.is_symlink() or not path.is_file():
            raise fw.FirewallError('SSH 配置不是普通文件，请人工处理。')
        h.update(hashlib.sha256(path.read_bytes()).digest())
    return h.hexdigest()


def configured_ports():
    raw=fw.checked(['/usr/sbin/sshd','-T'])
    ports=set()
    for line in raw.splitlines():
        if line.startswith('port '):
            val=line.split()[1]
            if not val.isdecimal() or not 1<=int(val)<=65535:
                raise fw.FirewallError('sshd 配置端口无法解析。')
            ports.add(int(val))
    if not ports:
        raise fw.FirewallError('无法确认 sshd 配置端口。')
    return ports


def validate_manifest(value):
    try:
        if not isinstance(value,dict) or value['schema'] not in (1,2):
            raise ValueError
        ports=value['ssh_ports']
        if not isinstance(ports,list) or not ports or sorted(set(ports))!=ports:
            raise ValueError
        expected={'schema','ssh_ports','rule_digest','ssh_digest','script'}
        if value['schema']==2:
            if 'extra_tcp' in value:
                expected.add('extra_tcp')
                if value['extra_tcp']!=[2443]:
                    raise ValueError
            if 'panel_peer' in value:
                expected.add('panel_peer')
                if not fw.checked_panel_peer(value['panel_peer']):
                    raise ValueError
            if not ({'extra_tcp','panel_peer'} & set(value)):
                raise ValueError
        if set(value)!=expected:
            raise ValueError
        fw.render(set(ports),value.get('extra_tcp',[]),value.get('panel_peer',''))
        for key in ('rule_digest','ssh_digest'):
            if not re.fullmatch(r'[0-9a-f]{64}',value[key]):
                raise ValueError
        unit_text(value['script'])
        return value
    except (ValueError,KeyError,TypeError):
        raise fw.FirewallError('开机防火墙记录格式异常。') from None


def read_manifest():
    st=STATE.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o077:
        raise fw.FirewallError('开机记录权限异常。')
    return validate_manifest(json.loads(STATE.read_text()))


def candidate():
    # 必须在安装其他代理软件之前完成，避免覆盖生产环境。
    issues=preflight.assess(preflight.collect(),'master')
    if issues:
        raise fw.FirewallError('仅允许全新服务器：'+'；'.join(issues))
    if os.path.lexists(STATE) or os.path.lexists(UNIT):
        raise fw.FirewallError('已有持久化文件，请先检查或撤销。')
    state=fw.read_state()
    if not state or state.get('phase')!='kept' or not state.get('rule_digest') or not state.get('ssh_ports'):
        raise fw.FirewallError('需先用当前版本完成 firewall 试运行和新 SSH 会话确认。')
    if fw.fingerprint()!=state['rule_digest']:
        raise fw.FirewallError('运行规则已改变，拒绝持久化。')
    items=fw.tables()
    if ('inet',fw.TABLE) not in items or not fw.allowed_tables(items-{('inet',fw.TABLE)}):
        raise fw.FirewallError('已有其他规则表。')
    conflicts()
    ports=set(state['ssh_ports'])
    current,_=fw.ssh_ports()
    if not current<=ports or not configured_ports()<=ports:
        raise fw.FirewallError('当前或配置的 SSH 端口未被试运行规则覆盖。')
    extra=fw.checked_extra_tcp(state.get('extra_tcp',[]))
    peer=fw.checked_panel_peer(state.get('panel_peer',''))
    plan={'schema':2 if extra or peer else 1,'ssh_ports':sorted(ports),'rule_digest':state['rule_digest'],
          'ssh_digest':ssh_config_digest(),'script':str(SCRIPT)}
    if extra:
        plan['extra_tcp']=sorted(extra)
    if peer:
        plan['panel_peer']=peer
    return validate_manifest(plan)


def persist_enable(*, ask=None):
    ask = input if ask is None else ask
    print('【防火墙开机持久化】仅新服务器；需要可用云控制台。')
    with fw.locked():
        plan=candidate()
    print('SSH 端口：'+','.join(map(str,plan['ssh_ports'])))
    print('只保存独立开机服务，不重新加载现有规则，不自动重启 VPS。')
    print('重启前务必确认控制台可用；本版不提供重启后的限时自动回滚。')
    if ask('确认保存并启用开机任务？[YES]：').strip()!='YES':
        print('[取消] 未启用。')
        return
    with fw.locked():
        if candidate()!=plan:
            raise fw.FirewallError('环境发生变化。')
        # 任一步失败保留记录，允许使用明确的撤销命令。不要自动重试。
        system_init.create_exact(STATE,json.dumps(plan,indent=2)+'\n',0o600)
        system_init.create_exact(UNIT,unit_text(plan['script']),0o644)
        fw.checked(['systemd-analyze','verify',str(UNIT)])
        fw.checked(['systemctl','daemon-reload'])
        # 不使用 --now：规则已经经过 SSH 确认并在运行。
        fw.checked(['systemctl','enable',NAME])
        if fw.checked(['systemctl','is-enabled',NAME])!='enabled':
            raise fw.FirewallError('开机启用回读失败。')
    print('[成功] 开机任务已启用，运行规则未重载。重启验收尚未完成。')
    return True


def boot_apply():
    # 开机执行只使用固定记录和生成的规则，不接管现有表。
    with fw.locked():
        plan=read_manifest()
        if str(SCRIPT)!=plan['script']:
            raise fw.FirewallError('开机程序版本与记录不一致。')
        if ssh_config_digest()!=plan['ssh_digest']:
            raise fw.FirewallError('SSH 配置已变更，跳过加载，请管理员检查。')
        conflicts()
        items=fw.tables()
        if not fw.allowed_tables(items) or fw.read_state():
            raise fw.FirewallError('已存在其他规则或试运行状态，不覆盖。')
        rules=fw.render(set(plan['ssh_ports']),plan.get('extra_tcp',[]),plan.get('panel_peer',''))
        nft=fw.nft_binary()
        fw.checked([nft,'-c','-f','-'],rules)
        if fw.tables()!=items:
            raise fw.FirewallError('加载前规则表已变化。')
        try:
            fw.checked([nft,'-f','-'],rules)
            if fw.fingerprint()!=plan['rule_digest'] or not items<=fw.tables():
                raise fw.FirewallError('开机规则回读不同。')
            state={'id':secrets.token_hex(8),'phase':'kept',
                   'ssh_ports':plan['ssh_ports'],'rule_digest':plan['rule_digest'],'origin':'boot'}
            if plan.get('extra_tcp'):
                state['extra_tcp']=plan['extra_tcp']
            if plan.get('panel_peer'):
                state['panel_peer']=plan['panel_peer']
            fw.write_state(state)
        except BaseException:
            # 本次加载前已确认不存在同名表；仅回收本工具表，保留其他规则。
            try:
                fw.remove_own_table()
            except (fw.FirewallError,OSError):
                print('[警告] 开机规则清理失败，使用云控制台处理。')
            raise
    print('[成功] 独立开机防火墙规则已回读。')


def persist_status():
    with fw.locked():
        if not os.path.lexists(STATE):
            print('[提示] 无本工具开机持久化记录。')
            return
        plan=read_manifest()
        _,enabled=fw.run(['systemctl','is-enabled',NAME])
        _,active=fw.run(['systemctl','is-active',NAME])
        print('开机状态：'+enabled+'；服务状态：'+active)
        print('SSH 配置：'+('未变化' if ssh_config_digest()==plan['ssh_digest'] else '已变化，请检查'))
        if ('inet',fw.TABLE) in fw.tables():
            print('运行规则：'+('与保存摘要一致' if fw.fingerprint()==plan['rule_digest'] else '与保存摘要不同'))
        else:
            print('[警告] 当前没有独立防火墙表。')
        state=fw.read_state()
        print('本次启动是否由开机任务记录：'+('是' if state and state.get('origin')=='boot' else '未确认'))
        print('请从新 SSH 会话检查连接；服务 active 不等于公网连通。')


def persist_disable():
    print('仅取消本工具开机任务，保留当前内核规则；如需移除规则，再运行 firewall-rollback。')
    if input('确认取消开机任务？[YES]：').strip()!='YES':
        print('[取消]')
        return
    with fw.locked():
        plan=read_manifest()
        if os.path.lexists(UNIT):
            if system_init.read_regular(UNIT)!=unit_text(plan['script']):
                raise fw.FirewallError('开机服务文件已改变，拒绝删除。')
            fw.checked(['systemctl','disable','--now',NAME])
            _,enabled=fw.run(['systemctl','is-enabled',NAME])
            _,active=fw.run(['systemctl','is-active',NAME])
            if enabled!='disabled' or active!='inactive':
                raise fw.FirewallError('开机任务取消状态异常。')
            UNIT.unlink()
        else:
            # 部分安装失败时无单元文件；不能忽略可能来自其他路径的同名服务。
            _,load=fw.run(['systemctl','show','-p','LoadState','--value',NAME])
            if load!='not-found':
                raise fw.FirewallError('单元仍存在，请人工检查。')
        fw.checked(['systemctl','daemon-reload'])
        STATE.unlink()
    print('[成功] 本工具开机任务已取消，未删除运行规则。')


if __name__=='__main__':
    try:
        if sys.argv[1:]!=['--boot']:
            raise fw.FirewallError('无效开机参数。')
        boot_apply()
    except (fw.FirewallError,system_init.InitError,OSError,ValueError) as e:
        print('[失败] 开机防火墙加载失败；检查 journal 与云控制台。',file=sys.stderr)
        sys.exit(1)
