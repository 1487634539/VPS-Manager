"""Read-only upgrade routing and guarded migration of the operations timer."""
import contextlib
import os
import pathlib

import bootstrap_client as boot
import certificate as cert
import cluster_transition as transition
import managed_fleet as fleet
import managed_panel as managed
import ops_backup as backup
import ops_manager as ops
import ops_monitor as monitor
import ops_services as services
import ops_update as update

TARGET='1.0.0'
PREVIOUS='0.9.0'
STATE=ops.ROOT/'timer-migration-1.0.0.json'
require=monitor.require

def next_action(current,pinned,timer_version,managed_master):
    if current==TARGET:
        require(pinned<={TARGET} and timer_version in (None,TARGET),'CLI 已更新但仍有旧服务，禁止自动处理。')
        return 'ready'
    require(current==PREVIOUS,'仅支持从 0.9.0 升级至 1.0.0；较早版本先升级至 0.9.0。')
    require(timer_version in (None,PREVIOUS,TARGET),'定时器来源版本异常。')
    if timer_version==PREVIOUS:
        return 'timer'
    if pinned-{TARGET}:
        return 'master' if managed_master else 'local'
    return 'switch'

def inspect():
    cert.root_required()
    update.migration_guard()
    current=update.current_release().name
    require(not os.path.lexists(update.STATE) or boot.private_json(update.STATE).get('phase') in ('verified','rolled-back'),
            '上次 CLI 切换未确认，请先核验或受控回滚。')
    if current==TARGET:
        update.read_release(update.RELEASES/TARGET)
    pinned=update.pinned_versions()
    timer=None
    if os.path.lexists(ops.STATE):
        s=ops.load()
        ops.check_units(s)
        timer=pathlib.Path(s['script']).parent.name
    action=next_action(current,pinned,timer,transition.present())
    if action!='ready':
        path=update.RELEASES/TARGET
        require(path.is_dir(),'尚未暂存 1.0.0；先执行经核验的安装包暂存。')
        update.read_release(path)
        require(ops.SCRIPT.parent.name==TARGET,'请使用已暂存新版目录中的 manager.py upgrade-next。')
    return {'current':current,'target':TARGET,'action':action,'timer_version':timer,'fixed_versions':sorted(pinned)}

def status():
    s=inspect()
    print('当前版本：'+s['current']+'；目标版本：'+s['target'])
    print('固定业务服务版本：'+(', '.join(s['fixed_versions']) or '无'))
    print('运维定时器版本：'+str(s['timer_version'] or '未配置'))
    print('下一步：'+{'timer':'运维定时器迁移','master':'受管主机业务服务迁移','local':'单机/从机业务服务迁移',
                         'switch':'显式激活新版 CLI','ready':'已完成版本切换'}[s['action']])
    return True

def timer_plan():
    update.migration_guard(exclude=STATE)
    require(update.current_release().name==PREVIOUS and ops.SCRIPT.parent.name==TARGET,'运维定时器仅支持相邻版本迁移。')
    update.read_release(update.RELEASES/TARGET)
    require(os.path.lexists(ops.STATE),'没有运维任务配置。')
    old=ops.load()
    require(old['script']==str(update.RELEASES/PREVIOUS/'ops_manager.py'),'旧运维任务路径不匹配。')
    ops.check_units(old)
    service=ops.NAME+'.service';timer=ops.NAME+'.timer'
    require(services.active(service) in ('inactive','failed'),'运维任务正在运行。')
    services.expected(timer,old['enabled'])
    for k,v in ops.units(old['script']).items():
        require(cert.ok(['systemctl','show','-p','FragmentPath','--value',k])==str(ops.UNITDIR/k)
                and not cert.ok(['systemctl','show','-p','DropInPaths','--value',k]),'运维单元实际来源异常。')
    new=ops.policy(dict(old,script=str(ops.SCRIPT)))
    return {'schema':1,'old':old,'new':new,'old_units':ops.units(old['script']),'new_units':ops.units(new['script'])}

def execute_timer(review):
    require(timer_plan()==review and not os.path.lexists(STATE),'确认期间定时器配置变化。')
    record=dict(review,phase='pending')
    boot.save_to(STATE,record,initial=True)
    timer=ops.NAME+'.timer';service=ops.NAME+'.service'
    try:
        boot.save_to(ops.STATE,dict(review['old'],enabled=False))
        cert.ok(['systemctl','disable','--now',timer])
        require(services.active(service) in ('inactive','failed'),'运维任务仍在运行。')
        for name,old in review['old_units'].items():
            new=review['new_units'][name]
            if old!=new:
                managed.replace_unit(ops.UNITDIR/name,old,new)
        cert.ok(['systemd-analyze','verify',*(str(ops.UNITDIR/name) for name in review['new_units'])])
        cert.ok(['systemctl','daemon-reload'])
        ops.check_units(review['new'])
        boot.save_to(ops.STATE,review['new'])
        if review['new']['enabled']:
            cert.ok(['systemctl','enable','--now',timer])
        services.expected(timer,review['new']['enabled'])
        record['phase']='verified';boot.save_to(STATE,record)
    except BaseException:
        record['phase']='failed'
        with contextlib.suppress(Exception): boot.save_to(STATE,record)
        with contextlib.suppress(Exception): boot.save_to(ops.STATE,dict(review['new'],enabled=False))
        with contextlib.suppress(Exception): cert.ok(['systemctl','disable','--now',timer])
        print('[中止] 保留原配置和单元记录；禁止自动重试。')
        raise

def migrate_timer():
    with ops.locked():
        require(not os.path.lexists(STATE),'已有定时器迁移记录，禁止覆盖。')
        review=timer_plan()
        print('只迁移运维定时器固定版本，保留阈值、最后备份日期、保留份数和启停状态。')
        if input('确认迁移？[YES]：').strip()!='YES': return False
        execute_timer(review)
        print('[成功] 运维定时器迁移完成。')
        return True

def run():
    # One entry drives all necessary stages. Each subsystem retains explicit
    # confirmation, fresh readback and independent locks. No repeat writes.
    seen=set()
    for _ in range(4):
        s=inspect()
        action=s['action']
        if action=='ready':
            print('[通过] 版本与固定业务服务路径已一致。')
            return True
        require(action not in seen,'升级阶段没有推进；禁止自动重试。')
        seen.add(action)
        result={'timer':migrate_timer,'master':fleet.upgrade,'local':services.migrate,
                'switch':lambda:update.switch(target=TARGET)}[action]()
        if result is not True:
            return False
    raise monitor.OpsError('升级阶段未完成；保留状态，不自动重试。')
