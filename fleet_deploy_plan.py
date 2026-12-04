"""Import a reviewed one-master/up-to-seven-worker deployment document.

No credentials, remote SSH, arbitrary commands or automatic production
takeover. Only one exact locally bound plan is saved and executed.
"""
import os
import pathlib
import stat

import bootstrap_client as boot
import certificate as cert
import deploy_wizard as wizard
import public_entry as public
import system_init as init

require=wizard.require
MAX_FILE=256*1024

def validate(data):
    require(isinstance(data,dict) and set(data)=={'schema','plans'} and type(data['schema']) is int and data['schema']==1,
            '批量部署文件格式异常。')
    plans=data['plans']
    require(isinstance(plans,list) and 1<=len(plans)<=8,'部署计划最多八台。')
    for p in plans:
        wizard.validate(p)
        require('options' in p,'批量计划必须使用新版部署选项。')
    masters=[p for p in plans if p['role']=='master']
    require(len(masters)==1 and plans[0]['role']=='master','必须有且仅有一台主机且排在首位。')
    master=masters[0]
    require(len({p['ip'] for p in plans})==len(plans),'公网 IP 重复。')
    require(len({p['prefix'] for p in plans})==len(plans),'节点名称前缀重复。')
    domains=[v for p in plans for v in p['domains'].values()]
    require(len(domains)==len(set(domains)),'存在重复部署域名。')
    require(all(p['target'] not in domains for p in plans),'REALITY 目标不能是同一批部署域名。')
    require(all(p['zone']==master['zone'] for p in plans),'批量部署只支持同一 DNS 区域。')
    for p in plans[1:]:
        peer=wizard.worker_peer(p)
        if peer:
            require(peer==master['ip'],'从机允许的管理来源不是计划中的主机。')
        if p['options']['mode']=='auto':
            require(master['xui_mode']=='auto' and master['options']['center'] and peer==master['ip']
                    and p['options'].get('worker_reload') is True,
                    '全自动从机需要明确受管主机、在线中心及证书重载。')
    return plans

def load(path):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o077 and s.st_size<=MAX_FILE,
            '部署文件必须为 root 私有普通文件（0600，最大256KiB）。')
    data=boot.private_json(path)
    return validate(data)

def select_local(plans,ip):
    require(public.public_ip(ip)==ip,'公网 IPv4 不合法。')
    matches=[p for p in plans if p['ip']==ip]
    require(len(matches)==1,'批量文件中没有唯一匹配本机的计划。')
    public.interface_check(ip)
    return matches[0]

def review():
    cert.root_required()
    raw=input('root 私有批量 JSON 文件的绝对路径：').strip()
    path=pathlib.Path(raw)
    require(path.is_absolute() and len(raw)<=4096,'需要绝对文件路径。')
    plans=load(path)
    for p in plans:
        print(p['role']+' / '+p['options']['region']+' / '+p['ip']+' / '+p['options']['mode']+' / '+str(len(wizard.steps(p)))+' 步')
    print('[通过] 批量计划结构及服务器间约束；未核验真实接口、DNS、证书或远端服务，未保存本机计划。')
    return True


def import_and_run(run):
    cert.root_required()
    with wizard.lock():
        require(not os.path.lexists(wizard.STATE),'已有本机部署计划；使用继续部署，不允许覆盖。')
        raw=input('root 私有批量 JSON 文件的绝对路径：').strip()
        path=pathlib.Path(raw)
        require(path.is_absolute() and len(raw)<=4096,'需要绝对文件路径。')
        plans=load(path)
        print('已校验 '+str(len(plans))+' 台服务器计划，未执行远端操作。')
        ip=input('本机计划公网 IPv4：').strip()
        p=select_local(plans,ip)
        init.ensure_fresh(p['role'])
        init.plan(p['timezone'],p['swap'],p['bbr'])
        wizard.show_plan(p)
        if input('确认仅导入本机部署计划？[YES]：').strip()!='YES':
            return False
        require(load(path)==plans and select_local(plans,ip)==p,'确认期间计划或接口变化。')
        init.ensure_fresh(p['role'])
        wizard.save(wizard.new_state(p),initial=True)
    print('[成功] 已按本机身份保存计划；继续走现有部署安全检查点。')
    return run()
