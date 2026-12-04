"""Local, private registry of verified panel addresses, not node registration."""
import contextlib
import fcntl
import getpass
import hashlib
import os
import pathlib
import re
import sys

import bootstrap_client as boot
import certificate
import existing_inventory as inv

STATE=pathlib.Path('/etc/vps-manager/servers.json')
MAX=8
LABEL=r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}'
REGION=r'[A-Z]{2}(?:-[A-Z0-9]{1,8})?'


class RegistryError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise RegistryError(message)


def validate(items):
    require(isinstance(items,list) and len(items)<=MAX,'服务器登记册格式或数量异常。')
    labels=set()
    ids=set()
    for x in items:
        require(isinstance(x,dict) and set(x)=={'label','region','url','loopback','guid'},'服务器登记字段异常。')
        require(isinstance(x['label'],str) and re.fullmatch(LABEL,x['label']) is not None,'服务器标识格式错误。')
        require(isinstance(x['region'],str) and re.fullmatch(REGION,x['region']) is not None,'地区代码格式错误。')
        require(type(x['loopback']) is bool and isinstance(x['url'],str),'连接参数异常。')
        host,port,path=inv.endpoint(x['url'])
        require(isinstance(x['guid'],str) and re.fullmatch(r'[0-9a-f]{64}',x['guid']) is not None,'服务器实例摘要异常。')
        require(x['label'] not in labels and x['guid'] not in ids,'服务器名称或实例重复。')
        labels.add(x['label'])
        ids.add(x['guid'])
    return items


def load():
    if not os.path.lexists(STATE):
        return []
    certificate.root_required()
    certificate.private_dir(STATE.parent)
    data=boot.private_json(STATE)
    require(set(data)=={'schema','servers'} and data['schema']==1,'登记册版本不兼容。')
    return validate(data['servers'])


@contextlib.contextmanager
def lock():
    certificate.root_required()
    certificate.private_dir(STATE.parent)
    fd=os.open(STATE.parent/'servers.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise RegistryError('另一个登记操作正在运行。') from None
        yield


def replace(before,after):
    validate(after)
    with lock():
        require(load()==before,'登记册已改变，请重新操作。')
        boot.save_to(STATE,{'schema':1,'servers':after},initial=not os.path.lexists(STATE))


def identity(api):
    status=api.get('server/status')
    inv.version(status)
    return hashlib.sha256(inv.identifier(status.get('panelGuid')).encode()).hexdigest()


def entry(api,label,region):
    require(re.fullmatch(LABEL,label) is not None and re.fullmatch(REGION,region) is not None,'服务器标识或地区代码无效。')
    item={'label':label,'region':region,'url':'https://'+api.host+':'+str(api.port)+api.path,
          'loopback':api.dial_host=='127.0.0.1','guid':identity(api)}
    validate([item])
    return item


def display(items):
    if not items:
        print('尚无已登记服务器。')
    for i,x in enumerate(items,1):
        print(str(i)+'. '+x['label']+' ['+x['region']+']'+(' SSH 转发' if x['loopback'] else ' HTTPS'))


def select(items,prompt):
    display(items)
    v=input(prompt).strip()
    if v=='0':
        return None
    require(v in {str(i) for i in range(1,len(items)+1)},'服务器选择无效。')
    return items[int(v)-1]


def connect(item):
    validate([item])
    require(sys.stdin.isatty(),'请从交互终端输入 Token。')
    host,port,_=inv.endpoint(item['url'])
    print('目标：'+item['label']+'；TLS 域名 '+host+':'+str(port)+('（连接本机 SSH 转发）' if item['loopback'] else '（HTTPS 直连）'))
    # Token is never written to the registry; server identity is checked on each session.
    token=getpass.getpass('该面板 API Token（不回显、不保存）：').strip()
    api=inv.ReadAPI(item['url'],token,loopback=item['loopback'])
    require(identity(api)==item['guid'],'面板实例与登记记录不同；拒绝后续查询或写入。')
    return api


def select_api(label):
    items=load()
    if not items:
        return inv.input_panel(label)
    item=select(items,'选择'+label+'（0 临时输入新地址）：')
    return inv.input_panel(label) if item is None else connect(item)


def collect_registered(capture):
    items=load()
    if not items:
        return None
    value=input('盘点方式 [1 全部已登记服务器/2 临时输入]（默认 1）：').strip() or '1'
    require(value in ('1','2'),'无效盘点方式。')
    if value=='2':
        return None
    result=[]
    for item in items:
        p=capture(connect(item),item['label'],item['region'])
        require(p['guid']==item['guid'],'盘点期间实例发生变化。')
        result.append(p)
    return result


def register(items,old=None):
    if old is None:
        require(len(items)<MAX,'最多登记 8 个服务器。')
    label=input('服务器标识：').strip()
    region=input('地区代码（如 JP、US-LA）：').strip().upper()
    require(re.fullmatch(LABEL,label) is not None and re.fullmatch(REGION,region) is not None,'标识或地区代码无效。')
    api=inv.input_panel('服务器')
    if api is None:
        return
    new=entry(api,label,region)
    if old is not None:
        require(new['guid']==old['guid'],'修改登记地址必须仍指向同一面板实例；新实例请另行登记。')
    after=[x for x in items if x!=old]+[new]
    validate(after)
    print('仅保存服务器标识、地区、连接地址（含私有路径）及实例摘要；不保存 Token，不注册主从。')
    if input('确认保存本地登记？[YES]：').strip()!='YES':
        print('[取消]')
        return
    replace(items,after)
    print('[成功] 本地登记已保存。')


def registry():
    certificate.root_required()
    while True:
        items=load()
        print('\n1. 查看服务器登记\n2. 添加服务器登记\n3. 修改服务器登记\n4. 移除本地登记\n5. 查询单台服务器状态\n0. 返回')
        choice=input('请选择：').strip()
        if choice=='0':
            return
        if choice=='1':
            display(items)
        elif choice=='2':
            register(items)
        elif choice in ('3','4','5'):
            if not items:
                display(items)
                continue
            item=select(items,'选择服务器（0 取消）：')
            if item is None:
                continue
            if choice=='3':
                register(items,item)
            elif choice=='4':
                print('仅移除本地登记，不删除远端节点、用户、配置或备份。')
                if input('确认移除登记？[YES]：').strip()=='YES':
                    replace(items,[x for x in items if x!=item])
                    print('[成功] 本地登记已移除。')
            else:
                import json
                snap=inv.snapshot(connect(item))
                require(snap[2]==item['guid'],'读取期间面板实例变化。')
                print(json.dumps(snap[0],ensure_ascii=False,indent=2))
        else:
            print('无效选项。')
