"""Pinned release staging and explicit, guarded CLI activation/rollback.

No upstream shell is executed. New panel versions require a reviewed adapter.
Fixed-path services must be migrated separately before switching the CLI.
"""
import contextlib
import hashlib
import os
import pathlib
import re
import shutil
import stat
import tarfile
import tempfile

import bootstrap_client as boot
import inbound_drafts as drafts
import subscription_center as center
import certificate as cert
import panel_install as panel
import ops_backup as backup
import ops_manager as ops
import ops_monitor as monitor

ROOT=pathlib.Path('/opt/vps-manager')
RELEASES=ROOT/'releases'
CURRENT=ROOT/'current'
COMMAND=pathlib.Path('/usr/local/bin/vps-manager')
STATE=ops.ROOT/'manager-update.json'
REPO='1487634539/VPS-Manager'
MAX_ARCHIVE=64*1024**2
VERSION=r'\d+\.\d+\.\d+'
require=monitor.require

def version(path):
    v=path.read_text().strip()
    require(re.fullmatch(VERSION,v),'版本号异常。')
    return v

def version_key(v): return tuple(map(int,v.split('.')))

def trusted_dir(path):
    s=path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'安装目录权限异常。')

def release_files(path):
    result={}
    for p in sorted(path.iterdir()):
        if p.name=='VERSION' or re.fullmatch(r'[a-z][a-z0-9_]*\.py',p.name):
            s=backup.regular(p)
            require(s.st_uid==0 and not s.st_mode&0o022,'安装文件权限异常。')
            require(s.st_size<=4*1024**2,'安装文件超限。')
            result[p.name]=backup.sha(p)
    require({'manager.py','VERSION','certificate.py','bootstrap_client.py','panel_install.py'}<=set(result),'安装缺少核心模块。')
    return result

def current_release():
    trusted_dir(ROOT);trusted_dir(RELEASES)
    require(CURRENT.is_symlink(),'current 不是已知版本链接。')
    require(CURRENT.lstat().st_uid==0 and COMMAND.is_symlink() and COMMAND.lstat().st_uid==0,'版本链接所有者异常。')
    p=pathlib.Path(os.readlink(CURRENT))
    require(p.parent==RELEASES and re.fullmatch(VERSION,p.name),'当前版本链接异常。')
    trusted_dir(p)
    require(version(p/'VERSION')==p.name and COMMAND.is_symlink() and os.readlink(COMMAND)==str(CURRENT/'manager.py'),'命令路径或版本不一致。')
    return p

def extract_release(archive,dest,commit,required):
    """Validate archive paths, types, limits; extract only top-level Python and VERSION."""
    prefix='VPS-Manager-'+commit
    chosen={}
    with tarfile.open(archive,'r:gz') as tar:
        count=total=0
        seen=set()
        for m in tar:
            count+=1;total+=m.size
            require(count<=20000 and total<=256*1024**2,'发布包解压大小或条目超限。')
            p=pathlib.PurePosixPath(m.name)
            require(p.parts and p.parts[0]==prefix and not p.is_absolute() and '..' not in p.parts
                    and not m.issparse() and (m.isdir() or m.isfile()) and str(p) not in seen,'发布包含危险路径、链接或重复条目。')
            seen.add(str(p))
            if m.isdir() or len(p.parts)!=2: continue
            name=p.name
            if name!='VERSION' and not re.fullmatch(r'[a-z][a-z0-9_]*\.py',name): continue
            require(m.size<=4*1024**2,'发布代码文件超限。')
            with tar.extractfile(m) as src:
                data=src.read(4*1024**2+1)
            require(len(data)==m.size,'发布文件不完整。')
            if name.endswith('.py'):
                compile(data,name,'exec')
            out=dest/name
            with out.open('xb') as target: target.write(data);target.flush();os.fsync(target.fileno())
            out.chmod(0o755 if name=='manager.py' else 0o644)
            chosen[name]=hashlib.sha256(data).hexdigest()
    require(set(required)<=set(chosen),'新版缺少现有核心模块，停止。')
    return chosen

def stage_archive(archive,commit,digest,*,releases=RELEASES,required=None):
    require(re.fullmatch(r'[0-9a-f]{40}',commit) and re.fullmatch(r'[0-9a-f]{64}',digest),'需要不可变 commit 与 SHA256。')
    require(backup.regular(archive).st_size<=MAX_ARCHIVE and backup.sha(archive)==digest,'发布包 SHA256 不匹配。')
    with tempfile.TemporaryDirectory(prefix='.ops-stage-',dir=releases) as tmp:
        d=pathlib.Path(tmp)/'release';d.mkdir(mode=0o755)
        files=extract_release(archive,d,commit,required or {'VERSION','manager.py','certificate.py','bootstrap_client.py','panel_install.py'})
        v=version(d/'VERSION')
        dest=releases/v
        require(not os.path.lexists(dest),'目标版本已存在；拒绝覆盖。')
        boot.save_to(d/'release-manifest.json',{'schema':1,'commit':commit,'archive_sha256':digest,'files':files},initial=True)
        # The caller uses umask 077; mkdir(0755) alone leaves mode 0700.
        # DynamicUser subscription services must traverse the published release.
        d.chmod(0o755)
        backup.sync_dir(d);os.rename(d,dest);backup.sync_dir(releases)
        return dest

def read_release(p):
    trusted_dir(ROOT);trusted_dir(RELEASES);trusted_dir(p)
    require(p.parent==RELEASES and version(p/'VERSION')==p.name,'版本路径异常。')
    require(all(x.stat().st_mode&0o001 for x in (ROOT,RELEASES,p)),
            '版本目录无法供非 root 服务访问；请按核验安装手册处理，禁止切换。')
    m=boot.private_json(p/'release-manifest.json')
    require(m.get('schema')==1 and ((m.get('commit') is None and m.get('archive_sha256') is None) or
            (re.fullmatch(r'[0-9a-f]{40}',m.get('commit','')) and re.fullmatch(r'[0-9a-f]{64}',m.get('archive_sha256',''))))
            and m.get('files')==release_files(p),'暂存版本文件摘要变化。')
    require(all((p/name).stat().st_mode&0o004 for name in m['files']),
            '版本代码不可供非 root 服务读取，禁止切换。')
    return m

def stage():
    with ops.locked():
        old=current_release()
        commit=input('已审查 GitHub commit（40位）：').strip()
        digest=input('独立核验的归档 SHA256（64位）：').strip()
        require(re.fullmatch(r'[0-9a-f]{40}',commit) and re.fullmatch(r'[0-9a-f]{64}',digest),'commit 或摘要无效。')
        print('仅从固定仓库下载并暂存，不执行新代码，不切换 current，不修改 x-ui。')
        if input('确认下载并校验？[YES]：').strip()!='YES': return False
        with tempfile.TemporaryDirectory(prefix='.ops-download-',dir=RELEASES) as tmp:
            archive=pathlib.Path(tmp)/'source.tar.gz'
            panel.download('https://codeload.github.com/'+REPO+'/tar.gz/'+commit,archive,MAX_ARCHIVE)
            p=stage_archive(archive,commit,digest,required=release_files(old))
        print('[成功] 已暂存 '+p.name+'。请先核验兼容性和固定服务路径，再激活。')
        return True

def pinned_versions(unitdir=pathlib.Path('/etc/systemd/system')):
    """Inspect actual installed tool units; fail on unknown old paths."""
    versions=set()
    for p in unitdir.glob('vps-manager-*'):
        if p.suffix not in ('.service','.socket','.timer'): continue
        s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,'受管单元路径异常。')
        require(s.st_size<=128*1024,'受管单元过大。')
        raw=p.read_text()
        found=set(re.findall(r'/opt/vps-manager/releases/(\d+\.\d+\.\d+)/',raw))
        if '/opt/vps-manager/' in raw:
            require('/opt/vps-manager/current' not in raw and found,'发现动态或未知版本服务路径，禁止切换。')
        drop=unitdir/(p.name+'.d')
        require(not os.path.lexists(drop),'受管单元存在附加配置。')
        # Firewall boot code is deliberately independent and immutable.
        # Keep the exact recorded old unit and release, never reload rules.
        if p.name=='vps-manager-firewall.service' and found:
            import firewall_persist as fw
            from managed_panel import unit_exact
            manifest=fw.read_manifest()
            script=pathlib.Path(manifest['script'])
            require(script.parent.parent==RELEASES and script.name=='firewall_persist.py'
                    and found=={script.parent.name},'旧防火墙固定路径与记录不同。')
            require(raw==fw.unit_text(script),'旧防火墙单元内容不同。')
            unit_exact(p,raw)
            release_files(script.parent)
            require(script.is_file(),'旧防火墙程序缺失。')
            continue
        if p.name in ('vps-manager-public-subscription.socket','vps-manager-public-subscription.service'):
            import public_entry as public
            from managed_panel import unit_exact
            if os.path.lexists(public.STATE):
                record=boot.private_json(public.STATE)
                if record.get('phase')=='disabled':
                    original=public.units(record['ip'],record['script'])
                    require(record['units_hash']==boot.digest(original) and raw==original[p.name],
                            '已停用原生订阅单元与记录不同。')
                    unit_exact(p,raw)
                    require(cert.call(['systemctl','is-enabled',public.NAME+'.socket'])[1]=='disabled'
                            and all(cert.call(['systemctl','is-active',public.NAME+s])[1] in ('inactive','failed') for s in ('.socket','.service')),
                            '原生订阅未完整停用。')
                    script=pathlib.Path(record['script'])
                    require(script.parent.parent==RELEASES and script.is_file(),'原停用入口版本缺失。')
                    release_files(script.parent)
                    continue
        versions.update(found)
    return versions

def config_digest():
    # Conservative rollback gate. Any state/config changes after switching
    # require an explicit service migration or manual recovery, not a blind link flip.
    root=pathlib.Path('/etc/vps-manager')
    values={}
    for p in sorted(root.rglob('*')):
        if p==STATE or p.name.endswith('.lock') or p.name=='lock': continue
        if p.is_symlink(): values[str(p)]=['link',os.readlink(p)]
        elif p.is_file(): values[str(p)]=['file',backup.sha(p)]
        elif not p.is_dir(): raise monitor.OpsError('受管配置含特殊文件。')
    return boot.digest(values)

def atomic_link(target):
    trusted_dir(ROOT)
    with tempfile.TemporaryDirectory(prefix='.current-',dir=ROOT) as tmp:
        p=pathlib.Path(tmp)/'link';p.symlink_to(target)
        os.replace(p,CURRENT);backup.sync_dir(ROOT)

def cli_probe(release):
    import subprocess
    p=subprocess.run(['/usr/bin/python3','-I','-B','-c',
        'import sys;sys.path.insert(0,sys.argv[1]);import manager;print(manager.VERSION)',str(release)],
        capture_output=True,text=True,timeout=30,env={'PATH':'/usr/bin:/bin','HOME':'/root','LC_ALL':'C'})
    require(p.returncode==0 and p.stdout.strip()==release.name,'已审核 CLI 导入或版本探测失败。')


def migration_guard(*,exclude=None):
    paths=(ops.ROOT/'fixed-service-migration.json',ops.ROOT/'fixed-service-migration-1.0.0.json',
           ops.ROOT/'timer-migration-1.0.0.json',pathlib.Path('/etc/vps-manager/fleet-service-upgrade.json'),
           pathlib.Path('/etc/vps-manager/fleet-service-upgrade-0.9.0.json'),
           pathlib.Path('/etc/vps-manager/fleet-service-upgrade-1.0.0.json'))
    for path in paths:
        if path!=exclude and os.path.lexists(path):
            require(boot.private_json(path).get('phase')=='verified','固定服务迁移未确认，禁止切换版本。')
    # Do not switch code during unrelated uncertain writes. These are fixed
    # private journals; no user-controlled paths or automatic reconciliation.
    gates=((pathlib.Path('/etc/vps-manager/deploy-plan.json'),('complete','handoff')),
           (pathlib.Path('/etc/vps-manager/cluster-transition.json'),('ready',)),
           (ops.ROOT/'local-restore.json',('verified',)),
           (ops.ROOT/'panel-maintenance.json',('verified','rolled-back')))
    for path,phases in gates:
        if os.path.lexists(path):
            state=boot.private_json(path)
            require(state.get('phase') in phases or
                    (path.name=='deploy-plan.json' and state.get('phase')=='ready' and state.get('next')==0),
                    '存在未完成部署、集群维护、恢复或面板维修；先在原版本核验。')


def switch(*,target=None):
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        migration_guard()
        old=current_release()
        require(not os.path.lexists(STATE) or boot.private_json(STATE).get('phase') in ('verified','rolled-back'),
                '上次更新尚未确认，禁止覆盖。')
        v=input('待激活的已暂存版本：').strip() if target is None else target
        require(re.fullmatch(VERSION,v) and version_key(v)>version_key(old.name),'仅允许显式提升版本。')
        new=RELEASES/v;m=read_release(new)
        require(pinned_versions()<={v},'存在旧固定路径服务；先使用新版对应迁移命令完成核验，不自动替换服务。')
        print('激活 '+old.name+' → '+v+'；仅切换 CLI，不重启面板。')
        if input('确认切换？[YES]：').strip()!='YES': return False
        require(current_release()==old and read_release(new)==m and pinned_versions()<={v},'确认期间版本或服务变化。')
        cli_probe(new)
        require(read_release(new)==m,'新版本探测期间文件变化。')
        record={'schema':1,'phase':'pending','old':old.name,'new':v,'old_files':release_files(old),
                'new_files':m['files'],'config_digest':config_digest()}
        boot.save_to(STATE,record,initial=not os.path.lexists(STATE))
        atomic_link(new)
        require(current_release()==new and release_files(new)==record['new_files'],'切换后核验失败。')
        record['phase']='verified';boot.save_to(STATE,record)
        print('[成功] CLI 已切换，固定服务未改动。');return True

def rollback():
    with ops.locked(),cert.locked(),center.locked(),drafts.lock():
        migration_guard()
        rec=boot.private_json(STATE)
        require(rec.get('schema')==1 and rec.get('phase') in ('pending','verified')
                and all(re.fullmatch(VERSION,rec[k]) for k in ('old','new')),'没有可核验更新记录。')
        old,new=RELEASES/rec['old'],RELEASES/rec['new']
        require(current_release() in (old,new) and release_files(old)==rec['old_files']
                and release_files(new)==rec['new_files'] and config_digest()==rec['config_digest']
                and pinned_versions()<={old.name},'配置或固定服务已变化，禁止盲目回滚。')
        if input('仅回滚 CLI 到 '+old.name+'？[YES]：').strip()!='YES': return False
        require(config_digest()==rec['config_digest'] and pinned_versions()<={old.name},'确认期间配置变化。')
        cli_probe(old)
        require(release_files(old)==rec['old_files'] and release_files(new)==rec['new_files'],'回滚前版本文件变化。')
        atomic_link(old);require(current_release()==old,'回滚后链接核验失败。')
        rec['phase']='rolled-back';boot.save_to(STATE,rec)
        print('[成功] CLI 回滚；未回退面板数据。');return True

def panel_check():
    cert.root_required()
    actual=panel.binary('-v')
    print('本工具已审查版本：'+panel.TAG)
    if actual not in (panel.VERSION,panel.TAG):
        print('[警告] 当前面板不是已审查版本；禁止自动升级或写入。');return False
    print('[通过] 本机面板版本匹配。新版本必须先完成真实 API、四协议、主从和数据库迁移兼容性验收。')
    print('官方发布页：https://github.com/MHSanaei/3x-ui/releases')
    return True

def panel_stage():
    with ops.locked():
        require(panel_check(),'面板版本不兼容。')
        import platform
        arch=panel.arch_name(platform.machine())
        digest=input('已审查 '+panel.TAG+' '+arch+' 官方发布包 SHA256：').strip()
        require(re.fullmatch(r'[0-9a-f]{64}',digest),'SHA256 无效。')
        if input('仅暂存已审查发布包（不安装、不重启）？[YES]：').strip()!='YES': return False
        folder=ops.ROOT/'panel-packages';cert.private_dir(folder)
        output=folder/(panel.TAG+'-'+arch+'-'+digest+'.tar.gz')
        require(not os.path.lexists(output),'已存在相同包。')
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            d=pathlib.Path(tmp);archive=d/'release.tar.gz'
            panel.download(panel.UPSTREAM+'/x-ui-linux-'+arch+'.tar.gz',archive,panel.MAX_ARCHIVE)
            require(backup.sha(archive)==digest,'发布包 SHA256 不一致。')
            source=panel.unpack(archive,d/'unpacked')
            require((source/'x-ui').is_file() and (source/'bin'/('xray-linux-'+arch)).is_file(),'缺少必要二进制。')
            archive.chmod(0o600);os.rename(archive,output);backup.sync_dir(folder)
        print('[成功] 已暂存兼容版本包；未替换正在运行的面板。');return True
