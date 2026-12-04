#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 root 执行安装。'; exit 1; }
for c in python3 install tar mktemp; do command -v "$c" >/dev/null || { echo "缺少依赖：$c，请先安装。"; exit 1; }; done
# 本地仓库安装；远程引导必须明确提供仓库及不可变 commit。
stage_only=false
work=''; trap '[[ -z "$work" ]] || rm -rf -- "$work"' EXIT
if [[ ${1:-} == --remote ]]; then
  repo=${2:-}; rev=${3:-}; sha=${4:-}
  if [[ ${5:-} == --stage-only && $# == 5 ]]; then stage_only=true; elif [[ $# != 4 ]]; then echo '未知参数'; exit 1; fi
  [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ && $rev =~ ^[a-f0-9]{40}$ && $sha =~ ^[a-f0-9]{64}$ ]] || { echo '用法：install.sh --remote OWNER/REPO 40位commit 64位归档SHA256'; exit 1; }
  command -v curl >/dev/null; command -v sha256sum >/dev/null
  work=$(mktemp -d)
  curl --proto '=https' --tlsv1.2 -fLsS --max-time 180 --max-filesize 67108864 "https://codeload.github.com/$repo/tar.gz/$rev" -o "$work/source.tar.gz"
  printf '%s  %s\n' "$sha" "$work/source.tar.gz" | sha256sum -c -
  mkdir "$work/src"
  # Validate the entire archive before extracting only top-level code.
  python3 - "$work/source.tar.gz" "$work/src" "${repo##*/}-$rev" <<'PY'
import pathlib,re,sys,tarfile
archive,dest,prefix=sys.argv[1:]
seen=set();total=0;count=0
with tarfile.open(archive,'r:gz') as t:
    for m in t:
        p=pathlib.PurePosixPath(m.name)
        count+=1;total+=m.size
        if (count>20000 or total>256*1024**2 or not p.parts or p.parts[0]!=prefix or
            p.is_absolute() or '..' in p.parts or str(p) in seen or m.issparse() or not (m.isfile() or m.isdir())):
            raise SystemExit('发布包路径、类型或大小异常')
        seen.add(str(p))
        if not m.isfile() or len(p.parts)!=2 or not (p.name=='VERSION' or re.fullmatch(r'[a-z][a-z0-9_]*\.py',p.name)):
            continue
        if m.size>4*1024**2: raise SystemExit('发布代码超限')
        with t.extractfile(m) as source, (pathlib.Path(dest)/p.name).open('xb') as out:
            out.write(source.read())
PY
  src=$work/src
else
  if [[ ${1:-} == --stage-only && $# == 1 ]]; then stage_only=true; elif [[ $# != 0 ]]; then echo '未知参数'; exit 1; fi
  src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fi
# A single install transaction shares the operations lock used by CLI
# activation and staging. Never import release modules before activation.
python3 -I -B - "$src" "${rev:-}" "${sha:-}" "$stage_only" <<'PY'
import fcntl, hashlib, json, os, pathlib, re, stat, sys, tempfile

source=pathlib.Path(sys.argv[1])
commit,archive_digest,stage_only=sys.argv[2:]
modules='manager.py preflight.py system_init.py firewall.py certificate.py panel_install.py inbound_drafts.py bootstrap_client.py subscription.py firewall_persist.py cert_reload.py public_entry.py deploy_wizard.py existing_inventory.py node_planning.py inbound_catalog.py manager_menu.py daily_users.py server_registry.py managed_panel.py node_registration.py cluster_users.py unified_profile.py online_subscription.py subscription_center.py worker_entry.py cluster_transition.py managed_fleet.py ops_monitor.py ops_backup.py ops_manager.py ops_update.py ops_restore.py ops_services.py ops_panel_maintenance.py release_readiness.py upgrade_workflow.py fleet_deploy_plan.py'.split()
expected=set(modules)|{'VERSION'}
root=pathlib.Path('/opt/vps-manager')
releases=root/'releases'
config=pathlib.Path('/etc/vps-manager')
ops=config/'ops'
backups=pathlib.Path('/var/backups/vps-manager')
current=root/'current'
command=pathlib.Path('/usr/local/bin/vps-manager')
version_pattern=r'[0-9]+\.[0-9]+\.[0-9]+'
code_pattern=r'[a-z][a-z0-9_]*\.py'

def require(ok,msg):
    if not ok:
        raise RuntimeError(msg)

def directory(path,mode):
    try:
        path.mkdir(mode=mode)
        fresh=True
    except FileExistsError:
        fresh=False
    s=path.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&(0o077 if mode==0o700 else 0o022),
            '安装目录类型、所有者或权限异常：'+str(path))
    # umask 077 is intentional, but release directories need traversal by
    # DynamicUser services. Set mode only for newly created directories.
    if fresh:
        path.chmod(mode)

def read_regular(path,*,trusted=False,private=False,limit=4*1024**2):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        s=os.fstat(stream.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=limit,
                '安装文件不是独立普通文件或大小超限：'+path.name)
        if trusted:
            require(s.st_uid==0 and not s.st_mode&(0o077 if private else 0o022),
                    '安装文件权限异常：'+path.name)
        data=stream.read(limit+1)
        require(len(data)<=limit and len(data)==s.st_size,'安装文件读取期间变化：'+path.name)
        return data

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def write_file(path,data,mode):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'wb') as stream:
        os.fchmod(stream.fileno(),mode)
        stream.write(data);stream.flush();os.fsync(stream.fileno())

def ensure_directory(path,mode):
    directory(path,mode)

def installed_version():
    has_current=os.path.lexists(current)
    has_command=os.path.lexists(command)
    require(has_current==has_command,'current 与命令入口不完整；请人工核验，不自动修复。')
    if not has_current:
        return None
    require(current.is_symlink() and current.lstat().st_uid==0 and command.is_symlink()
            and command.lstat().st_uid==0 and os.readlink(command)==str(current/'manager.py'),
            '现有 current 或命令入口异常；禁止覆盖。')
    target=pathlib.Path(os.readlink(current))
    require(target.parent==releases and re.fullmatch(version_pattern,target.name),
            '现有 current 不是固定版本路径。')
    s=target.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
            '当前版本目录异常。')
    require(read_regular(target/'VERSION',trusted=True).decode('ascii').strip()==target.name,
            '当前版本号与路径不一致。')
    read_regular(target/'manager.py',trusted=True)
    return target

def verify_existing(release,files,old):
    s=release.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
            '同版本目录类型或权限异常。')
    actual={p.name for p in release.iterdir() if p.name=='VERSION' or re.fullmatch(code_pattern,p.name)}
    require(actual==expected,'同版本文件集合不一致；拒绝覆盖。')
    hashes={name:hashlib.sha256(read_regular(release/name,trusted=True)).hexdigest() for name in actual}
    require(hashes==files,'同版本代码不一致，请提升版本号。')
    m=json.loads(read_regular(release/'release-manifest.json',trusted=True,private=True).decode('utf-8'))
    require(isinstance(m,dict) and set(m)=={'schema','commit','archive_sha256','files'}
            and type(m['schema']) is int and m['schema']==1 and m['files']==files,
            '安装清单不一致。')
    provenance=(m['commit'],m['archive_sha256'])
    require(provenance==(None,None) or (all(isinstance(x,str) for x in provenance)
            and re.fullmatch(r'[a-f0-9]{40}',provenance[0]) and re.fullmatch(r'[a-f0-9]{64}',provenance[1])),
            '安装来源记录异常。')
    if commit:
        require(provenance==(commit,archive_digest),'同版本来源记录不同；不能补写或冒充已核验来源。')
    # Repair only a verified, inactive 0700 directory created by the 0.9
    # staging implementation, and only on explicit pinned remote restaging.
    if stat.S_IMODE(s.st_mode)==0o700:
        require(commit and stage_only=='true' and old is not None and old!=release,
                '版本目录不可供服务访问；仅支持同源远程暂存修复未激活的旧暂存目录。')
        require(all((release/name).stat().st_mode&0o004 for name in files),
                '旧暂存代码不可供服务读取，拒绝修复。')
        release.chmod(0o755);sync_dir(release);sync_dir(releases)
        print('[成功] 已校验同一来源及全部摘要，仅修复未激活的旧暂存目录权限。')
    require(release.stat().st_mode&0o001 and all((release/name).stat().st_mode&0o004 for name in files),
            '版本目录或代码不能供非 root 服务访问。')

def main():
    data={name:read_regular(source/name) for name in expected}
    version=data['VERSION'].decode('ascii').strip()
    require(re.fullmatch(version_pattern,version),'版本号无效。')
    for name in modules:
        compile(data[name],name,'exec')
    files={name:hashlib.sha256(value).hexdigest() for name,value in sorted(data.items())}
    for path,mode in ((root,0o755),(releases,0o755),(config,0o700),(ops,0o700),(backups,0o700)):
        ensure_directory(path,mode)
    require(all(p.stat().st_mode&0o001 for p in (root,releases)),'安装父目录不可供非 root 服务访问。')
    fd=os.open(ops/'lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'wb') as lock:
        s=os.fstat(lock.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o077,
                '运维锁文件异常。')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        old=installed_version()
        release=releases/version
        if os.path.lexists(release):
            verify_existing(release,files,old)
        else:
            with tempfile.TemporaryDirectory(prefix='.install-',dir=releases) as tmp:
                staged=pathlib.Path(tmp)/'release'
                staged.mkdir(mode=0o700)
                for name,value in data.items():
                    write_file(staged/name,value,0o755 if name=='manager.py' else 0o644)
                manifest={'schema':1,'commit':commit or None,'archive_sha256':archive_digest or None,'files':files}
                write_file(staged/'release-manifest.json',(json.dumps(manifest,sort_keys=True)+'\n').encode(),0o600)
                staged.chmod(0o755);sync_dir(staged)
                require(not os.path.lexists(release),'目标版本已出现，停止。')
                os.rename(staged,release);sync_dir(releases)
        require(installed_version()==old,'安装期间命令入口变化。')
        if stage_only=='true' or (old is not None and old!=release):
            print('[成功] '+version+' 已暂存；旧 current 和服务未修改。')
            if old is not None:
                print('相邻升级请执行：python3 '+str(release/'manager.py')+' upgrade-next')
            else:
                print('尚未激活；使用同一已核验安装来源，不带 --stage-only 安装。')
            return
        if old is None:
            # No existing entry is overwritten. Clean up our link if the
            # second creation fails; a crash leaves an explicit repair gate.
            current.symlink_to(release)
            try:
                command.symlink_to(current/'manager.py')
            except BaseException:
                if current.is_symlink() and os.readlink(current)==str(release):
                    current.unlink()
                raise
            sync_dir(root);sync_dir(command.parent)
        require(installed_version()==release,'安装后入口核验失败。')
        print('[成功] VPS-Manager '+version+' 已安装。运行 vps-manager 打开菜单。')
        print('此次安装未修改 3X-UI、SSH、防火墙或 DNS。')

try:
    main()
except (OSError,ValueError,RuntimeError,SyntaxError) as exc:
    print('[失败] 安装或暂存中止：'+str(exc),file=sys.stderr)
    sys.exit(1)
PY
