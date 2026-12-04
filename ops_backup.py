"""Private, all-or-nothing bundles with validated SQLite and manifest."""
import contextlib
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import sqlite3
import stat
import tempfile
import time

import bootstrap_client as boot
import certificate as cert
import daily_users as daily
import online_subscription as online
import server_registry as registry
import ops_monitor as monitor

ROOT=pathlib.Path('/var/backups/vps-manager/ops')
DB=pathlib.Path('/etc/x-ui/x-ui.db')
MAX=2*1024**3
NAME=r'bundle-\d{8}T\d{6}Z-[0-9a-f]{12}'
require=monitor.require

def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def regular(p):
    s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'文件不是独立普通文件。')
    return s

def sync_dir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def db_info(p):
    require(regular(p).st_size<=daily.MAX_DB,'SQLite 超过限制。')
    with contextlib.closing(sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        require(db.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'SQLite 完整性校验失败。')
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        require({'clients','inbounds','settings'}<=names,'不是受支持的面板 SQLite。')
        rows=db.execute("SELECT value FROM settings WHERE key='panelGuid'").fetchall()
        require(len(rows)==1 and isinstance(rows[0][0],str) and bool(rows[0][0]),'SQLite 缺少面板身份。')
        return hashlib.sha256(rows[0][0].encode()).hexdigest()

def snapshot(src,dst):
    require(regular(src).st_size<=daily.MAX_DB,'本地 SQLite 超过限制。')
    with contextlib.closing(sqlite3.connect(src.as_uri()+'?mode=ro',uri=True,timeout=10)) as a,contextlib.closing(sqlite3.connect(dst)) as b:
        deadline=time.monotonic()+60
        def progress(*_): require(time.monotonic()<deadline,'SQLite 快照超时。')
        a.backup(b,pages=256,progress=progress,sleep=.1)
    dst.chmod(0o600)
    with dst.open('rb') as f: os.fsync(f.fileno())
    return db_info(dst)

def safe_rel(s):
    require(isinstance(s,str) and 0<len(s)<=1024 and not any(ord(c)<32 or ord(c)==127 for c in s),'清单路径异常。')
    p=pathlib.PurePosixPath(s)
    require(bool(p.parts),'清单路径为空。')
    require(not p.is_absolute() and '..' not in p.parts and str(p)==s and p.parts[0] in ('panels','config'),'清单路径越界。')
    return p

def record_file(p,root,rows,budget,mode):
    s=regular(p);budget[0]+=s.st_size
    require(budget[0]<=MAX and len(rows)<20000,'备份大小或数量超限。')
    rows.append({'path':str(p.relative_to(root)),'kind':'file','bytes':s.st_size,'sha256':sha(p),'mode':mode})

def copy_config(src,dst,root,rows,budget):
    s=src.lstat();rel=str(dst.relative_to(root));safe_rel(rel)
    require(len(rows)<20000,'配置条目超限。')
    if stat.S_ISLNK(s.st_mode):
        value=os.readlink(src)
        require(len(value)<=4096 and not any(ord(c)<32 for c in value),'链接目标异常。')
        rows.append({'path':rel,'kind':'link','target':value});return
    if stat.S_ISDIR(s.st_mode):
        dst.mkdir(mode=0o700,parents=True,exist_ok=True)
        for p in sorted(src.iterdir()): copy_config(p,dst/p.name,root,rows,budget)
        return
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and budget[0]+s.st_size<=MAX,'配置不是普通文件或过大。')
    dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with os.fdopen(os.open(src,os.O_RDONLY|os.O_NOFOLLOW),'rb') as a,dst.open('xb') as b:
        before=os.fstat(a.fileno())
        require((before.st_dev,before.st_ino)==(s.st_dev,s.st_ino),'备份源变化。')
        left=s.st_size
        while left:
            block=a.read(min(left,1024**2));require(bool(block),'备份源截断。');b.write(block);left-=len(block)
        after=os.fstat(a.fileno())
        require(not a.read(1) and (after.st_size,after.st_mtime_ns)==(s.st_size,s.st_mtime_ns),'备份期间源变化。')
        b.flush();os.fsync(b.fileno())
    dst.chmod(0o600);record_file(dst,root,rows,budget,stat.S_IMODE(s.st_mode))

def verify(folder):
    require(folder.is_dir() and not folder.is_symlink() and not folder.stat().st_mode&0o077,'备份目录或私有权限异常。')
    path=folder/'manifest.json'
    st=regular(path);require(not st.st_mode&0o077 and st.st_size<=16*1024**2,'清单权限或大小异常。')
    m=json.loads(path.read_text())
    require(isinstance(m,dict),'清单结构异常。')
    require(set(m)=={'schema','created_utc','panels','files','missing','scope'} and m['schema']==1,'清单格式异常。')
    require(isinstance(m['files'],list) and len(m['files'])<=20000 and isinstance(m['panels'],list) and 0<len(m['panels'])<=8,'备份数量异常。')
    expected={'manifest.json'};declared=set();total=0
    for x in m['files']:
        require(isinstance(x,dict) and 'path' in x and 'kind' in x,'文件清单结构异常。')
        p=safe_rel(x['path']);require(str(p) not in declared,'清单路径重复。');declared.add(str(p))
        if x['kind']=='link':
            require(set(x)=={'path','kind','target'} and not os.path.lexists(folder/p),'链接记录异常。');continue
        require(set(x)=={'path','kind','bytes','sha256','mode'} and x['kind']=='file','文件记录异常。')
        q=folder/p
        for parent in q.parents:
            if parent==folder: break
            require(parent.is_dir() and not parent.is_symlink(),'备份中间路径异常。')
        s=regular(q);require(not s.st_mode&0o077 and s.st_size==x['bytes'] and sha(q)==x['sha256'],'备份摘要不一致。')
        total+=s.st_size;require(total<=MAX,'备份大小超限。');expected.add(str(p))
    actual=set()
    for q in folder.rglob('*'):
        require(not q.is_symlink(),'备份含未授权链接。')
        if q.is_file(): actual.add(str(q.relative_to(folder)))
        else: require(q.is_dir(),'备份含特殊文件。')
    require(actual==expected,'备份包含未登记或缺失文件。')
    seen=set()
    for p in m['panels']:
        require(set(p)=={'guid','file','region'} and re.fullmatch(r'[0-9a-f]{64}',p['guid'])
                and p['guid'] not in seen and p['file']=='panels/'+p['guid']+'.db' and p['file'] in expected,'面板清单异常。')
        require(db_info(folder/p['file'])==p['guid'],'备份身份不符。');seen.add(p['guid'])
    return m

def build(entries,config_paths,*,root=None,local_db=None,apis=None,validate_before_publish=None):
    root=ROOT if root is None else root;local_db=DB if local_db is None else local_db
    cert.private_dir(root)
    require(shutil.disk_usage(root).free>=256*1024**2,'备份磁盘空间不足。')
    with tempfile.TemporaryDirectory(prefix='.partial-',dir=root) as temp:
        d=pathlib.Path(temp)/'data';d.mkdir(mode=0o700);(d/'panels').mkdir(mode=0o700)
        records=[];files=[];missing=[];budget=[0]
        def add_db(path,guid,region):
            out=d/'panels'/(guid+'.db');require(not out.exists(),'重复身份。')
            os.replace(path,out)
            with out.open('rb') as f: os.fsync(f.fileno())
            records.append({'guid':guid,'file':str(out.relative_to(d)),'region':region})
            record_file(out,d,files,budget,0o600)
        require(len(entries)<=8 and len({x['guid'] for x in entries})==len(entries),'目标重复或超限。')
        if entries:
            for i,e in enumerate(entries):
                api=online.api_for(e) if apis is None else apis[i]
                require(registry.identity(api)==e['guid'],'备份前身份变化。')
                path=daily.backup_file(daily.UserAPI(api).backup(),d)
                require(db_info(path)==e['guid'] and registry.identity(api)==e['guid'],'远端备份身份不一致。')
                add_db(path,e['guid'],e['region'])
        else:
            path=d/'local.db';guid=snapshot(local_db,path);add_db(path,guid,'LOCAL')
        # Collapse nested paths to prevent duplicate files.
        sources=sorted(set(map(pathlib.Path,config_paths)),key=lambda p:(len(p.parts),str(p)))
        included=[]
        for src in sources:
            require(src.is_absolute(),'配置源路径异常。')
            if any(p in src.parents for p in included): continue
            if not os.path.lexists(src): missing.append(str(src));continue
            copy_config(src,d/'config'/str(src).lstrip('/'),d,files,budget);included.append(src)
        m={'schema':1,'created_utc':monitor.utc(),'panels':records,'files':files,'missing':missing,
           'scope':'fleet-db+local-config' if entries else 'local-db+local-config'}
        boot.save_to(d/'manifest.json',m,initial=True);verify(d)
        for q in sorted((x for x in d.rglob('*') if x.is_dir()),key=lambda x:-len(x.parts)): sync_dir(q)
        sync_dir(d)
        # A failed or interrupted final topology check never creates a visible bundle.
        if validate_before_publish is not None:
            validate_before_publish()
        out=root/('bundle-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+secrets.token_hex(6))
        require(not os.path.lexists(out),'备份名称冲突。');os.rename(d,out);sync_dir(root);return out

def list_bundles(root=None):
    root=ROOT if root is None else root;cert.private_dir(root)
    return sorted([p for p in root.iterdir() if re.fullmatch(NAME,p.name) and p.is_dir() and not p.is_symlink()],reverse=True)

def retention(keep,*,root=None,protected=()):
    root=ROOT if root is None else root
    require(type(keep) is int and 2<=keep<=90,'保留份数必须为2～90。')
    groups={}
    for p in list_bundles(root):
        try:
            m=verify(p)
            key=(m['scope'],tuple(sorted(x['guid'] for x in m['panels'])))
            groups.setdefault(key,[]).append(p)
        except (OSError,ValueError,KeyError,TypeError,sqlite3.Error,monitor.OpsError): print('[警告] 损坏备份不自动删除。')
    # Invalid bundles and unrelated directories are never pruned.
    removed=0
    for p in (p for group in groups.values() for p in group[keep:]):
        if p.name in protected: continue
        require(p.parent==root and re.fullmatch(NAME,p.name),'保留路径异常。');shutil.rmtree(p);removed+=1
    sync_dir(root);return removed

def select():
    items=list_bundles();require(bool(items),'没有新格式备份。')
    for i,p in enumerate(items,1): print(str(i)+'. '+p.name)
    v=input('选择备份（0取消）：').strip()
    if v=='0': return None
    require(v in {str(i) for i in range(1,len(items)+1)},'选择无效。')
    return items[int(v)-1]

def recovery_stage(folder,*,root=None):
    root=ROOT if root is None else root
    m=verify(folder);stage=root/('recovery-'+secrets.token_hex(12));stage.mkdir(mode=0o700)
    try:
        for x in m['files']:
            if x['kind']!='file': continue
            p=safe_rel(x['path']);dest=stage/p;dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            shutil.copyfile(folder/p,dest);dest.chmod(0o600)
        shutil.copyfile(folder/'manifest.json',stage/'manifest.json');(stage/'manifest.json').chmod(0o600)
        verify(stage);return stage
    except BaseException: shutil.rmtree(stage);raise
