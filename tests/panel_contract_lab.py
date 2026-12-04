#!/usr/bin/env python3
"""Real upstream API contract lab. Only on a GitHub-hosted disposable runner.

No user-provided hosts, tokens, ports, or database paths. Never run on a VPS.
The pinned upstream archive is downloaded before launching two unprivileged
loopback-only processes. All database files, credentials and logs are ephemeral.
"""
import contextlib
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time

# This script is not discovered as an offline test.
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
import bootstrap_client as boot
import daily_users as users
import existing_inventory as inv
import inbound_drafts as drafts
import panel_install as panel
import node_registration as registration
import cluster_users as cluster

SHA='1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2'
DOMAIN='panel.lab.test'
STAGE='guard'


def check(value,label):
    if not value:
        raise RuntimeError(label)


def command(args,env,cwd,timeout=45):
    result=subprocess.run([str(x) for x in args],env=env,cwd=cwd,
                          capture_output=True,text=True,timeout=timeout)
    check(result.returncode==0,'local command failed')
    return result.stdout


def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        return s.getsockname()[1]


def cert(folder,env):
    command(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2',
             '-subj','/CN='+DOMAIN,'-addext','subjectAltName=DNS:'+DOMAIN+',IP:127.0.0.1',
             '-keyout',folder/'privkey.pem','-out',folder/'fullchain.pem'],env,folder)
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((folder/'fullchain.pem').read_text())).hexdigest()


class LabPanel:
    def __init__(self,source,folder,base_env):
        self.folder=folder
        folder.mkdir(mode=0o700)
        self.bin=folder/'x-ui'
        shutil.copytree(source,self.bin)
        self.db=folder/'db'
        self.db.mkdir(mode=0o700)
        (folder/'logs').mkdir(mode=0o700)
        self.env=dict(base_env,HOME=str(folder),XUI_DB_TYPE='sqlite',
                      XUI_DB_FOLDER=str(self.db),XUI_BIN_FOLDER=str(self.bin/'bin'),
                      XUI_LOG_FOLDER=str(folder/'logs'),XUI_LOG_LEVEL='warning')
        self.port=port()
        self.path=secrets.token_hex(16)
        self.pin=cert(folder,self.env)
        self.process=None
        self.log=None

    def cli(self,*args):
        return command([self.bin/'x-ui',*args],self.env,self.bin)

    def __enter__(self):
        check(self.cli('-v').strip() in (inv.VERSION,'v'+inv.VERSION),'binary version mismatch')
        self.cli('setting','-username','lab'+secrets.token_hex(8),'-password',secrets.token_hex(24),
                 '-port',str(self.port),'-webBasePath',self.path,'-listenIP','127.0.0.1')
        self.cli('cert','-webCert',str(self.folder/'fullchain.pem'),'-webCertKey',str(self.folder/'privkey.pem'))
        output=self.cli('setting','-getApiToken','-tokenName','lab','-tokenScope','admin')
        tokens=[x.partition(':')[2].strip() for x in output.splitlines() if x.startswith('apiToken:')]
        check(len(tokens)==1 and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]),'lab token creation failed')
        self.token=tokens[0]
        dbpath=self.db/'x-ui.db'
        check(dbpath.is_file(),'isolated database missing')
        # Fixture only: prevent default public subscription listeners before start.
        with contextlib.closing(sqlite3.connect(dbpath)) as db:
            for k,v in [('subEnable','false'),('subListen','127.0.0.1'),('subPort',str(port()))]:
                db.execute('DELETE FROM settings WHERE key=?',(k,))
                db.execute('INSERT INTO settings(key,value) VALUES (?,?)',(k,v))
            db.commit()
        self.api=inv.ReadAPI('https://'+DOMAIN+':'+str(self.port)+'/'+self.path,self.token,True)
        self.api.context=ssl.create_default_context(cafile=str(self.folder/'fullchain.pem'))
        self.user=users.UserAPI(self.api)
        self.log=(self.folder/'panel.log').open('wb')
        try:
            self.process=subprocess.Popen([str(self.bin/'x-ui'),'run'],cwd=self.bin,env=self.env,
                                          stdout=self.log,stderr=subprocess.STDOUT,start_new_session=True)
            for _ in range(40):
                check(self.process.poll() is None,'panel exited during startup')
                try:
                    inv.version(self.api.get('server/status'))
                    return self
                except inv.InventoryError:
                    time.sleep(1)
            raise RuntimeError('panel readiness timeout')
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self,*args):
        if self.process is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.process.pid,signal.SIGTERM)
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.process.pid,signal.SIGKILL)
                self.process.wait()
            # Also terminate any surviving child Xray in the private process group.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(self.process.pid,signal.SIGKILL)
        if self.log is not None:
            self.log.close()

    def request(self,path,body=None,*,denied=False):
        check(re.fullmatch(r'(?:inbounds/(?:add|setEnable/[0-9]+)|nodes/(?:add|setEnable/[0-9]+|del/[0-9]+|test))',path),
              'lab endpoint not allowed')
        raw=users.response(self.api,'POST',path,body)
        result=json.loads(raw)
        if denied:
            check(result.get('success') is False,'expected write refusal')
            return None
        check(result.get('success') is True,'upstream lab mutation refused')
        return result.get('obj')


def inbound(p,label):
    body=drafts.payloads('Lab',DOMAIN,'target.lab.test',p.folder,('a'*43,'b'*43),'a'*16)[-1]
    body.update(port=port(),listen='127.0.0.1',remark=label)
    result=p.request('inbounds/add',body)
    check(isinstance(result,dict) and type(result.get('id')) is int,'inbound create response mismatch')
    i=result['id']
    p.request('inbounds/setEnable/'+str(i),{'enable':False})
    row=next(x for x in p.api.get('inbounds/options') if x['id']==i)
    check(row['enable'] is False,'test inbound not disabled')
    return i,row['tag']


def create(p,name,i):
    before=users.snapshot(p.user)
    body=boot.payload(name,[i],['trojan'],1,0,'never',1)
    p.user.write('add',name,body)
    users.verify_change(p.user,before,name,'add',body['client'],[i],None)


def edit(p,name,fields):
    before=users.snapshot(p.user)
    old=users.detail(p.user,name,before)
    p.user.write('edit',name,fields)
    users.verify_change(p.user,before,name,'edit',fields,users.links(old),old)


def exercise(master,worker):
    global STAGE
    STAGE='create two disabled worker inbounds'
    one,tag=inbound(worker,'Lab-Selected')
    two,excluded=inbound(worker,'Lab-Excluded')
    check(one!=two and tag!=excluded,'fixture collision')
    STAGE='real daily-user add and readback'
    create(worker,'labselected',one)
    create(worker,'labexcluded',two)
    STAGE='real daily-user edit and disable/enable'
    edit(worker,'labselected',{'totalGB':2*1024**3,'comment':'contract-test'})
    edit(worker,'labselected',{'enable':False})
    edit(worker,'labselected',{'enable':True})
    STAGE='real database snapshot'
    with tempfile.TemporaryDirectory(dir=worker.folder) as tmp:
        users.backup_file(worker.user.backup(),pathlib.Path(tmp))
    print('LIVE user API create/update/enable/disable and SQLite backup: passed',flush=True)
    STAGE='node probe without saving'
    check(not master.api.get('nodes/list'),'master lab not empty')
    body={'name':'lab-edge','remark':'','scheme':'https','address':'127.0.0.1',
          'port':worker.port,'basePath':'/'+worker.path+'/','apiToken':worker.token,
          'enable':False,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
          'pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],
          'outboundTag':''}
    # Private address and certificate pin are permitted ONLY in this isolated fixture.
    master.request('nodes/test',body)
    check(not master.api.get('nodes/list'),'probe persisted node')
    STAGE='registration plan with actual two panels'
    plan=registration.prepare(master.api,worker.api,[tag])
    check(len(plan['imported'])==1 and 'labselected' in plan['imported'],'registration plan scope mismatch')
    STAGE='actual disabled-node creation'
    view=master.request('nodes/add',body)
    check(isinstance(view,dict) and type(view.get('id')) is int,'node create response mismatch')
    ident=view['id']
    row=next(x for x in master.api.get('nodes/list') if x['id']==ident)
    check(type(row.get('enable')) is bool,'node enable readback missing')
    print('LIVE nodes/add request enable=false; actual enable='+str(row['enable']).lower(),flush=True)
    STAGE='selected sync scope'
    if row['enable'] is False:
        master.request('nodes/setEnable/'+str(ident),{'enable':True})
    for _ in range(45):
        rows=master.api.get('inbounds/options')
        remote=[x for x in rows if x.get('nodeId')==ident]
        check(len(remote)<=1,'unselected inbound imported')
        if len(remote)==1:
            check(remote[0]['tag'] in (tag,'n'+str(ident)+'-'+tag),'wrong selected tag')
            break
        time.sleep(1)
    else:
        raise RuntimeError('selected inbound not synced before deadline')
    STAGE='selected client membership'
    for _ in range(25):
        clients=master.api.get('clients/list')
        names={x['email'] for x in clients}
        check('labexcluded' not in names,'unselected client imported')
        if 'labselected' in names:
            row=next(x for x in clients if x['email']=='labselected')
            check(row['inboundIds']==[remote[0]['id']],'selected client attachment mismatch')
            break
        time.sleep(1)
    else:
        raise RuntimeError('selected client not synced before deadline')
    STAGE='registration full configuration readback'
    registration.verify_sync(master.api,worker.api,plan,ident,'lab-edge',attempts=10,allow_lab=True)
    print('LIVE guarded registration plan and full readback: passed',flush=True)
    print('LIVE selected inbound and client import: passed',flush=True)
    STAGE='real master-only cross-server user creation'
    local,_=inbound(master,'Lab-Master')
    # Fixtures remain loopback-only; turn on both chosen listeners for the test.
    master.request('inbounds/setEnable/'+str(local),{'enable':True})
    worker.request('inbounds/setEnable/'+str(one),{'enable':True})
    for _ in range(45):
        try:
            before=cluster.capture(master.api,worker.api,lab=True)
            if before['master'][1][remote[0]['id']]['enable'] is True:
                break
        except (cluster.ClusterError,registration.nodes.NodeError,users.UserError,inv.InventoryError,boot.ClientError):
            pass
        time.sleep(1)
    else:
        raise RuntimeError('cluster fixture not synchronized')
    selected=sorted([local,remote[0]['id']])
    body=boot.payload('labglobal',selected,['trojan'],3,0,'never',1)
    cluster.precheck(before,'labglobal','add',body['client'],selected)
    def run(before,op,expected,target):
        return cluster.mutations(master.user,before,'labglobal',op,expected,target,
            lambda o,e,t:cluster.verify_result(master.api,worker.api,before,'labglobal',o,e,t,lab=True))
    after=run(before,'add',body['client'],selected)
    check(cluster.quota_report(after,'labglobal')['quota_bytes']==3*1024**3,'shared policy mismatch')
    STAGE='real cross-server quota update and disable'
    after=run(after,'edit',{'totalGB':4*1024**3},selected)
    after=run(after,'disable',{'enable':False},selected)
    check(after['bu']['labglobal']['client']['enable'] is False,'worker not disabled')
    after=run(after,'enable',{'enable':True},selected)
    STAGE='real worker permission revocation and restoration'
    after=run(after,'permissions',{},[local])
    check('labglobal' not in after['bu'] or not users.links(after['bu']['labglobal']),'worker inbound authorization not revoked')
    print('LIVE worker detach leaves account record='+str('labglobal' in after['bu']).lower()+'; zero inbound memberships',flush=True)
    after=run(after,'permissions',{},selected)
    check(users.links(after['bu']['labglobal'])==[one],'worker authorization not restored')
    print('LIVE master-only cross-server create/quota/disable/enable/revoke/attach: passed',flush=True)
    STAGE='node delete protection and disable'
    master.request('nodes/del/'+str(ident),denied=True)
    master.request('nodes/setEnable/'+str(ident),{'enable':False})
    row=next(x for x in master.api.get('nodes/list') if x['id']==ident)
    check(row['enable'] is False,'node disable readback mismatch')
    check({r['id'] for r in worker.api.get('inbounds/options')}=={one,two},'worker fixtures changed')
    print('LIVE attached-node delete refusal and disable: passed',flush=True)


def main():
    global STAGE
    check(os.environ.get('GITHUB_ACTIONS')=='true' and
          os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
          'requires disposable GitHub-hosted runner, never a VPS')
    temp=pathlib.Path(os.environ['RUNNER_TEMP'])
    check(temp.is_dir() and not temp.is_symlink(),'runner temp unavailable')
    os.umask(0o077)
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-contract-',dir=temp) as tmp:
        root=pathlib.Path(tmp)
        STAGE='download pinned official binary'
        archive=root/'release.tar.gz'
        panel.download(panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,panel.MAX_ARCHIVE)
        check(panel.file_sha(archive)==SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=panel.unpack(archive,unpack)
        STAGE='start two isolated panels'
        with LabPanel(source,root/'master',env) as master,LabPanel(source,root/'worker',env) as worker:
            check(users.guid(master.user)!=users.guid(worker.user),'same panel identity')
            print('LIVE two independent v3.12.0 panels started',flush=True)
            exercise(master,worker)
    print('LIVE CONTRACT CHECKS PASSED (no real proxy traffic test)',flush=True)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        # No raw API bodies, subprocess logs, paths or credentials in CI logs.
        print('LIVE CONTRACT FAILED at '+STAGE+' ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,cluster.ClusterError,registration.nodes.NodeError,users.UserError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
