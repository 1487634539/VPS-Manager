#!/usr/bin/env python3
"""Real upstream API contract lab. Only on a GitHub-hosted disposable runner.

No user-provided hosts, tokens, ports, or database paths. Never run on a VPS.
The pinned upstream archive is downloaded before launching two unprivileged
loopback-only processes. All database files, credentials and logs are ephemeral.
"""
import contextlib
import hashlib
import http.client
import http.server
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
import struct
import subprocess
import sys
import tempfile
import threading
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
    def __init__(self,source,folder,base_env,origin_port):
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
        self.origin_port=origin_port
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
            # Fixture only: allow forwarding exclusively to the ephemeral local
            # origin. No production Xray template or firewall is changed.
            template=json.loads("{\"api\":{\"services\":[\"HandlerService\",\"LoggerService\",\"StatsService\",\"RoutingService\"],\"tag\":\"api\"},\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":62789,\"protocol\":\"tunnel\",\"settings\":{\"rewriteAddress\":\"127.0.0.1\"},\"tag\":\"api\"}],\"log\":{\"access\":\"none\",\"dnsLog\":false,\"error\":\"\",\"loglevel\":\"warning\",\"maskAddress\":\"\"},\"metrics\":{\"listen\":\"127.0.0.1:11111\",\"tag\":\"metrics_out\"},\"outbounds\":[{\"protocol\":\"blackhole\",\"settings\":{},\"tag\":\"blocked\"},{\"protocol\":\"freedom\",\"settings\":{},\"tag\":\"direct\"}],\"policy\":{\"levels\":{\"0\":{\"statsUserDownlink\":true,\"statsUserUplink\":true}},\"system\":{\"statsInboundDownlink\":true,\"statsInboundUplink\":true,\"statsOutboundDownlink\":false,\"statsOutboundUplink\":false}},\"routing\":{\"domainStrategy\":\"AsIs\",\"rules\":[{\"inboundTag\":[\"api\"],\"outboundTag\":\"api\",\"type\":\"field\"},{\"ip\":[\"127.0.0.1\"],\"port\":\"ORIGIN_PORT\",\"outboundTag\":\"direct\",\"type\":\"field\"}]},\"stats\":{}}")
            template['inbounds'][0]['port']=port()
            template['metrics']['listen']='127.0.0.1:'+str(port())
            template['routing']['rules'][1]['port']=str(self.origin_port)
            # Xray Freedom has its own default private-IP block independent of
            # routing. Explicitly allow just the fixture's loopback destination.
            template['outbounds'][1]['settings']['finalRules']=[
                {'action':'allow','ip':['127.0.0.1'],'port':str(self.origin_port)},
                {'action':'block'}]
            db.execute("DELETE FROM settings WHERE key='xrayTemplateConfig'")
            db.execute("INSERT INTO settings(key,value) VALUES ('xrayTemplateConfig',?)",(json.dumps(template),))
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
        check(re.fullmatch(r'(?:inbounds/(?:add|setEnable/[0-9]+|update/[0-9]+)|nodes/(?:add|setEnable/[0-9]+|del/[0-9]+|test|update/[0-9]+))',path),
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
    body.update(port=port(),listen='127.0.0.1',remark=label,
                shareAddrStrategy='node',shareAddr='')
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



PAYLOAD=b'VPS-Manager isolated test\n'*(256*1024//26)
PAYLOAD=PAYLOAD.ljust(256*1024,b'.')
assert len(PAYLOAD)==256*1024


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with self.server.seen_lock:
            self.server.seen.add(self.path)
            self.server.requests[self.path]=self.server.requests.get(self.path,0)+1
        payload=b'probe' if self.path.startswith('/probe/') else PAYLOAD
        self.send_response(200)
        self.send_header('Content-Length',str(len(payload)))
        # Independent origin-side accounting. Header bytes are counted before
        # BaseHTTPRequestHandler appends the terminating CRLF and flushes.
        header_bytes=sum(map(len,self._headers_buffer))+2
        self.end_headers()
        # Count bytes accepted by the origin socket, including partial writes.
        # A socket send is not proof that the client consumed those bytes.
        sent=0
        try:
            while sent<len(payload):
                n=self.connection.send(memoryview(payload)[sent:])
                if n<=0:
                    break
                sent+=n
        except (BrokenPipeError,ConnectionResetError):
            pass
        finally:
            with self.server.seen_lock:
                self.server.wire[self.path]=(header_bytes,sent)

    def log_message(self,*args):
        pass


@contextlib.contextmanager
def origin():
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Origin) as server:
        server.seen=set()
        server.seen_lock=threading.Lock()
        server.requests={}
        server.wire={}
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def trojan(p,inbound_id,password,server,*,allowed):
    """Real TLS/Trojan TCP request; no external destination or client binary."""
    row=next(r for r in p.api.get('inbounds/options') if r['id']==inbound_id)
    dest=server.server_address[1]
    path=('/' if allowed else '/probe/')+secrets.token_hex(16)
    request=('GET '+path+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode()
    frame=(hashlib.sha224(password.encode()).hexdigest().encode()+b'\r\n'
           +b'\x01\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',dest)+b'\r\n'+request)
    context=ssl.create_default_context(cafile=str(p.folder/'fullchain.pem'))
    context.set_alpn_protocols(['http/1.1'])
    success=False
    expected=PAYLOAD if allowed else b'probe'
    # TLS verification failure is not evidence of authorization denial.
    # Xray may briefly reopen an enabled listener during a confirmed config
    # update. Refusal is neither successful authorization nor denial evidence.
    # Retry only before any TLS or application bytes were sent.
    deadline=time.monotonic()+15
    while True:
        try:
            raw=socket.create_connection(('127.0.0.1',row['port']),timeout=5)
            break
        except ConnectionRefusedError:
            if time.monotonic()>=deadline:
                raise
            time.sleep(0.25)
    with raw:
        with context.wrap_socket(raw,server_hostname=DOMAIN) as tls:
            try:
                tls.sendall(frame)
                response=http.client.HTTPResponse(tls)
                try:
                    response.begin()
                    success=response.status==200 and response.read(len(expected)+1)==expected
                finally:
                    response.close()
            except (OSError,http.client.HTTPException) as exc:
                if allowed:
                    raise RuntimeError('authorized tunnel failed: '+type(exc).__name__+
                                       '; origin reached='+str(path in server.seen)) from None
    if allowed:
        check(success and path in server.seen,'authorized payload did not traverse tunnel')
    else:
        check(not success and path not in server.seen,'unauthorized request reached origin')


def usage(p,email):
    d=p.user.read('detail',email)
    return inv.integer(d.get('usedTraffic'))


def await_usage(p,email,minimum,timeout=90):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        value=usage(p,email)
        if value>=minimum:
            return value
        time.sleep(1)
    raise RuntimeError('traffic accounting deadline exceeded: observed='+str(value)+' required='+str(minimum))


def data_plane(master,worker,local,one,selected,after,server):
    global STAGE
    STAGE='actual two-node Trojan access and isolation'
    global_password=after['au']['labglobal']['client']['password']
    # Both endpoints must be genuinely usable, not just API-enabled.
    STAGE='actual authorized Trojan master tunnel'
    trojan(master,local,global_password,server,allowed=True)
    STAGE='actual authorized Trojan worker tunnel'
    trojan(worker,one,global_password,server,allowed=True)
    STAGE='actual local-only access isolation'
    body=boot.payload('lablocal',[local],['trojan'],0,0,'never',1)
    def add(before,body,ids):
        email=body['client']['email']
        cluster.precheck(before,email,'add',body['client'],ids)
        return cluster.mutations(master.user,before,email,'add',body['client'],ids,
            lambda o,e,t:cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
    after=add(after,body,[local])
    pw=body['client']['password']
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=False)
    trojan(worker,one,global_password,server,allowed=True)
    print('LIVE Trojan local-only user denied on worker; authorized controls passed',flush=True)

    STAGE='actual aggregate usage and shared quota exhaustion'
    body=boot.payload('labmeter',selected,['trojan'],1,0,'never',1)
    body['client']['totalGB']=640*1024
    after=add(after,body,selected)
    pw=body['client']['password']
    size=len(PAYLOAD)
    check(usage(master,'labmeter')==0,'fresh meter not zero')
    trojan(master,local,pw,server,allowed=True)
    first=await_usage(master,'labmeter',size)
    check(first<size+16*1024,'local count exceeded expected traffic')
    trojan(worker,one,pw,server,allowed=True)
    second=await_usage(master,'labmeter',2*size)
    check(second<2*size+32*1024,'worker traffic counted more than expected')
    check(second<body['client']['totalGB'],'quota exhausted before combined threshold')
    # A third transfer crosses the shared cap, while neither physical node
    # alone has transferred the quota. Poll only, never fake traffic in SQLite.
    trojan(worker,one,pw,server,allowed=True)
    third=await_usage(master,'labmeter',3*size)
    check(third<3*size+48*1024,'combined count exceeded expected traffic')
    STAGE='actual exhausted quota denies both endpoints'
    # Upstream enforcement is eventual; configuration enable flags alone
    # cannot establish denial. Wait for the master/worker data planes.
    deadline=time.monotonic()+65
    # Denial attempts request only a few bytes, never another bulk transfer.
    # This prevents a delayed global check from exhausting a local quota.
    while True:
        try:
            trojan(master,local,pw,server,allowed=False)
            trojan(worker,one,pw,server,allowed=False)
            break
        except RuntimeError:
            if time.monotonic()>=deadline:
                raise
            time.sleep(5)
    trojan(master,local,global_password,server,allowed=True)
    trojan(worker,one,global_password,server,allowed=True)
    print('LIVE measured aggregate traffic and eventual quota denial on both nodes: passed',flush=True)


def await_denied(p,inbound_id,password,server,timeout=45):
    deadline=time.monotonic()+timeout
    while True:
        try:
            trojan(p,inbound_id,password,server,allowed=False)
            return
        except RuntimeError:
            if time.monotonic()>=deadline:
                raise
            time.sleep(2)


def synchronized(master,worker,timeout=60):
    deadline=time.monotonic()+timeout
    while True:
        try:
            return cluster.capture(master.api,worker.api,lab=True)
        except (cluster.ClusterError,registration.nodes.NodeError,users.UserError,inv.InventoryError,boot.ClientError):
            if time.monotonic()>=deadline:
                raise
            time.sleep(1)


def lifecycle(master,worker,local,one,selected,server):
    global STAGE
    STAGE='real expiry and renewal'
    before=synchronized(master,worker)
    body=boot.payload('labexpiry',selected,['trojan'],0,0,'never',1)
    body['client']['expiryTime']=int(time.time()*1000)+35000
    email=body['client']['email']
    def run(before,op,expected,target):
        return cluster.mutations(master.user,before,email,op,expected,target,
            lambda o,e,t:cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
    after=run(before,'add',body['client'],selected)
    pw=body['client']['password']
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    # An expiration test must not count a pre-expiry denial as success.
    time.sleep(max(0,body['client']['expiryTime']/1000-time.time())+1)
    await_denied(master,local,pw,server)
    await_denied(worker,one,pw,server)
    control=after['au']['labglobal']['client']['password']
    trojan(master,local,control,server,allowed=True)
    trojan(worker,one,control,server,allowed=True)
    STAGE='real renewal restores access'
    after=synchronized(master,worker)
    after=run(after,'edit',{'expiryTime':int(time.time()*1000)+3600000,'enable':True},selected)
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    print('LIVE expiry denies both nodes and renewal restores access: passed',flush=True)

    STAGE='real pause and resume node sync'
    ident=after['node']
    paused=cluster.sync_mutation(master.api,worker.api,after,pause=True,lab=True)
    check(cluster.baseline(paused)==cluster.baseline(after),'pause altered config')
    # Node management suspension is not proxy service suspension.
    trojan(worker,one,control,server,allowed=True)
    try:
        cluster.capture(master.api,worker.api,lab=True)
    except cluster.ClusterError:
        pass
    else:
        raise RuntimeError('cluster write guard accepted disabled node')
    resumed=cluster.sync_mutation(master.api,worker.api,paused,pause=False,lab=True)
    check(cluster.baseline(resumed)==cluster.baseline(after),'resume altered config')
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    print('LIVE management pause preserves worker data plane and resume preserves configuration: passed',flush=True)


def reset_restore_lifecycle(master,worker,local,one,selected,server):
    global STAGE
    STAGE='explicit depleted quota reset and restore'
    before=synchronized(master,worker)
    email='labmeter'
    expected={'enable':True}
    cluster.precheck(before,email,'reset-restore',expected,selected)
    after=cluster.mutations(master.user,before,email,'reset-restore',expected,selected,
        lambda o,e,t:cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
    pw=after['au'][email]['client']['password']
    check(usage(master,email)==0 and usage(worker,email)==0,'restored quota counters nonzero')
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    await_usage(master,email,2*len(PAYLOAD))
    print('LIVE explicit depleted quota reset restores access and fresh counters: passed',flush=True)


def reset_delete_lifecycle(master,worker,local,one,selected,server):
    global STAGE
    STAGE='real shared reset preserves manual disable'
    before=synchronized(master,worker)
    email='labreset'
    body=boot.payload(email,selected,['trojan'],1,0,'never',1)
    def run(before,op,expected,target):
        cluster.precheck(before,email,op,expected,target)
        return cluster.mutations(master.user,before,email,op,expected,target,
            lambda o,e,t:cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
    after=run(before,'add',body['client'],selected)
    pw=body['client']['password']
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    await_usage(master,email,2*len(PAYLOAD))
    after=run(synchronized(master,worker),'disable',{'enable':False},selected)
    await_denied(master,local,pw,server)
    await_denied(worker,one,pw,server)
    after=run(after,'reset',{},selected)
    # Give upstream heartbeat another chance to reintroduce stale counts.
    time.sleep(12)
    after=synchronized(master,worker)
    check(usage(master,email)==0 and usage(worker,email)==0,'reset count reappeared')
    trojan(master,local,pw,server,allowed=False)
    trojan(worker,one,pw,server,allowed=False)
    after=run(after,'enable',{'enable':True},selected)
    trojan(master,local,pw,server,allowed=True)
    trojan(worker,one,pw,server,allowed=True)
    await_usage(master,email,2*len(PAYLOAD))
    print('LIVE shared reset preserves disabled state and fresh accounting: passed',flush=True)
    STAGE='real full client deletion'
    after=run(synchronized(master,worker),'disable',{'enable':False},selected)
    await_denied(master,local,pw,server)
    await_denied(worker,one,pw,server)
    after=run(after,'delete',{},[])
    check(email not in after['au'] and email not in after['bu'],'deleted user remains')
    trojan(master,local,pw,server,allowed=False)
    trojan(worker,one,pw,server,allowed=False)
    control=after['au']['labglobal']['client']['password']
    trojan(master,local,control,server,allowed=True)
    trojan(worker,one,control,server,allowed=True)
    print('LIVE complete cross-node client deletion and denial: passed',flush=True)


def outage_lifecycle(master,worker,local,one,server):
    global STAGE
    STAGE='actual worker management outage and recovery'
    before=synchronized(master,worker)
    # Stop only the disposable panel process, not its Xray child.
    # This simulates an unresponsive management API, not packet loss.
    pw=before['au']['labglobal']['client']['password']
    prior=usage(master,'labglobal')
    os.kill(worker.process.pid,signal.SIGSTOP)
    try:
        try:
            cluster.capture(master.api,worker.api,lab=True)
        except (inv.InventoryError,users.UserError,cluster.ClusterError,registration.nodes.NodeError):
            pass
        else:
            raise RuntimeError('unresponsive worker accepted by cluster guard')
        # Local data plane must remain available.
        trojan(master,local,pw,server,allowed=True)
    finally:
        os.kill(worker.process.pid,signal.SIGCONT)
    after=synchronized(master,worker,timeout=90)
    check(cluster.baseline(after)==cluster.baseline(before),'outage recovery altered configuration')
    trojan(worker,one,pw,server,allowed=True)
    await_usage(master,'labglobal',prior+2*len(PAYLOAD))
    print('LIVE unresponsive management API blocked writes, recovered unchanged: passed',flush=True)


def exercise(master,worker,server):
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
    data_plane(master,worker,local,one,selected,after,server)
    reset_restore_lifecycle(master,worker,local,one,selected,server)
    lifecycle(master,worker,local,one,selected,server)
    reset_delete_lifecycle(master,worker,local,one,selected,server)
    outage_lifecycle(master,worker,local,one,server)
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
        with origin() as server, LabPanel(source,root/'master',env,server.server_address[1]) as master, LabPanel(source,root/'worker',env,server.server_address[1]) as worker:
            check(users.guid(master.user)!=users.guid(worker.user),'same panel identity')
            print('LIVE two independent v3.12.0 panels started',flush=True)
            exercise(master,worker,server)
    print('LIVE CONTRACT CHECKS PASSED (Trojan loopback data plane only)',flush=True)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        # No raw API bodies, subprocess logs, paths or credentials in CI logs.
        print('LIVE CONTRACT FAILED at '+STAGE+' ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,cluster.ClusterError,registration.nodes.NodeError,users.UserError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
