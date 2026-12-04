#!/usr/bin/env python3
"""Isolated, real Mihomo client smoke test per protocol. Never use on a VPS."""
import base64
import contextlib
import gzip
import sqlite3
import http.client
import json
import os
import pathlib
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import uuid

import panel_contract_lab as lab

MIHOMO_URL='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-compatible-v1.19.34.gz'
MIHOMO_SHA='2763f5b414527f7baf6dc57e3f82f3ab561eedf34bfd7c2f2cde1f7e592efe06'
PROTOCOLS=('vless','hysteria','tuic','trojan')
STAGE='guard'


@contextlib.contextmanager
def process(args,env,cwd,log=None):
    # No raw logs, configs or secrets in CI artifacts.
    with subprocess.Popen([str(x) for x in args],env=env,cwd=cwd,
                          stdout=log or subprocess.DEVNULL,stderr=subprocess.STDOUT) as p:
        try:
            yield p
        finally:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


def ready(p,port,timeout=15):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        lab.check(p.poll() is None,'fixture process exited')
        try:
            with socket.create_connection(('127.0.0.1',port),timeout=1):
                return
        except OSError:
            time.sleep(.2)
    raise RuntimeError('fixture listener not ready')


def keys(p):
    private=p.folder/'reality-key.der'
    public=p.folder/'reality-public.der'
    pfx=['openssl']
    lab.command(pfx+['genpkey','-algorithm','X25519','-outform','DER','-out',private],p.env,p.folder)
    lab.command(pfx+['pkey','-inform','DER','-in',private,'-pubout','-outform','DER','-out',public],p.env,p.folder)
    def raw(path,prefix):
        data=path.read_bytes()
        lab.check(data.startswith(bytes.fromhex(prefix)) and len(data)==len(bytes.fromhex(prefix))+32,'X25519 DER shape unexpected')
        return base64.urlsafe_b64encode(data[-32:]).decode().rstrip('=')
    return raw(private,'302e020100300506032b656e04220420'),raw(public,'302a300506032b656e032100')


def udp_port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


def fixture(p,protocol,decoy,*,email='labclient'):
    pair=keys(p) if protocol=='vless' else ('a'*43,'b'*43)
    short=secrets.token_hex(8)
    body=next(x for x in lab.drafts.payloads('Lab',lab.DOMAIN,'target.lab.test',p.folder,pair,short)
              if x['protocol']==protocol)
    dest_port=udp_port() if protocol in ('hysteria','tuic') else lab.port()
    body.update(port=dest_port,listen='127.0.0.1',remark='Lab-'+protocol,
                shareAddrStrategy='node',shareAddr='')
    if protocol=='tuic':
        body['settings']['server']['log_level']='debug'
    if protocol=='vless':
        reality=body['streamSettings']['realitySettings']
        reality.update(target='127.0.0.1:'+str(decoy),serverNames=[lab.DOMAIN])
    row=p.request('inbounds/add',body)
    ident=lab.inv.integer(row['id'],1)
    p.request('inbounds/setEnable/'+str(ident),{'enable':False})
    record=lab.boot.payload(email,[ident],[protocol],1,0,'never',1)
    before=lab.users.snapshot(p.user)
    p.user.write('add',email,record)
    lab.users.verify_change(p.user,before,email,'add',record['client'],[ident],None)
    p.request('inbounds/setEnable/'+str(ident),{'enable':True})
    actual=p.user.read('detail',email)['client']
    proxy={'name':'LAB','type':{'hysteria':'hysteria2'}.get(protocol,protocol),
           'server':'127.0.0.1','port':dest_port,'udp':True}
    if protocol=='vless':
        proxy.update(uuid=actual['uuid'],flow=lab.boot.FLOW,tls=True,network='tcp',
                     servername=lab.DOMAIN,**{'client-fingerprint':'chrome',
                     'reality-opts':{'public-key':pair[1],'short-id':short,'support-x25519mlkem768':True}})
    else:
        proxy.update(sni=lab.DOMAIN,fingerprint=p.pin,**{'skip-cert-verify':False})
        if protocol=='hysteria':
            proxy.update(password=actual['auth'],alpn=['h3'])
        elif protocol=='tuic':
            proxy.update(uuid=actual['uuid'],password=actual['password'],alpn=['h3'],**{'reduce-rtt':False},
                         **{'udp-relay-mode':'native','congestion-controller':'bbr'})
        else:
            proxy.update(password=actual['password'],alpn=['http/1.1'])
    return ident,proxy


def download_client(root):
    packed=root/'mihomo.gz'
    lab.panel.download(MIHOMO_URL,packed,80*1024*1024)
    lab.check(lab.panel.file_sha(packed)==MIHOMO_SHA,'Mihomo archive SHA256 mismatch')
    binary=root/'mihomo'
    with gzip.open(packed,'rb') as src,binary.open('wb') as dst:
        remaining=150*1024*1024
        while chunk:=src.read(1024*1024):
            remaining-=len(chunk)
            lab.check(remaining>=0,'Mihomo unpacked limit exceeded')
            dst.write(chunk)
    binary.chmod(0o700)
    return binary


def exact_read(sock,n):
    result=bytearray()
    while len(result)<n:
        part=sock.recv(n-len(result))
        if not part:
            raise OSError('SOCKS connection closed')
        result.extend(part)
    return bytes(result)


def single_request(listen,server,token,expected,*,timeout=8):
    # SOCKS5, exactly one HTTP request per attempt; no hidden HTTP proxy retry.
    with socket.create_connection(('127.0.0.1',listen),timeout=timeout) as sock:
        sock.sendall(b'\x05\x01\x00')
        lab.check(exact_read(sock,2)==b'\x05\x00','local SOCKS negotiation failed')
        sock.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',server.server_address[1]))
        header=exact_read(sock,4)
        if header[0]!=5 or header[1]!=0:
            return False
        if header[3]==1:
            exact_read(sock,4)
        elif header[3]==4:
            exact_read(sock,16)
        elif header[3]==3:
            exact_read(sock,exact_read(sock,1)[0])
        else:
            raise RuntimeError('local SOCKS address type invalid')
        exact_read(sock,2)
        sock.sendall(('GET '+token+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode())
        response=http.client.HTTPResponse(sock)
        try:
            response.begin()
            return response.status==200 and response.read(len(expected)+1)==expected
        finally:
            response.close()


def wire_evidence(server,paths):
    with server.seen_lock:
        counts=[server.requests.get(t,0) for t in paths]
        wire=[server.wire.get(t) for t in paths]
    return {'attempts':len(paths),'origin_requests':sum(counts),
            'completed_records':sum(v is not None for v in wire),
            'http_header':sum(v[0] for v in wire if v is not None),
            'http_body':sum(v[1] for v in wire if v is not None),
            'http_upload':sum(len(('GET '+t+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode())*n
                              for t,n in zip(paths,counts))}


def one_bulk_tuic(listen,server):
    """Only readiness probes may repeat. Never replay a measured bulk request."""
    probes=[]
    deadline=time.monotonic()+45
    while True:
        path='/probe/'+secrets.token_hex(16)
        probes.append(path)
        try:
            good=single_request(listen,server,path,b'probe',timeout=8)
        except (OSError,http.client.HTTPException):
            good=False
        if good:
            break
        if time.monotonic()>=deadline or len(probes)>=12:
            print('LAB TUIC readiness evidence '+json.dumps(wire_evidence(server,probes),sort_keys=True),flush=True)
            raise RuntimeError('TUIC authenticated readiness did not succeed')
        time.sleep(1)
    # The authenticated probe has exactly five body bytes. Use the same real
    # Mihomo process and credential, but a fresh connection for the bulk test.
    # No retry even if a bulk connection fails before the origin is observed.
    token='/'+secrets.token_hex(16)
    try:
        good=single_request(listen,server,token,lab.PAYLOAD,timeout=30)
    except (OSError,http.client.HTTPException):
        good=False
    for _ in range(200):
        bulk=wire_evidence(server,[token])
        if bulk['completed_records']:
            break
        time.sleep(.01)
    probe=wire_evidence(server,probes)
    print('LAB TUIC readiness evidence '+json.dumps(probe,sort_keys=True),flush=True)
    print('LAB TUIC single bulk evidence '+json.dumps(bulk,sort_keys=True),flush=True)
    lab.check(good and bulk['origin_requests']==1 and bulk['completed_records']==1
              and bulk['http_body']==len(lab.PAYLOAD),'TUIC single bulk request incomplete or duplicated; no replay')
    lab.check(probe['origin_requests']<=len(probes) and probe['http_body']<=5*len(probes),
              'TUIC readiness probe unexpectedly duplicated')
    return dict(bulk,readiness=probe)


def fetch(p,binary,proxy,server,*,allowed):
    """A real client process; only request the ephemeral HTTP origin."""
    with tempfile.TemporaryDirectory(dir=p.folder) as tmp:
        folder=pathlib.Path(tmp)
        listen=lab.port()
        config={'mixed-port':listen,'bind-address':'127.0.0.1','allow-lan':False,
                'mode':'rule','log-level':'debug','ipv6':False,
                'proxies':[proxy],'rules':['MATCH,LAB']}
        path=folder/'config.yaml'
        path.write_text(json.dumps(config))
        env=dict(p.env,DISABLE_EMBED_CA='true',SSL_CERT_FILE=str(p.folder/'fullchain.pem'))
        with (folder/'client.log').open('w+b') as log, process([binary,'-d',folder,'-f',path],env,folder,log) as client:
            ready(client,listen)
            if allowed and proxy['type']=='tuic':
                return one_bulk_tuic(listen,server)
            # Only retry positive reads with independent paths; never write APIs here.
            until=time.monotonic()+45 if allowed else time.monotonic()
            attempts=[]
            while True:
                token=('/' if allowed else '/probe/')+secrets.token_hex(16)
                attempts.append(token)
                good=False
                try:
                    good=single_request(listen,server,token,lab.PAYLOAD if allowed else b'probe')
                except (OSError,http.client.HTTPException):
                    pass
                if not allowed:
                    lab.check(not good and token not in server.seen,'unauthorized client reached origin')
                    lab.check(client.poll() is None,'client crashed instead of denying request')
                    return
                if good and token in server.seen:
                    lab.check(server.requests.get(token)==1,'origin received duplicate request')
                    # Capture independent origin wire evidence; no payload, path,
                    # account or credential enters stdout. The response may be
                    # read by the client before the origin thread records its write.
                    for _ in range(100):
                        with server.seen_lock:
                            wire=server.wire.get(token)
                            counts=[server.requests.get(t,0) for t in attempts]
                        if wire is not None:
                            break
                        time.sleep(.01)
                    if wire is None or wire[1]!=len(lab.PAYLOAD) or sum(counts)!=1:
                        print('LAB origin failed evidence '+json.dumps(wire_evidence(server,attempts),sort_keys=True),flush=True)
                    lab.check(wire is not None and wire[1]==len(lab.PAYLOAD) and sum(counts)==1,
                              'origin wire evidence incomplete or duplicate request')
                    request_bytes=len(('GET '+token+' HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n').encode())
                    return {'attempts':len(attempts),'origin_requests':sum(counts),
                            'http_upload':request_bytes,'http_header':wire[0],'http_body':wire[1]}
                lab.check(token not in server.seen,'origin reached but response failed; do not retry bulk traffic')
                if time.monotonic()>=until:
                    # Emit only fixed diagnostic categories, never raw logs or secrets.
                    log.flush()
                    log.seek(0)
                    data=log.read(1024*1024).decode(errors='replace').lower()
                    p.log.flush()
                    paneldata=(p.folder/'panel.log').read_bytes()[-1024*1024:].decode(errors='replace').lower()
                    patterns=('reality','certificate','handshake','timeout','connection refused',
                              'authentication','invalid user','relay','blocked','no route',
                              'failed to start','failed to listen','failed to dial','eof','socks','quic','relay unavailable','authentication failed','certificate verification','invalid connection','invalid reality','target sent incorrect','connection reset','deadline','dial tcp','connect error')
                    print('Mihomo diagnostic categories: '+','.join(x for x in patterns if x in data),flush=True)
                    print('Panel diagnostic categories: '+','.join(x for x in patterns if x in paneldata),flush=True)
                    raise RuntimeError('authorized Mihomo request did not reach origin')
                time.sleep(1)


def accounting_diagnostic(master,worker,email):
    # Read-only SQLite diagnostics on disposable lab DBs. No identifiers,
    # tokens, settings, user records or secret values are printed.
    for label,p in (('master',master),('worker',worker)):
        try:
            with contextlib.closing(sqlite3.connect((p.db/'x-ui.db').as_uri()+'?mode=ro',uri=True,timeout=3)) as db:
                for table in ('client_traffics','node_client_traffics','tuic_traffic_receipts','xray_traffic_receipts'):
                    cols={r[1] for r in db.execute('PRAGMA table_info('+table+')')}
                    fields=[k for k in ('inbound_id','node_id','up','down','all_time') if k in cols]
                    if 'email' in cols and fields:
                        rows=db.execute('SELECT '+','.join(fields)+' FROM '+table+' WHERE email=?',(email,)).fetchall()
                        print('LAB accounting rows '+label+' '+table+' '+str(fields)+' '+str(rows),flush=True)
                    elif cols:
                        print('LAB accounting table '+label+' '+table+' count='+str(db.execute('SELECT count(*) FROM '+table).fetchone()[0]),flush=True)
        except (OSError,sqlite3.Error):
            print('LAB accounting database read unavailable '+label,flush=True)


def exercise(p,protocol,binary,server):
    global STAGE
    decoy=lab.port()
    args=['openssl','s_server','-accept','127.0.0.1:'+str(decoy),'-cert',p.folder/'fullchain.pem',
          '-key',p.folder/'privkey.pem','-tls1_3','-alpn','h2,http/1.1','-www','-groups','X25519MLKEM768:X25519:P-256']
    with process(args,p.env,p.folder) as proc:
        ready(proc,decoy)
        STAGE='create protocol inbound and user'
        ident,proxy=fixture(p,protocol,decoy)
        STAGE='authorized actual client'
        fetch(p,binary,proxy,server,allowed=True)
        # Wrong credential while the same listener and valid client remain usable.
        bad=dict(proxy)
        if protocol in ('vless','tuic'):
            bad['uuid']=str(uuid.uuid4())
        else:
            bad['password']=secrets.token_hex(24)
        STAGE='wrong credential rejected'
        fetch(p,binary,bad,server,allowed=False)
        fetch(p,binary,proxy,server,allowed=True)
        STAGE='real user disable and enable'
        lab.edit(p,'labclient',{'enable':False})
        fetch(p,binary,proxy,server,allowed=False)
        lab.edit(p,'labclient',{'enable':True})
        fetch(p,binary,proxy,server,allowed=True)
        STAGE='actual traffic accounting'
        lab.await_usage(p,'labclient',len(lab.PAYLOAD))
        print('LIVE MIHOMO '+protocol+': authentication, denial, disable/enable, traffic passed',flush=True)


def with_credentials(proxy,record,protocol):
    out=dict(proxy)
    if protocol in ('vless','tuic'):
        out['uuid']=record['uuid']
    if protocol in ('tuic','trojan'):
        out['password']=record['password']
    if protocol=='hysteria':
        out['password']=record['auth']
    return out


def cross_node(master,worker,protocol,binary,server):
    global STAGE
    STAGE='cross-node fixture'
    # Both sides have an independent, real protocol listener and initial account.
    with contextlib.ExitStack() as stack:
        fixtures=[]
        # TUIC's native SOCKS bridge allocates by local inbound ID. The
        # two lab panels share a runner, unlike real independent VPSs.
        # Reserve ID 1 on the worker to avoid a false port conflict.
        if protocol=='tuic':
            lab.inbound(worker,'Lab-Disabled-Port-Reservation')
        for p,email in ((master,'labmaster'),(worker,'labworker')):
            decoy=lab.port()
            args=['openssl','s_server','-accept','127.0.0.1:'+str(decoy),
                  '-cert',p.folder/'fullchain.pem','-key',p.folder/'privkey.pem',
                  '-tls1_3','-alpn','h2,http/1.1','-www','-groups','X25519MLKEM768:X25519:P-256']
            proc=stack.enter_context(process(args,p.env,p.folder))
            ready(proc,decoy)
            fixtures.append(fixture(p,protocol,decoy,email=email))
        (local,mp),(wi,wp)=fixtures
        tag=next(r['tag'] for r in worker.api.get('inbounds/options') if r['id']==wi)
        plan=lab.registration.prepare(master.api,worker.api,[tag])
        body={'name':'lab-edge','remark':'','scheme':'https','address':'127.0.0.1',
              'port':worker.port,'basePath':'/'+worker.path+'/','apiToken':worker.token,
              'enable':True,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
              'pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],
              'outboundTag':''}
        node=master.request('nodes/add',body)['id']
        lab.registration.verify_sync(master.api,worker.api,plan,node,'lab-edge',allow_lab=True)
        before=lab.synchronized(master,worker)
        target=sorted([local,before['mapping'][wi]])
        STAGE='cross-node authorized and unauthorized users'
        fetch(master,binary,mp,server,allowed=True)
        local_record=before['au']['labmaster']['client']
        fetch(worker,binary,with_credentials(wp,local_record,protocol),server,allowed=False)
        fetch(worker,binary,wp,server,allowed=True)
        # Drain traffic from control users before taking the write baseline.
        lab.await_usage(master,'labmaster',len(lab.PAYLOAD))
        lab.await_usage(master,'labworker',len(lab.PAYLOAD))
        before=lab.synchronized(master,worker)
        email='labshared'
        body=lab.boot.payload(email,target,[protocol],1,0,'never',1)
        body['client']['totalGB']=640*1024
        lab.cluster.precheck(before,email,'add',body['client'],target)
        after=lab.cluster.mutations(master.user,before,email,'add',body['client'],target,
            lambda o,e,t:lab.cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
        record=after['au'][email]['client']
        m=with_credentials(mp,record,protocol)
        w=with_credentials(wp,record,protocol)
        STAGE='cross-node shared traffic accumulation'
        lab.check(lab.usage(master,email)==0 and lab.usage(worker,email)==0,'fresh shared user counters nonzero')
        trace=fetch(master,binary,m,server,allowed=True)
        print('LAB origin wire step 1 '+json.dumps(trace,sort_keys=True),flush=True)
        size=len(lab.PAYLOAD)
        first=lab.await_usage(master,email,size)
        print('LAB measured bytes step 1: master='+str(first)+' worker='+str(lab.usage(worker,email))+' payload='+str(1*size),flush=True)
        if first>=size+16*1024:
            accounting_diagnostic(master,worker,email)
            # Observe the native per-inbound and per-client breakdown without
            # changing traffic, retrying the bulk request or loosening limits.
            for label,p in (('master',master),('worker',worker)):
                d=p.user.read('detail',email)
                print('LAB accounting diagnostic '+label+' used='+str(d.get('usedTraffic'))+' links='+str(lab.users.links(d)),flush=True)
                for row in p.api.get('inbounds/options'):
                    full=lab.registration.snap(p.api,remote=(p is master))[1][row['id']]
                    print('LAB inbound '+label+' id='+str(row['id'])+' remote='+str(bool(full.get('nodeId')))+' up='+str(full.get('up'))+' down='+str(full.get('down')),flush=True)
        lab.check(first<size+16*1024,'local count exceeded expected traffic')
        trace=fetch(worker,binary,w,server,allowed=True)
        print('LAB origin wire step 2 '+json.dumps(trace,sort_keys=True),flush=True)
        second=lab.await_usage(master,email,2*size)
        print('LAB measured bytes step 2: master='+str(second)+' worker='+str(lab.usage(worker,email))+' payload='+str(2*size),flush=True)
        lab.check(second<2*size+32*1024,'cross-node count exceeded expected traffic')
        trace=fetch(worker,binary,w,server,allowed=True)
        print('LAB origin wire step 3 '+json.dumps(trace,sort_keys=True),flush=True)
        third=lab.await_usage(master,email,3*size)
        print('LAB measured bytes step 3: master='+str(third)+' worker='+str(lab.usage(worker,email))+' payload='+str(3*size),flush=True)
        lab.check(third<3*size+48*1024,'combined count exceeded expected traffic')
        STAGE='cross-node eventual quota denial'
        deadline=time.monotonic()+75
        while True:
            try:
                fetch(master,binary,m,server,allowed=False)
                fetch(worker,binary,w,server,allowed=False)
                break
            except RuntimeError:
                if time.monotonic()>=deadline:
                    raise
                time.sleep(2)
        fetch(master,binary,mp,server,allowed=True)
        fetch(worker,binary,wp,server,allowed=True)
        print('LIVE MIHOMO CROSS '+protocol+': authorization isolation and shared quota passed',flush=True)


def main():
    global STAGE
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and
              os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
              'requires disposable GitHub-hosted runner')
    lab.check(len(sys.argv)==2 and sys.argv[1] in PROTOCOLS,'invalid protocol')
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    lab.check(rootpath.is_dir() and not rootpath.is_symlink(),'runner temp unavailable')
    os.umask(0o077)
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-protocol-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        STAGE='download pinned binaries'
        binary=download_client(root)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as server:
            with lab.LabPanel(source,root/'panel',env,server.server_address[1]) as p:
                exercise(p,sys.argv[1],binary,server)
            with lab.LabPanel(source,root/'master',env,server.server_address[1]) as master, \
                 lab.LabPanel(source,root/'worker',env,server.server_address[1]) as worker:
                cross_node(master,worker,sys.argv[1],binary,server)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE MIHOMO FAILED at '+STAGE+' ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.users.UserError,lab.boot.ClientError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.inv.InventoryError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
