#!/usr/bin/env python3
"""Real upstream deployment-publication and dedicated-token contract.
Only runs on unprivileged GitHub-hosted disposable runners; all addresses local.
"""
import os
import pathlib
import re
import sys
import tempfile
import time
import threading
import socket
import contextlib
import subprocess
import json

import panel_contract_lab as lab
import deploy_wizard as wizard
import worker_entry as worker
import cluster_transition as transition
import online_subscription as online
import public_entry as public


def exercise(panel,origin):
    selected,_=lab.inbound(panel,'deployment-selected')
    excluded,_=lab.inbound(panel,'deployment-excluded')
    lab.create(panel,'deployment-user',selected)
    panel.request('inbounds/setEnable/'+str(selected),{'enable':True})
    before=lab.registration.snap(panel.api)
    lab.check(before[1][selected]['excludeFromSub'] is True,'selected unexpectedly published')
    lab.check(before[1][excluded]['excludeFromSub'] is True,'excluded unexpectedly published')
    after=wizard.publish_inbound(panel.api,before,selected)
    lab.check(after[1][selected]['excludeFromSub'] is False,'selected publication not confirmed')
    lab.check(after[1][excluded]['excludeFromSub'] is True,'excluded was published')
    detail=lab.users.detail(panel.user,'deployment-user',after)
    lab.check(lab.users.links(detail)==[selected],'authorization changed')
    lab.boot.wait_listener(('tcp',after[1][selected]['port']),attempts=20)
    lab.trojan(panel,selected,detail['client']['password'],origin,allowed=True)
    print('LIVE selected publication preserved authorization and actual Trojan data plane',flush=True)

    # A running panel must accept a separately issued named admin token and
    # retain the old token. Do not print the output or either token.
    output=panel.cli('setting','-getApiToken','-tokenName','vps-manager-subscription-center','-tokenScope','admin')
    tokens=[x.partition(':')[2].strip() for x in output.splitlines() if x.startswith('apiToken:')]
    lab.check(len(tokens)==1 and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]) and tokens[0]!=panel.token,
              'dedicated admin token creation not confirmed')
    api=lab.inv.ReadAPI('https://'+lab.DOMAIN+':'+str(panel.port)+'/'+panel.path,tokens[0],True)
    api.context=panel.api.context
    expected=lab.registration.snap(panel.api)
    deadline=time.monotonic()+30
    while True:
        try:
            actual=lab.registration.snap(api)
            lab.check(lab.users.stable(actual)==lab.users.stable(expected),'dedicated token reads different state')
            lab.registration.validated_users(api,actual)
            break
        except (lab.inv.InventoryError,lab.users.UserError):
            if time.monotonic()>=deadline:
                raise
            time.sleep(1)
    lab.check(lab.users.stable(lab.registration.snap(panel.api))==lab.users.stable(expected),
              'original admin token stopped working')
    print('LIVE dedicated admin token and original token both read actual panel',flush=True)
    with worker.Relay(('127.0.0.2',0),'127.0.0.1',('127.0.0.1',panel.port)) as relay:
        thread=threading.Thread(target=relay.serve_forever,daemon=True)
        thread.start()
        try:
            with socket.create_connection(relay.server_address,timeout=3,source_address=('127.0.0.3',0)) as denied:
                lab.check(denied.recv(1)==b'','unapproved source reached relay')
            through=lab.inv.ReadAPI('https://'+lab.DOMAIN+':'+str(relay.server_address[1])+'/'+panel.path,tokens[0],True)
            through.context=panel.api.context
            through.dial_host='127.0.0.2'
            lab.check(lab.users.stable(lab.registration.snap(through))==lab.users.stable(expected),
                      'TLS relay returned different panel state')
        finally:
            relay.shutdown()
            thread.join(3)
    print('LIVE restricted worker relay preserved verified TLS/API identity; unapproved source denied',flush=True)


def custom_inbound(panel,label):
    body=lab.drafts.payloads('Lab',lab.DOMAIN,'target.lab.test',panel.folder,('a'*43,'b'*43),'a'*16)[-1]
    body.update(port=lab.port(),listen='127.0.0.1',remark=label)
    i=panel.request('inbounds/add',body)['id']
    panel.request('inbounds/setEnable/'+str(i),{'enable':False})
    return i,next(r['tag'] for r in panel.api.get('inbounds/options') if r['id']==i)


def cfg_entry(p,region,loopback):
    return {'url':'https://'+lab.DOMAIN+':'+str(p.port)+'/'+p.path,'token':p.token,
            'guid':online.registry.identity(p.api),'region':region,'loopback':loopback}


def proxy_document(cfg,master,apis,token,expected):
    # Use the real systemd socket proxy executable, with an ephemeral
    # loopback listener and a real HTTPS Engine. No system units or firewall
    # on the runner are edited by this test.
    engine=online.Engine(cfg,capture_fn=lambda:online.capture(cfg,apis=apis,lab=True))
    tls=online.tls_context(master.folder/'fullchain.pem',master.folder/'privkey.pem')
    with online.Server(('127.0.0.1',cfg['port']),engine,tls) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        # Bind the same port on a distinct local address; mirrors production
        # host-IP:2443 -> 127.0.0.1:2443 without public traffic.
        proc=None
        try:
            proc=subprocess.Popen(['systemd-socket-activate','--listen=127.0.0.2:'+str(cfg['port']),
                                   str(public.PROXY),'--connections-max=64','127.0.0.1:'+str(cfg['port'])],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(30):
                lab.check(proc.poll() is None,'systemd socket proxy exited')
                try:
                    with socket.create_connection(('127.0.0.2',cfg['port']),timeout=1):
                        break
                except OSError:
                    time.sleep(0.2)
            else:
                raise RuntimeError('systemd socket proxy did not start')
            def request(capability,status):
                conn=lab.inv.DirectHTTPS(lab.DOMAIN,cfg['port'],dial_host='127.0.0.2',timeout=90,context=master.api.context)
                try:
                    conn.request('GET','/v1/'+capability+'/direct',headers={'Host':lab.DOMAIN+':'+str(cfg['port'])})
                    response=conn.getresponse()
                    raw=response.read(online.MAX_BODY+1)
                    lab.check(response.status==status and len(raw)<=online.MAX_BODY,'proxy HTTPS status mismatch')
                    lab.check(response.getheader('Cache-Control')=='private, no-store, max-age=0','proxy cache control changed')
                    if status==200:
                        return json.loads(raw)
                    lab.check(not raw,'denial body leaked')
                finally:
                    conn.close()
            request('0'*64,404)
            doc=request(token,200)
            lab.check(len(doc['proxies'])==expected,'original link returned wrong authorization')
            return doc
        finally:
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            server.shutdown()
            thread.join(3)


def settled(master,edge):
    # align_custom confirms exact rows; configDirty may persist until the
    # next verified heartbeat. Match the production registration wait.
    for attempt in range(60):
        try:
            return lab.cluster.capture(master.api,edge.api,lab=True)
        except (lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.inv.InventoryError,lab.boot.ClientError):
            if attempt==59:
                raise
            time.sleep(1)


def cluster_exercise(master,edge,origin):
    # Both real panel instances use loopback-only fixtures. No host firewall,
    # production services, public DNS, or admin credentials are modified.
    local,_=custom_inbound(master,'join-local')
    wi,tag=custom_inbound(edge,'join-worker')
    excluded,_=lab.inbound(edge,'join-excluded')
    master.request('inbounds/setEnable/'+str(local),{'enable':True})
    lab.create(master,'join-user',local)
    wizard.publish_inbound(master.api,lab.registration.snap(master.api),local)
    cfg={'schema':1,'domain':lab.DOMAIN,'port':lab.port(),'bind':'127.0.0.1',
         'panels':[cfg_entry(master,'JP',True)],'accounts':{}}
    cfg,token=online.issue(cfg,'join-user',online.capture(cfg,apis=[master.api],lab=True))
    original=proxy_document(cfg,master,[master.api],token,1)
    print('LIVE original token and real TLS socket proxy verified before registration',flush=True)
    plan=lab.registration.prepare(master.api,edge.api,[tag],migrate_custom=True)
    lab.check(not plan['imported'] and not plan['worker'][2],'worker not empty')
    body={'name':'join-edge','remark':'','scheme':'https','address':'127.0.0.1',
          'port':edge.port,'basePath':'/'+edge.path+'/','apiToken':edge.token,
          'enable':True,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
          'pinnedCertSha256':edge.pin,'inboundSyncMode':'selected','inboundTags':[tag],'outboundTag':''}
    ident=master.request('nodes/add',body)['id']
    lab.registration.verify_sync(master.api,edge.api,plan,ident,'join-edge',allow_lab=True)
    lab.registration.align_custom(master.api,edge.api,plan,ident)
    print('LIVE custom sharing domain aligned; checking settled topology',flush=True)
    c=settled(master,edge)
    new=online.validate(dict(cfg,panels=cfg['panels']+[cfg_entry(edge,'US-LA',False)]))
    lab.check(proxy_document(new,master,[master.api,edge.api],token,1)==original,'original link changed after registration')
    print('LIVE original token retained exact authorization after registration',flush=True)
    mi=c['peers'][0]['mapping'][wi]
    print('LIVE empty worker registered; testing master-authored flags',flush=True)
    c=transition.enable_one(master.api,edge.api,c,wi,mi,lab=True)
    print('LIVE master-authored flags verified on both panels',flush=True)
    lab.check(not c['peers'][0]['worker'][2] and not c['peers'][0]['worker'][1][excluded]['enable'],
              'empty activation changed user or unrelated inbound')
    target=sorted([local,mi])
    lab.cluster.precheck(c,'join-user','permissions',{},target)
    c=lab.cluster.mutations(master.user,c,'join-user','permissions',{},target,
        lambda o,e,t:lab.cluster.verify_result(master.api,edge.api,c,'join-user',o,e,t,lab=True))
    lab.check(lab.users.links(c['peers'][0]['bu']['join-user'])==[wi],'new worker authorization mismatch')
    password=c['au']['join-user']['client']['password']
    lab.trojan(master,local,password,origin,allowed=True)
    lab.trojan(edge,wi,password,origin,allowed=True)
    doc=proxy_document(new,master,[master.api,edge.api],token,2)
    lab.check(any(x['name'].startswith('US-LA-') for x in doc['proxies']),'new region not in original link')
    print('LIVE empty worker activation/publication, selected authorization and real two-panel data plane passed',flush=True)
    print('LIVE preserved original HTTPS token through actual systemd socket proxy before and after custom-domain registration and authorization',flush=True)


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and
              os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
              'requires disposable unprivileged GitHub runner')
    temp=pathlib.Path(os.environ['RUNNER_TEMP'])
    lab.check(temp.is_dir() and not temp.is_symlink(),'runner temp unavailable')
    os.umask(0o077)
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-deploy-contract-',dir=temp) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as origin,lab.LabPanel(source,root/'panel',env,origin.server_address[1]) as panel:
            exercise(panel,origin)
        with lab.origin() as origin,lab.LabPanel(source,root/'master',env,origin.server_address[1]) as master,lab.LabPanel(source,root/'edge',env,origin.server_address[1]) as edge:
            cluster_exercise(master,edge,origin)
    print('LIVE DEPLOYMENT CONTRACT PASSED (isolated panel only)',flush=True)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        # Avoid raw API responses, command output, private paths and tokens.
        print('LIVE DEPLOYMENT CONTRACT FAILED ('+type(exc).__name__+')',file=sys.stderr)
        sys.exit(1)
