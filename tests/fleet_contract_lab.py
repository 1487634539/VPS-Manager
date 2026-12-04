#!/usr/bin/env python3
"""Three disposable panels, actual native Trojan traffic and all-peer mutations."""
import os
import pathlib
import sys
import tempfile
import time
import panel_contract_lab as lab


def add_worker(master,worker,tag,name,existing=None,custom=False):
    before=lab.registration.prepare(master.api,worker.api,[tag],existing=existing,migrate_custom=custom)
    body={'name':name,'remark':'','scheme':'https','address':'127.0.0.1',
          'port':worker.port,'basePath':'/'+worker.path+'/','apiToken':worker.token,
          'enable':True,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
          'pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],
          'outboundTag':''}
    node=master.request('nodes/add',body)['id']
    lab.registration.verify_sync(master.api,worker.api,before,node,name,allow_lab=True)
    lab.registration.align_custom(master.api,worker.api,before,node)
    return node,body


def capture(master,workers,**kw):
    deadline=time.monotonic()+90
    while True:
        try:
            return lab.cluster.capture(master.api,[w.api for w in workers],lab=True,**kw)
        except (lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.inv.InventoryError,lab.boot.ClientError):
            if time.monotonic()>=deadline:
                raise
            time.sleep(1)


def exercise(master,first,second,server,spare):
    local,_=lab.inbound(master,'Fleet-Master')
    one,t1=lab.inbound(first,'Fleet-One')
    extra,t_extra=lab.inbound(first,'Fleet-Extra')
    # Custom address on second worker: verify native projection migration
    # does not rewrite its actual address.
    body=lab.drafts.payloads('Fleet',lab.DOMAIN,'target.lab.test',second.folder,('a'*43,'b'*43),'a'*16)[-1]
    body.update(port=lab.port(),listen='127.0.0.1',remark='Fleet-Two',
                shareAddrStrategy='custom',shareAddr=lab.DOMAIN)
    two=second.request('inbounds/add',body)['id']
    t2=next(r['tag'] for r in second.api.get('inbounds/options') if r['id']==two)
    for p,i in ((master,local),(first,one),(second,two)):
        p.request('inbounds/setEnable/'+str(i),{'enable':True})
    n1,body1=add_worker(master,first,t1,'fleet-one')
    old=capture(master,[first])
    n2,body2=add_worker(master,second,t2,'fleet-two',existing=old,custom=True)
    workers=[first,second]
    apis=[w.api for w in workers]
    before=capture(master,workers)
    lab.check(lab.users.stable(before['peers'][0]['worker'])==lab.users.stable(old['worker']),'existing worker changed')
    lab.check(before['peers'][1]['worker'][1][two]['shareAddr']==lab.DOMAIN,'custom address lost')
    print('LIVE FLEET additional worker and custom address preservation passed',flush=True)
    target=sorted([local,*[p['mapping'][1] for p in before['peers']]])
    email='fleetuser'
    body=lab.boot.payload(email,target,['trojan'],1,0,'never',1)
    def mutate(before,op,expected,ids):
        lab.cluster.precheck(before,email,op,expected,ids)
        return lab.cluster.mutations(master.user,before,email,op,expected,ids,
            lambda o,e,t:lab.cluster.verify_result(master.api,apis,before,email,o,e,t,lab=True))
    after=mutate(before,'add',body['client'],target)
    pw=body['client']['password']
    for p,i in ((master,local),(first,one),(second,two)):
        lab.trojan(p,i,pw,server,allowed=True)
    lab.await_usage(master,email,3*len(lab.PAYLOAD))
    after=capture(master,workers)
    after=mutate(after,'permissions',{},sorted([local,after['peers'][0]['mapping'][one]]))
    lab.trojan(second,two,pw,server,allowed=False)
    lab.trojan(first,one,pw,server,allowed=True)
    after=mutate(after,'permissions',{},target)
    lab.trojan(second,two,pw,server,allowed=True)
    after=capture(master,workers)
    after=mutate(after,'disable',{'enable':False},target)
    for p,i in ((master,local),(first,one),(second,two)):
        lab.await_denied(p,i,pw,server)
    after=mutate(after,'reset',{},target)
    lab.check(all(lab.usage(p,email)==0 for p in [master,*workers]),'fleet reset incomplete')
    after=mutate(after,'delete',{},[])
    lab.check(email not in after['au'] and all(email not in p['bu'] for p in after['peers']),'fleet deletion incomplete')
    print('LIVE FLEET three-panel traffic, revoke/attach, reset and delete passed',flush=True)
    paused=lab.cluster.sync_mutation(master.api,apis,after,pause=True,node_id=n2,lab=True)
    resumed=lab.cluster.sync_mutation(master.api,apis,paused,pause=False,node_id=n2,lab=True)
    renamed=lab.cluster.rename_node(master.api,apis,resumed,n2,'fleet-renamed',lab_body=body2)
    print('LIVE FLEET targeted pause/resume and rename passed',flush=True)
    expanded=lab.cluster.expand_scope(master.api,apis,renamed,n1,sorted([t1,t_extra]),lab_body=body1)
    lab.check(extra in next(p for p in expanded['peers'] if p['node']==n1)['mapping'],'new scope missing')
    print('LIVE FLEET exact scope expansion preserves existing configuration passed',flush=True)
    master.request('nodes/del/'+str(n2),denied=True)
    print('LIVE FLEET attached removal refusal passed',flush=True)
    _,tag=lab.inbound(spare,'Fleet-Spare')
    n3,_=add_worker(master,spare,tag,'fleet-spare',existing=expanded)
    all_workers=[*workers,spare]
    all_apis=[p.api for p in all_workers]
    full=capture(master,all_workers)
    lab.cluster.decommission(master.api,all_apis,full,n3,lab=True)
    after=capture(master,workers)
    lab.check(lab.cluster.baseline(after)==lab.cluster.baseline(expanded),'retiring spare changed other nodes')
    lab.check(not spare.api.get('inbounds/options'),'retired actual inbound remains')
    print('LIVE FLEET empty idle worker decommission removes real inbound and node only: passed',flush=True)


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
              'requires disposable runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-fleet-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as server,lab.LabPanel(source,root/'master',env,server.server_address[1]) as master,lab.LabPanel(source,root/'first',env,server.server_address[1]) as first,lab.LabPanel(source,root/'second',env,server.server_address[1]) as second,lab.LabPanel(source,root/'spare',env,server.server_address[1]) as spare:
            exercise(master,first,second,server,spare)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE FLEET FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.boot.ClientError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
