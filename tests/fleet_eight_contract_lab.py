#!/usr/bin/env python3
"""Real isolated scale contract: one master plus seven independent workers."""
import contextlib
import os
import pathlib
import sys
import tempfile
import time

import panel_contract_lab as lab
import fleet_contract_lab as small
import deployment_contract_lab as deploy
import managed_fleet as fleet
import online_subscription as online
import cluster_transition as transition
import ops_backup as backup
import ops_monitor as monitor
import release_readiness as readiness
from unittest.mock import patch


def exercise(master,workers,origin):
    local,_=deploy.custom_inbound(master,'Scale-Master')
    master.request('inbounds/setEnable/'+str(local),{'enable':True})
    lab.create(master,'scale-owner',local)
    deploy.wizard.publish_inbound(master.api,lab.registration.snap(master.api),local)
    cfg={'schema':1,'domain':lab.DOMAIN,'port':lab.port(),'bind':'127.0.0.1',
         'panels':[deploy.cfg_entry(master,'JP',True)],'accounts':{}}
    cfg,token=online.issue(cfg,'scale-owner',online.capture(cfg,apis=[master.api],lab=True))
    old=deploy.proxy_document(cfg,master,[master.api],token,1)
    connected=[]
    before=None
    items=[]
    for index,worker in enumerate(workers,1):
        wi,tag=deploy.custom_inbound(worker,'Scale-'+str(index))
        node,body=small.add_worker(master,worker,tag,'scale-'+str(index),existing=before,custom=True)
        connected.append(worker)
        after=small.capture(master,connected)
        if before is not None:
            fleet.verify_retained(before,after,allow_master_extra=True)
        before=after
        cfg=online.validate(dict(cfg,panels=cfg['panels']+[deploy.cfg_entry(worker,'US-'+str(index),False)]))
        items.append((worker,wi,node,body))
        print('LIVE SCALE registered '+str(index)+'/7',flush=True)
    apis=[w.api for w in workers]
    state={'master':before['master'][0],'worker':before['peers'][0]['worker'][0],
           'tags':before['peers'][0]['tags'],'panels_hash':lab.boot.digest(cfg['panels']),
           'fleet':{p['worker'][0]:sorted(p['tags']) for p in before['peers']}}
    lab.check(transition.validate_fleet(state,cfg,before),'eight-panel topology state mismatch')
    lab.check(deploy.proxy_document(cfg,master,[master.api,*apis],token,1)==old,'old subscription changed during expansion')
    try:
        online.capture(dict(cfg,panels=cfg['panels'][:-1]),apis=[master.api,*apis[:-1]],lab=True)
        raise RuntimeError('omitted worker accepted')
    except (lab.cluster.ClusterError,online.CenterError):
        pass
    for worker,wi,node,_ in items:
        p=next(p for p in before['peers'] if p['node']==node)
        before=transition.enable_one(master.api,apis,before,wi,p['mapping'][wi],lab=True)
    target=sorted([local,*[mi for p in before['peers'] for mi in p['mapping'].values()]])
    lab.check(len(target)==8,'target not eight inbounds')
    def mutate(c,op,expected,ids):
        lab.cluster.precheck(c,'scale-owner',op,expected,ids)
        return lab.cluster.mutations(master.user,c,'scale-owner',op,expected,ids,
            lambda o,e,t:lab.cluster.verify_result(master.api,apis,c,'scale-owner',o,e,t,lab=True))
    before=mutate(before,'permissions',{},target)
    doc=deploy.proxy_document(cfg,master,[master.api,*apis],token,8)
    lab.check(len({p['name'] for p in doc['proxies']})==8,'duplicate names')
    password=before['au']['scale-owner']['client']['password']
    lab.trojan(master,local,password,origin,allowed=True)
    for worker,wi,node,_ in items:
        lab.trojan(worker,wi,password,origin,allowed=True)
    lab.await_usage(master,'scale-owner',8*len(lab.PAYLOAD))
    before=small.capture(master,workers)
    # Remove one authorization while retaining the other seven.
    worker,wi,node,_=items[-1]
    mi=next(p['mapping'][wi] for p in before['peers'] if p['node']==node)
    before=mutate(before,'permissions',{},[i for i in target if i!=mi])
    lab.trojan(worker,wi,password,origin,allowed=False)
    lab.trojan(master,local,password,origin,allowed=True)
    deploy.proxy_document(cfg,master,[master.api,*apis],token,7)
    before=mutate(before,'permissions',{},target)
    lab.trojan(worker,wi,password,origin,allowed=True)
    deploy.proxy_document(cfg,master,[master.api,*apis],token,8)
    print('LIVE SCALE eight-panel actual Trojan, central permissions, usage and preserved HTTPS token passed',flush=True)
    clients=[master.api,*apis]
    reports=monitor.fleet_reports(cfg['panels'],apis=clients)
    lab.check(len(reports)==8 and all(x['reachable'] for x in reports),'eight-panel monitor incomplete')
    baseline=online.signature(online.capture(cfg,apis=clients,lab=True))
    def final():
        lab.check(online.signature(online.capture(cfg,apis=clients,lab=True))==baseline,'backup altered topology')
    with tempfile.TemporaryDirectory(dir=master.folder) as tmp,patch.object(backup.cert,'private_dir',side_effect=lambda p:p.mkdir(mode=0o700,parents=True,exist_ok=True)):
        store=pathlib.Path(tmp)/'bundles'
        bundle=backup.build(cfg['panels'],[],root=store,apis=clients,validate_before_publish=final)
        manifest=backup.verify(bundle)
        lab.check(len(manifest['panels'])==8 and {x['guid'] for x in manifest['panels']}=={e['guid'] for e in cfg['panels']},'fleet backup identity mismatch')
        lab.check(readiness.matching_bundle(manifest,cfg['panels']),'release recovery preflight identity mismatch')
        try:
            readiness.matching_bundle(manifest,cfg['panels'][:-1])
            raise RuntimeError('incomplete fleet recovery accepted')
        except monitor.OpsError:
            pass
        stage=backup.recovery_stage(bundle,root=store)
        lab.check(backup.verify(stage)==manifest,'fleet recovery copy mismatch')
        wrong=[*clients[:-1],clients[0]]
        try:
            backup.build(cfg['panels'],[],root=store,apis=wrong)
            raise RuntimeError('wrong final worker accepted')
        except monitor.OpsError:
            pass
        lab.check(backup.list_bundles(store)==[bundle],'failed batch published or existing backup lost')
    final()
    deploy.proxy_document(cfg,master,clients,token,8)
    print('LIVE SCALE eight-panel resources, complete backup, recovery rehearsal and wrong-worker refusal passed',flush=True)


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
              and os.geteuid()!=0,'requires disposable hosted runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-eight-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as origin,contextlib.ExitStack() as stack:
            panels=[stack.enter_context(lab.LabPanel(source,root/('panel-'+str(i)),env,origin.server_address[1])) for i in range(8)]
            exercise(panels[0],panels[1:],origin)
    print('LIVE SCALE CONTRACT PASSED',flush=True)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE SCALE FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.boot.ClientError,online.CenterError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
