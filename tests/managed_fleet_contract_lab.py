#!/usr/bin/env python3
"""Actual node lifecycle on disposable panels; no OS services altered."""
import contextlib
import os
import pathlib
import re
import sys
import tempfile
import threading

import panel_contract_lab as lab
import worker_entry as relay
import fleet_contract_lab as small
import deployment_contract_lab as deploy
import managed_fleet as fleet
import online_subscription as online
import cluster_transition as transition


def exercise(master,first,second,origin):
    local,_=deploy.custom_inbound(master,'Lifecycle-Master')
    master.request('inbounds/setEnable/'+str(local),{'enable':True})
    lab.create(master,'lifecycle-owner',local)
    deploy.wizard.publish_inbound(master.api,lab.registration.snap(master.api),local)
    first_id,t1=deploy.custom_inbound(first,'Lifecycle-First')
    extra_id,extra=deploy.custom_inbound(first,'Lifecycle-Extra')
    spare_id,t2=deploy.custom_inbound(second,'Lifecycle-Spare')
    n1,body1=small.add_worker(master,first,t1,'life-first',custom=True)
    old=small.capture(master,[first])
    # Import a non-conflicting existing account without changing its source
    # credentials, quota, native subscription ID or custom address.
    second.request('inbounds/setEnable/'+str(spare_id),{'enable':True})
    lab.create(second,'existing-edge',spare_id)
    deploy.wizard.publish_inbound(second.api,lab.registration.snap(second.api),spare_id)
    imported=lab.registration.prepare(master.api,second.api,[t2],existing=old,migrate_custom=True)
    n2,body2=small.add_worker(master,second,t2,'life-second',existing=old,custom=True)
    apis=[first.api,second.api]
    clients=[master.api,*apis]
    before=small.capture(master,[first,second])
    fleet.verify_addition(old,before,imported,[t2])
    pw=before['au']['existing-edge']['client']['password']
    lab.trojan(second,spare_id,pw,origin,allowed=True)
    lab.trojan(master,local,pw,origin,allowed=False)
    print('LIVE MANAGED existing custom worker import, original credential and isolated authorization passed',flush=True)
    cfg={'schema':1,'domain':lab.DOMAIN,'port':lab.port(),'bind':'127.0.0.1','accounts':{},
         'panels':[deploy.cfg_entry(master,'JP',True),deploy.cfg_entry(first,'US-LA',False),deploy.cfg_entry(second,'DE',False)]}
    cfg,token=online.issue(cfg,'lifecycle-owner',online.capture(cfg,apis=clients,lab=True))
    original=deploy.proxy_document(cfg,master,clients,token,1)
    peer=next(p for p in before['peers'] if p['node']==n1)
    selected=sorted([t1,extra])
    body=dict(body1,inboundTags=selected)
    body.pop('apiToken')
    body['clearApiToken']=False
    before=fleet.scope_mutation(master.api,apis,before,peer,selected,body,cfg,lab=True,clients=clients)
    peer=next(p for p in before['peers'] if p['node']==n1)
    lab.check(extra_id in peer['mapping'],'scope expansion missing')
    print('LIVE MANAGED custom idle scope expansion passed',flush=True)
    # The real v3.12.0 shrink trial retained the old central projection.
    # Upstream unmanagedTagPredicate intentionally protects deselected tags.
    # Refuse this operation before sending a write; don't delete the actual
    # inbound or weaken the exact projection invariant.
    old=lab.cluster.baseline(before)
    try:
        fleet.scope_mutation(master.api,apis,before,peer,[t1],dict(body,inboundTags=[t1]),cfg,lab=True,clients=clients)
        raise RuntimeError('unsafe scope shrink accepted')
    except lab.cluster.ClusterError:
        pass
    before=small.capture(master,[first,second])
    lab.check(lab.cluster.baseline(before)==old,'refused scope shrink changed topology')
    print('LIVE MANAGED unsafe selected shrink blocked before write',flush=True)
    peer=next(p for p in before['peers'] if p['node']==n1)
    body1=dict(body1,inboundTags=selected)
    # Real second admin token for the same instance, exact retained data plane.
    output=first.cli('setting','-getApiToken','-tokenName','fleet-rotation','-tokenScope','admin')
    tokens=[x.partition(':')[2].strip() for x in output.splitlines() if x.startswith('apiToken:')]
    lab.check(len(tokens)==1 and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',tokens[0]),'token creation failed')
    with relay.Relay(('127.0.0.2',0),'127.0.0.1',('127.0.0.1',first.port)) as proxy:
        thread=threading.Thread(target=proxy.serve_forever,daemon=True)
        thread.start()
        try:
            url='https://'+lab.DOMAIN+':'+str(proxy.server_address[1])+'/'+first.path
            replacement=lab.inv.ReadAPI(url,tokens[0],True)
            replacement.context=first.api.context
            replacement.dial_host='127.0.0.2'
            lab.check(lab.registration.snap(replacement)[0]==peer['worker'][0],'replacement instance differs')
            cfg2=online.validate(dict(cfg,panels=[cfg['panels'][0],dict(cfg['panels'][1],url=url,token=tokens[0],region='US-NY'),cfg['panels'][2]]))
            moved=dict(body1,name='life-renamed',apiToken=tokens[0],address='127.0.0.2',port=proxy.server_address[1])
            before=fleet.endpoint_mutation(master.api,apis,before,peer,moved,cfg2,
                                           lab=True,clients=[master.api,replacement,second.api])
            lab.check(deploy.proxy_document(cfg2,master,[master.api,replacement,second.api],token,1)==original,'management endpoint changed owner subscription')
            peer=next(p for p in before['peers'] if p['node']==n1)
            prepared={'before_master':lab.users.stable(before['master']),
                      'before_peers':fleet.snapshot_map(before),
                      'target':peer['worker'][0],'node_metadata':fleet.node_metadata(master.api)}
        finally:
            proxy.shutdown()
            thread.join(3)
    try:
        replacement.get('server/status')
        raise RuntimeError('old management address unexpectedly reachable')
    except lab.inv.InventoryError:
        pass
    original_api=lab.inv.ReadAPI(cfg['panels'][1]['url'],tokens[0],True)
    original_api.context=first.api.context
    before=fleet.prepared_snapshot(master.api,[second.api],original_api,prepared)
    peer=next(p for p in before['peers'] if p['node']==n1)
    cfg2=dict(cfg2,panels=[cfg2['panels'][0],dict(cfg2['panels'][1],url=cfg['panels'][1]['url']),cfg2['panels'][2]])
    before=fleet.endpoint_mutation(master.api,[original_api,second.api],before,peer,
            dict(body1,name='life-renamed',apiToken=tokens[0]),cfg2,
            lab=True,clients=[master.api,original_api,second.api])
    replacement=original_api
    print('LIVE MANAGED prepared endpoint relocation with old address unreachable passed',flush=True)
    apis=[replacement,second.api]
    clients=[master.api,*apis]
    lab.check(deploy.proxy_document(cfg2,master,clients,token,1)==original,'old subscription changed after token rotation')
    print('LIVE MANAGED actual management IP/port change, return, token rotation, rename and region regroup passed',flush=True)
    peer=next(p for p in before['peers'] if p['node']==n1)
    mi=peer['mapping'][first_id]
    before=transition.enable_one(master.api,apis,before,first_id,mi,lab=True)
    before=fleet.drain(master.api,apis,before,peer,[mi],lab=True)
    lab.check(fleet.idle(before['master'][1][mi]),'drain not idle')
    print('LIVE MANAGED empty inbound enable/publication and drain passed',flush=True)
    before=transition.enable_one(master.api,apis,before,first_id,mi,lab=True)
    # Migration is checked on two actual worker data planes with a temporary
    # user. Earlier zero-traffic retirement remains separately tested.
    peer=next(p for p in before['peers'] if p['node']==n1)
    target_peer=next(p for p in before['peers'] if p['node']==n2)
    mi2=target_peer['mapping'][spare_id]
    ids=sorted([local,mi])
    record=lab.boot.payload('lifecycle-migrate',ids,['trojan'],1,0,'never',1)
    def mutate(c,op,expected,targets):
        lab.cluster.precheck(c,'lifecycle-migrate',op,expected,targets)
        return lab.cluster.mutations(master.user,c,'lifecycle-migrate',op,expected,targets,
            lambda o,e,t:lab.cluster.verify_result(master.api,apis,c,'lifecycle-migrate',o,e,t,lab=True))
    before=mutate(before,'add',record['client'],ids)
    source=next(p for p in before['peers'] if p['node']==n1)
    target_peer=next(p for p in before['peers'] if p['node']==n2)
    plan=fleet.access_plan(before,source,target_peer,{mi:mi2},'attach')
    before=fleet.migrate_mutation(master.api,apis,before,plan,lab=True)
    pw=record['client']['password']
    lab.trojan(first,first_id,pw,origin,allowed=True)
    lab.trojan(second,spare_id,pw,origin,allowed=True)
    before=online.capture(cfg2,apis=clients,lab=True)
    source=next(p for p in before['peers'] if p['node']==n1)
    target_peer=next(p for p in before['peers'] if p['node']==n2)
    before=fleet.migrate_mutation(master.api,apis,before,fleet.access_plan(before,source,target_peer,{mi:mi2},'switch'),lab=True)
    lab.trojan(first,first_id,pw,origin,allowed=False)
    lab.trojan(second,spare_id,pw,origin,allowed=True)
    print('LIVE MANAGED two-stage migration preserves credential and actual target access; source denied',flush=True)
    # No destructive retirement of a previously used node in this fixture.
    # The earlier fleet contract independently verifies zero-traffic retirement.
    print('LIVE MANAGED lifecycle retained original owner subscription',flush=True)
    lab.check(deploy.proxy_document(cfg2,master,clients,token,1)==original,'migration changed other user')
    paused=lab.cluster.sync_mutation(master.api,apis,before,pause=True,node_id=n1,lab=True)
    before=lab.cluster.sync_mutation(master.api,apis,paused,pause=False,node_id=n1,lab=True)
    print('LIVE MANAGED targeted sync maintenance passed',flush=True)
    # The extra idle inbound remains selected, disabled and unpublished.


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
              and os.geteuid()!=0,'requires disposable hosted runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-life-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as origin,contextlib.ExitStack() as stack:
            p=[stack.enter_context(lab.LabPanel(source,root/('panel-'+str(i)),env,origin.server_address[1])) for i in range(3)]
            exercise(*p,origin)
    print('LIVE MANAGED LIFECYCLE PASSED',flush=True)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE MANAGED LIFECYCLE FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.boot.ClientError,online.CenterError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
