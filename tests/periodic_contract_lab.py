#!/usr/bin/env python3
"""Real daily reset at a private fixture's local clock boundary.
No global clock adjustment, production credentials, simulated byte counters,
or manual reset API call. Both panels use independent temporary TZ files.
"""
import os
import datetime
import pathlib
import subprocess
import sys
import tempfile
import time

import panel_contract_lab as lab


def zone(root,name,offset):
    # zic accepts minute-resolution offsets; keep them inside +/- 24h.
    sign='-' if offset<0 else ''
    h,m=divmod(abs(offset),60)
    definition=root/(name+'.txt')
    definition.write_text('Zone '+name+' '+sign+str(h)+':'+str(m).zfill(2)+' - LAB\n')
    subprocess.run(['zic','-d',str(root),str(definition)],check=True,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return str(root/name)


def run(master,worker,server,boundary,cycle,day):
    local,_=lab.inbound(master,'Cycle-Master')
    remote,tag=lab.inbound(worker,'Cycle-Worker')
    lab.create(master,'cyclecontrol',local)
    lab.create(worker,'cycleworker',remote)
    for p,i in ((master,local),(worker,remote)):
        p.request('inbounds/setEnable/'+str(i),{'enable':True})
    plan=lab.registration.prepare(master.api,worker.api,[tag])
    body={'name':'cycle-edge','remark':'','scheme':'https','address':'127.0.0.1',
          'port':worker.port,'basePath':'/'+worker.path+'/','apiToken':worker.token,
          'enable':True,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
          'pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],
          'outboundTag':''}
    node=master.request('nodes/add',body)['id']
    lab.registration.verify_sync(master.api,worker.api,plan,node,'cycle-edge',allow_lab=True)
    before=lab.synchronized(master,worker)
    target=sorted([local,before['mapping'][remote]])
    def mutate(before,email,op,expected):
        lab.cluster.precheck(before,email,op,expected,target)
        return lab.cluster.mutations(master.user,before,email,op,expected,target,
            lambda o,e,t:lab.cluster.verify_result(master.api,worker.api,before,email,o,e,t,lab=True))
    # Independent controls: never reset, and a deliberately disabled daily user.
    for email,period in (('cycleactive',cycle),('cyclemanual',cycle),('cyclenever','never')):
        body=lab.boot.payload(email,target,['trojan'],1,0,period,day if period=='monthly' else 1)
        before=mutate(before,email,'add',body['client'])
        pw=body['client']['password']
        lab.trojan(master,local,pw,server,allowed=True)
        lab.trojan(worker,remote,pw,server,allowed=True)
        lab.await_usage(master,email,2*len(lab.PAYLOAD))
        before=lab.synchronized(master,worker)
    # Verify a quota-disabled account is actually restored by the native cycle.
    email='cycledepleted'
    body=lab.boot.payload(email,target,['trojan'],1,0,cycle,day if cycle=='monthly' else 1)
    body['client']['totalGB']=640*1024
    before=mutate(before,email,'add',body['client'])
    pw=body['client']['password']
    lab.trojan(master,local,pw,server,allowed=True)
    lab.await_usage(master,email,len(lab.PAYLOAD))
    lab.trojan(worker,remote,pw,server,allowed=True)
    lab.await_usage(master,email,2*len(lab.PAYLOAD))
    lab.trojan(worker,remote,pw,server,allowed=True)
    lab.await_usage(master,email,3*len(lab.PAYLOAD))
    lab.await_denied(master,local,pw,server)
    lab.await_denied(worker,remote,pw,server)
    before=lab.synchronized(master,worker)
    lab.check(before['au'][email]['client']['enable'] is False,'quota gate did not disable record')
    before=mutate(before,'cyclemanual','disable',{'enable':False})
    control={n:lab.usage(master,n) for n in ('cyclemanual','cyclenever')}
    lab.check(all(n>=2*len(lab.PAYLOAD) for n in control.values()),'control traffic not ready')
    lab.check(time.time()<boundary-10,'fixture setup missed scheduler boundary')
    lab.check(lab.usage(master,'cycleactive')>=2*len(lab.PAYLOAD),'no measured pre-reset traffic')
    # The worker's local boundary is deliberately 30 minutes away.
    # Verify neither a manual reset nor worker scheduler can explain this result.
    deadline=boundary+90
    while time.time()<deadline:
        if all(lab.usage(p,n)==0 for p in (master,worker) for n in ('cycleactive','cycledepleted')):
            lab.check(time.time()>=boundary,'unexpected reset before scheduler boundary')
            break
        time.sleep(1)
    else:
        raise RuntimeError('native '+cycle+' reset did not reach both panels')
    after=lab.synchronized(master,worker)
    for n,v in control.items():
        lab.check(lab.usage(master,n)==v,'unrelated or manually disabled account was reset')
    lab.check(after['au']['cyclemanual']['client']['enable'] is False,'manual disable lost')
    lab.check(after['au']['cycleactive']['client']['enable'] is True,'active account disabled')
    lab.check(after['au']['cycledepleted']['client']['enable'] is True,'depleted account not re-enabled')
    lab.check(lab.cluster.baseline(before,exclude='cycledepleted')==lab.cluster.baseline(after,exclude='cycledepleted'),'periodic reset changed unrelated configuration')
    for k in ('uuid','password','auth','subId','totalGB','expiryTime','trafficReset','trafficResetDay'):
        lab.check(before['au']['cycledepleted']['client'].get(k)==after['au']['cycledepleted']['client'].get(k),'depleted user credentials or policy changed')
    lab.check(lab.users.links(before['au']['cycledepleted'])==lab.users.links(after['au']['cycledepleted']),'depleted user permissions changed')
    pw=after['au']['cycledepleted']['client']['password']
    lab.trojan(master,local,pw,server,allowed=True)
    lab.trojan(worker,remote,pw,server,allowed=True)
    pw=after['au']['cycleactive']['client']['password']
    lab.trojan(master,local,pw,server,allowed=True)
    lab.trojan(worker,remote,pw,server,allowed=True)
    lab.await_usage(master,'cycleactive',2*len(lab.PAYLOAD))
    print('LIVE PERIODIC '+cycle+' master scheduler resets both counters; manual disable and never-reset controls preserved',flush=True)


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and
              os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
              'requires disposable GitHub-hosted runner')
    cycle=sys.argv[1] if len(sys.argv)==2 else 'daily'
    lab.check(cycle in ('daily','monthly','weekly'),'unsupported reset fixture')
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    lab.check(rootpath.is_dir() and not rootpath.is_symlink(),'runner temp unavailable')
    os.umask(0o077)
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-cycle-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        # Choose a local daily boundary about 4 minutes ahead without
        # modifying host clock or system timezone.
        boundary=(int(time.time())//60+6)*60
        minute=(boundary//60)%1440
        offset=-minute if minute<=720 else 1440-minute
        local=datetime.datetime.fromtimestamp(boundary+offset*60,datetime.timezone.utc)
        lab.check(cycle!='weekly' or local.weekday()==6,'weekly reset requires a real Sunday boundary')
        if cycle=='monthly' and local.day>28:
            print('SKIP PERIODIC monthly: real local date outside project-supported 1..28; rerun on eligible date',flush=True)
            return
        me=dict(env,TZ=zone(root,'LabMaster',offset))
        we=dict(env,TZ=zone(root,'LabWorker',offset+30))
        with lab.origin() as server,lab.LabPanel(source,root/'master',me,server.server_address[1]) as master,lab.LabPanel(source,root/'worker',we,server.server_address[1]) as worker:
            run(master,worker,server,boundary,cycle,local.day)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE PERIODIC FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.cluster.ClusterError,lab.users.UserError,lab.boot.ClientError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
