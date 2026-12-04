#!/usr/bin/env python3
"""Real API resource, backup, and isolated stopped SQLite restore contract."""
import contextlib
import json
import os
import pathlib
import subprocess
import tempfile
import time
from unittest.mock import patch

import panel_contract_lab as lab
import ops_monitor as monitor
import ops_backup as backup
import ops_restore as restore
import ops_panel_maintenance as maintenance

def private(path): path.mkdir(mode=0o700,parents=True,exist_ok=True)

def entry(p,region):
    return {'guid':lab.registration.snap(p.api)[0],'region':region,
            'url':'https://'+lab.DOMAIN+':'+str(p.port)+'/'+p.path,'token':p.token,'loopback':True}

def exercise(root,p,worker,archive):
    mi,_=lab.inbound(p,'Ops-Master')
    lab.create(p,'ops-initial',mi)
    wi,_=lab.inbound(worker,'Ops-Worker')
    lab.create(worker,'ops-worker',wi)
    entries=[entry(p,'JP'),entry(worker,'US-LA')]
    reports=monitor.fleet_reports(entries,apis=[p.api,worker.api])
    lab.check(all(x['reachable'] for x in reports),'real panel monitoring failed')
    lab.check(all(x['user_summary']['users']==1 and x['certificate_days']>=0 for x in reports),'monitoring summary mismatch')
    lab.check(p.token not in json.dumps(reports) and worker.token not in json.dumps(reports),'credential leaked')
    print('LIVE OPS real resource, TLS and redacted user monitoring passed',flush=True)
    config=root/'example-config';config.mkdir(mode=0o700);(config/'fixture').write_text('fixture-private')
    store=root/'backups'
    with patch.object(backup.cert,'private_dir',side_effect=private):
        bundle=backup.build(entries,[config],root=store,apis=[p.api,worker.api])
        manifest=backup.verify(bundle)
        lab.check({x['guid'] for x in manifest['panels']}=={e['guid'] for e in entries},'backup identity mismatch')
        copy=backup.recovery_stage(bundle,root=store)
        lab.check(backup.verify(copy)==manifest,'recovery rehearsal mismatch')
        print('LIVE OPS two actual API SQLite backups and verified recovery copy passed',flush=True)
        # Add a real account after backup, then restore only a disposable
        # standalone panel. No systemd or production paths involved.
        lab.create(p,'ops-later',mi)
        lab.check(len(p.api.get('clients/list'))==2,'second user missing')
        source=next(bundle/x['file'] for x in manifest['panels'] if x['guid']==entries[0]['guid'])
        target=restore.database_guard(source)
        p.__exit__(None,None,None)
        db=p.db/'x-ui.db'
        before=root/'stopped-before.db'
        backup.snapshot(db,before)
        lab.check(restore.compatible(restore.database_guard(before),target),'test restore baseline differs')
        restore.restore_into_stopped(db,source,target)
        p.log=(p.folder/'restored-panel.log').open('wb')
        p.process=subprocess.Popen([str(p.bin/'x-ui'),'run'],cwd=p.bin,env=p.env,stdout=p.log,stderr=subprocess.STDOUT,start_new_session=True)
        for _ in range(40):
            try:
                lab.check(p.process.poll() is None,'restored panel exited')
                lab.check(lab.registration.snap(p.api)[0]==target['guid'],'restored identity mismatch')
                rows=p.api.get('clients/list')
                lab.check(len(rows)==1 and rows[0]['email']=='ops-initial','restored user set differs')
                break
            except lab.inv.InventoryError:
                time.sleep(1)
        else: raise RuntimeError('restored panel readiness timeout')
        lab.check(len(worker.api.get('clients/list'))==1,'other instance changed')
        print('LIVE OPS stopped SQLite recovery and real HTTPS identity/user readback passed',flush=True)
        # Same-version package replacement on the real stopped disposable panel.
        before=lab.users.stable(lab.registration.snap(p.api))
        old_hash=maintenance.fingerprints(p.bin,'amd64')
        source,new_hash=maintenance.prepare(archive,lab.SHA,root/'package-stage','amd64')
        hold=p.folder/'package-hold';hold.mkdir(mode=0o700)
        p.__exit__(None,None,None)
        maintenance.exchange_stopped(p.bin,source,hold,old_hash,new_hash,'amd64')
        def restart(label):
            p.log=(p.folder/(label+'.log')).open('wb')
            p.process=subprocess.Popen([str(p.bin/'x-ui'),'run'],cwd=p.bin,env=p.env,stdout=p.log,stderr=subprocess.STDOUT,start_new_session=True)
            for _ in range(40):
                try:
                    lab.check(p.process.poll() is None,'repaired panel exited')
                    lab.check(lab.users.stable(lab.registration.snap(p.api))==before,'package maintenance changed business config')
                    return
                except lab.inv.InventoryError: time.sleep(1)
            raise RuntimeError('package maintenance readiness timeout')
        restart('repaired')
        p.__exit__(None,None,None)
        maintenance.rollback_stopped(p.bin,hold,old_hash,new_hash,'amd64')
        restart('rolled-back')
        lab.check(len(worker.api.get('clients/list'))==1,'maintenance changed other panel')
        print('LIVE OPS verified same-version binary package replacement, real restart and rollback passed',flush=True)

def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,'requires disposable runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-ops-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp);archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA256 mismatch')
        unpack=root/'unpack';unpack.mkdir();source=lab.panel.unpack(archive,unpack)
        with lab.origin() as origin,lab.LabPanel(source,root/'first',env,origin.server_address[1]) as p,lab.LabPanel(source,root/'second',env,origin.server_address[1]) as worker:
            exercise(root,p,worker,archive)
    print('LIVE OPS CONTRACT PASSED',flush=True)

if __name__=='__main__':
    import sys
    try: main()
    except Exception as exc:
        print('LIVE OPS FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,monitor.OpsError,lab.inv.InventoryError,lab.users.UserError,lab.boot.ClientError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
