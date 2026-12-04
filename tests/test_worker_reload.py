import copy
import pathlib
import unittest
from unittest.mock import Mock,patch

import cert_reload as r
import deploy_wizard as w
import worker_entry as worker
from test_deploy_v07 import plan


def fixture():
    p=plan(center=False,center_public=False,publish_auto=False,worker_master_ip='8.8.8.8',worker_reload=True)
    del p['domains']['subscription']
    p.update(role='node',user='',protocols=[],quota=0,days=0,reset='never',public=False)
    rows=w.drafts.payloads(p['prefix'],p['domains']['node'],p['target'],r.folder(p['domains']['node']),('a'*43,'b'*43),'a'*16)
    rows={i:dict(row,id=i,tag='tag'+str(i),nodeId=0) for i,row in enumerate(rows,1)}
    info={'domain':p['domains']['panel'],'base_path':'secret'}
    chain,key=r.pair(info['domain'])
    settings={'webListen':'127.0.0.1','webPort':2053,'webBasePath':'/secret/',
              'webCertFile':chain,'webKeyFile':key,'subEnable':False,'subListen':'127.0.0.1'}
    return p,('a'*64,rows,{}),settings,info


class WorkerReloadTests(unittest.TestCase):
    def test_order_and_compatibility(self):
        p,*_=fixture()
        self.assertEqual(w.steps(p)[-5:],['worker-prepare','worker-entry','cert-reload','backup','worker-handoff'])
        del p['options']['worker_reload']
        self.assertEqual(w.steps(p)[-3:],['worker-entry','backup','worker-handoff'])

    def test_static_binding_excludes_dynamic_membership_and_enable(self):
        p,s,settings,info=fixture()
        binding=r.worker_binding(p,s,settings,info)
        self.assertEqual(binding['domains'],sorted(p['domains'].values()))
        self.assertIsNone(binding['subscription'])
        changed=copy.deepcopy(s)
        changed[1][4]['enable']=True
        changed[1][4]['excludeFromSub']=False
        changed[1][4]['settings']['clients']=[{'email':'u'}]
        self.assertEqual(r.worker_binding(p,changed,settings,info),binding)
        changed[1][4]['settings']['other']='changed'
        self.assertNotEqual(r.worker_binding(p,changed,settings,info),binding)

    def test_reject_nonlocal_and_wrong_certificate(self):
        p,s,settings,info=fixture()
        with self.assertRaises(r.ReloadError):
            r.worker_binding(p,s,dict(settings,subEnable=True),info)
        with self.assertRaises(r.ReloadError):
            r.worker_binding(p,s,dict(settings,webKeyFile='/other/key'),info)
        s[1][4]['nodeId']=7
        with self.assertRaises(r.ReloadError):
            r.worker_binding(p,s,settings,info)

    def test_private_subscription_no_public_listeners(self):
        info={'base_path':'test'}
        api=Mock()
        settings={'subEnable':False,'subListen':'127.0.0.1','subPort':2096}
        with patch.object(worker.sub,'read_settings',return_value=settings),patch.object(worker.panel,'cmd',return_value=''):
            self.assertEqual(worker.check_private_subscription(info,api=api),settings)
        with patch.object(worker.sub,'read_settings',return_value=settings),patch.object(worker.panel,'cmd',return_value='LISTEN 0 64 0.0.0.0:2096 0.0.0.0:*'):
            with self.assertRaises(worker.public.PublicError):
                worker.check_private_subscription(info,api=api)

    def test_restart_preserves_runtime_and_records_failure(self):
        p,s,settings,info=fixture()
        binding=r.worker_binding(p,s,settings,info)
        record={'phase':'armed','plan':binding,'loaded':{'old':'x'},'pending':None}
        with patch.object(r,'snapshots',return_value={'new':'y'}),patch.object(r,'worker_runtime',side_effect=[('before',set()),('after',set())]),patch.object(r,'save'),patch.object(r,'verify'),patch.object(r.panel,'cmd') as cmd:
            with self.assertRaises(r.ReloadError):
                r.reconcile(record,binding)
            self.assertEqual(record['phase'],'failed')
            cmd.assert_called_once_with(['systemctl','restart','x-ui'],timeout=60)
