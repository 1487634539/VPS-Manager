import copy
import contextlib
import pathlib
import unittest
from unittest.mock import Mock,patch

import cluster_transition as t
import cert_reload as reload
from test_worker_reload import fixture


class TransitionTests(unittest.TestCase):
    def test_master_static_binding_excludes_remote_credentials(self):
        p,s,settings,info=fixture()
        p['role']='master'
        p['domains']['subscription']='sub.example.com'
        chain,key=reload.pair(p['domains']['subscription'])
        settings.update(subEnable=True,subPort=2096,subDomain=p['domains']['subscription'],
                        subCertFile=chain,subKeyFile=key)
        bound=reload.worker_binding(p,s,settings,info)
        self.assertEqual(bound['role'],'cluster-master')
        self.assertIn('sub.example.com',bound['domains'])
        s[1][1]['settings']['clients']=[{'email':'new'}]
        self.assertEqual(reload.worker_binding(p,s,settings,info),bound)

    def test_empty_worker_required(self):
        p,s,_,_=fixture()
        plan={'worker':s,'imported':{}}
        t.check_empty_worker(plan)
        s[1][1]['enable']=True
        with self.assertRaises(t.cluster.ClusterError):
            t.check_empty_worker(plan)

    def test_activation_scope_only_empty_mapped(self):
        p,s,_,_=fixture()
        a=('b'*64,{20:copy.deepcopy(s[1][1])},{})
        c={'master':a,'peers':[{'mapping':{1:20},'worker':s}]}
        self.assertEqual(t.activation_plan(c,[20]),[(1,20)])
        for ids in ([1],[20,20],[]):
            with self.assertRaises(t.cluster.ClusterError):
                t.activation_plan(c,ids)
        s[1][1]['settings']['clients']=[{'email':'existing'}]
        with self.assertRaises(t.cluster.ClusterError):
            t.activation_plan(c,[20])

    def test_no_mutation_on_projection_failure(self):
        _,s,_,_=fixture()
        a=('b'*64,{20:copy.deepcopy(s[1][1])},{})
        c={'master':a,'peers':[{'mapping':{1:20},'worker':s}]}
        with patch.object(t.daily,'response',return_value=b'{"success":true}') as req,patch.object(t,'await_projection',side_effect=t.cluster.ClusterError('unknown')),patch('deploy_wizard.publication_body') as publish:
            with self.assertRaises(t.cluster.ClusterError):
                t.enable_one(Mock(),Mock(),c,1,20)
            req.assert_called_once()
            self.assertEqual(req.call_args.args[1:3],('POST','inbounds/setEnable/20'))
            publish.assert_not_called()

    def test_native_public_enabled_blocks_migration(self):
        with patch.object(t.os.path,'lexists',return_value=True),patch.object(t.boot,'private_json',return_value={'phase':'published'}),patch.object(t.cert,'call') as call:
            with self.assertRaises(t.cluster.ClusterError):
                t.native_private()
            call.assert_not_called()

    def test_pending_migration_blocks_users(self):
        with patch.object(t,'present',return_value=True),patch.object(t,'topology',side_effect=t.cluster.ClusterError('pending')):
            with self.assertRaises(t.cluster.ClusterError):
                t.user_guard(Mock(),Mock())

    def test_migration_failure_stops_services_and_never_retries_registration(self):
        reg={'master':('a'*64,{},{}),'worker':('b'*64,{},{}),'digest':'c'*64}
        cfg={'panels':[{'guid':'a'*64}]}
        fresh={'registration':reg,'new':{'panels':[{'guid':'a'*64},{'guid':'b'*64}]},'old_reload':{},
               'binding':{'domains':['example.com']},'certs':{},'center_state':{},'master':Mock()}
        events=[]
        def save(path,data,**kwargs):
            events.append((path,copy.deepcopy(data)))
        with patch.object(t.center,'locked',return_value=contextlib.nullcontext()),patch.object(t.center,'load',return_value=cfg),patch.object(t,'preflight',return_value=fresh),patch.object(t.cert,'private_dir'),patch.object(t.boot,'save_to',side_effect=save),patch.object(t.cert,'ok'),patch.object(t.cert,'call',return_value=(0,'inactive')),patch.object(t.center,'call'),patch.object(t.center,'save_state'),patch.object(t.center,'stop_service') as stop,patch.object(t.center,'state_for',return_value={}),patch.object(t.reg,'execute',side_effect=t.cluster.ClusterError('unknown')) as execute:
            with self.assertRaises(t.cluster.ClusterError):
                t.execute({},cfg,Mock(),'edge','JP',['tag'],fresh)
            execute.assert_called_once()
            self.assertEqual([data['phase'] for path,data in events if path==t.STATE],['pending','failed'])
            self.assertGreaterEqual(stop.call_count,2)

    def test_confirmation_drift_no_write(self):
        old={'binding':{},'certs':{},'old_reload':{},'new':{},'center_state':{},'registration':{'digest':'a'}}
        fresh=dict(old,binding={'changed':True})
        with patch.object(t.center,'locked',return_value=contextlib.nullcontext()),patch.object(t.center,'load',return_value={}),patch.object(t,'preflight',return_value=fresh),patch.object(t.boot,'save_to') as save:
            with self.assertRaises(t.cluster.ClusterError):
                t.execute({}, {},Mock(),'edge','JP',['tag'],old)
            save.assert_not_called()

    def test_recovery_refuses_unverified_registration(self):
        s={'master':'a'*64}
        with patch.object(t.boot,'private_json',return_value={'phase':'pending'}),patch.object(t.online,'capture') as capture:
            with self.assertRaises(t.cluster.ClusterError):
                t.verify_registered({},s,{})
            capture.assert_not_called()

    def test_recovery_rejects_unrelated_path(self):
        s={'master':'a'*64,'recovery':'/tmp/other.json'}
        with patch.object(t.boot,'private_json') as read:
            with self.assertRaises(t.cluster.ClusterError):
                t.recovery_evidence({},s)
            read.assert_not_called()
