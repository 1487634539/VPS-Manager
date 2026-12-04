"""Integration candidate routing, closed fleet plan import and readiness checks."""
import contextlib
import copy
import io
import pathlib
import unittest
from unittest.mock import patch,Mock

import deploy_wizard as w
import fleet_deploy_plan as plans
import manager
import ops_monitor as monitor
import upgrade_workflow as upgrade
import release_readiness as ready
import test_deploy_v07 as fixture

def fleet():
    p=fixture.plan()
    p['public']=False
    q=copy.deepcopy(p)
    q.update(role='node',ip='8.8.4.4',prefix='Worker',user='',protocols=[],quota=0,days=0,reset='never',reset_day=1,public=False)
    q['domains']={'panel':'worker-panel.'+p['zone'],'node':'worker-node.'+p['zone']}
    q['options'].update(region='US-LA',center=False,center_public=False,publish_auto=False,
                        worker_master_ip=p['ip'],worker_reload=True,center_proxy=False)
    return {'schema':1,'plans':[p,q]}

class FleetPlan(unittest.TestCase):
    def test_valid_plan_and_local_selection(self):
        data=fleet()
        p,q=plans.validate(data)
        with patch.object(plans.public,'interface_check') as check:
            self.assertEqual(plans.select_local(data['plans'],q['ip']),q)
            check.assert_called_once_with(q['ip'])
        self.assertEqual(w.steps(q)[-1],'worker-handoff')
        self.assertEqual(w.steps(p)[-1],'backup')

    def test_duplicate_addresses_domains_and_wrong_master(self):
        for mutation in (
            lambda p,q:q.update(ip=p['ip']),
            lambda p,q:q.update(prefix=p['prefix']),
            lambda p,q:q['domains'].update(panel=p['domains']['panel']),
            lambda p,q:q['options'].update(worker_master_ip='9.9.9.9'),
            lambda p,q:q['options'].update(worker_reload=False),
            lambda p,q:q.update(token='not-allowed'),
            lambda p,q:q.update(target=p['domains']['node']),
        ):
            data=fleet()
            mutation(*data['plans'])
            with self.assertRaises(w.DeployError): plans.validate(data)

    def test_import_cancel_does_not_save_or_run(self):
        data=fleet();p=data['plans'][0];run=Mock()
        with patch.object(plans.cert,'root_required'),patch.object(w,'lock',return_value=contextlib.nullcontext()), \
             patch.object(plans.os.path,'lexists',return_value=False),patch.object(plans,'load',return_value=data['plans']), \
             patch.object(plans,'select_local',return_value=p),patch.object(plans.init,'ensure_fresh'), \
             patch.object(plans.init,'plan'),patch.object(w,'show_plan'),patch.object(w,'save') as save, \
             patch('builtins.input',side_effect=['/root/fleet.json',p['ip'],'NO']):
            self.assertFalse(plans.import_and_run(run))
            save.assert_not_called();run.assert_not_called()

    def test_import_binds_machine_and_runs_once(self):
        data=fleet();p=data['plans'][0];run=Mock(return_value=True)
        with patch.object(plans.cert,'root_required'),patch.object(w,'lock',return_value=contextlib.nullcontext()), \
             patch.object(plans.os.path,'lexists',return_value=False),patch.object(plans,'load',return_value=data['plans']), \
             patch.object(plans,'select_local',return_value=p),patch.object(plans.init,'ensure_fresh'), \
             patch.object(plans.init,'plan'),patch.object(w,'show_plan'),patch.object(w,'machine',return_value='test-machine'), \
             patch.object(w,'save') as save,patch('builtins.input',side_effect=['/root/fleet.json',p['ip'],'YES']):
            self.assertTrue(plans.import_and_run(run))
            self.assertEqual(save.call_args.args[0]['machine'],'test-machine')
            self.assertEqual(save.call_args.args[0]['next'],0)
            run.assert_called_once_with()

class Upgrade(unittest.TestCase):
    def test_routing(self):
        n=upgrade.next_action
        self.assertEqual(n('0.9.0',{'0.9.0'},'0.9.0',True),'timer')
        self.assertEqual(n('0.9.0',{'0.9.0'},'1.0.0',True),'master')
        self.assertEqual(n('0.9.0',{'0.9.0'},None,False),'local')
        self.assertEqual(n('0.9.0',{'1.0.0'},'1.0.0',True),'switch')
        self.assertEqual(n('1.0.0',{'1.0.0'},None,False),'ready')
        for v,p,t in [('0.8.0',set(),None),('1.0.0',{'0.9.0'},None),('0.9.0',set(),'0.8.0')]:
            with self.assertRaises(monitor.OpsError): n(v,p,t,False)

    def test_one_entry_drives_all_confirmed_stages(self):
        with patch.object(upgrade,'inspect',side_effect=[{'action':a} for a in ('timer','master','switch','ready')]), \
             patch.object(upgrade,'migrate_timer',return_value=True) as timer,patch.object(upgrade.fleet,'upgrade',return_value=True) as master, \
             patch.object(upgrade.update,'switch',return_value=True) as switch:
            self.assertTrue(upgrade.run())
            timer.assert_called_once_with();master.assert_called_once_with();switch.assert_called_once_with(target='1.0.0')

    def test_nonprogress_refuses_replay(self):
        with patch.object(upgrade,'inspect',return_value={'action':'timer'}),patch.object(upgrade,'migrate_timer',return_value=True) as timer:
            with self.assertRaises(monitor.OpsError): upgrade.run()
            timer.assert_called_once_with()

    def test_pending_business_journal_blocks_version_change(self):
        gate=pathlib.Path('/etc/vps-manager/deploy-plan.json')
        with patch.object(upgrade.update.os.path,'lexists',side_effect=lambda p:p==gate), \
             patch.object(upgrade.boot,'private_json',return_value={'phase':'pending','next':2}):
            with self.assertRaises(monitor.OpsError): upgrade.update.migration_guard()
        with patch.object(upgrade.update.os.path,'lexists',side_effect=lambda p:p==gate), \
             patch.object(upgrade.boot,'private_json',return_value={'phase':'ready','next':0}):
            upgrade.update.migration_guard()

    def test_cancel_stops_workflow(self):
        with patch.object(upgrade,'inspect',return_value={'action':'timer'}),patch.object(upgrade,'migrate_timer',return_value=False), \
             patch.object(upgrade,'status') as status,patch.object(upgrade.fleet,'upgrade') as other:
            self.assertFalse(upgrade.run());status.assert_not_called();other.assert_not_called()

class Readiness(unittest.TestCase):
    def test_output_redaction_and_failure(self):
        def error():
            print('SECRET-TOKEN')
            raise RuntimeError('SECRET-PASSWORD')
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ready.outcome('固定标签',error),{'check':'固定标签','status':'failed'})
        self.assertNotIn('SECRET',out.getvalue())
        self.assertEqual(ready.outcome('检查',lambda:False)['status'],'failed')

    def test_backup_identity_set(self):
        m={'panels':[{'guid':'a'},{'guid':'b'}]}
        self.assertTrue(ready.matching_bundle(m,[{'guid':'b'},{'guid':'a'}]))
        for entries in ([],[{'guid':'a'}],[{'guid':'a'},{'guid':'a'}],[{'guid':'a'},{'guid':'c'}]):
            with self.assertRaises(monitor.OpsError): ready.matching_bundle(m,entries)

    def test_readiness_keeps_external_gates_unverified(self):
        report={'time':'now','checks':[{'check':'本机','status':'passed'}],
                'external':[{'check':'公网','status':'not-verified'}]}
        with patch.object(ready,'collect',return_value=report),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(ready.check())
        self.assertIn('待实机证据',out.getvalue())
        self.assertIn('不是生产发布授权',out.getvalue())

    def test_json_report_external_not_verified(self):
        import json
        report={'time':'now','checks':[{'check':'本机','status':'failed'}],
                'external':[{'check':'公网','status':'not-verified'}]}
        with patch.object(ready,'collect',return_value=report),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(ready.check_json())
        self.assertEqual(json.loads(out.getvalue()),report)

    def test_failure_exit_code(self):
        with patch.dict(manager.ACTIONS,{'release-check':lambda:False}):
            self.assertEqual(manager.run('release-check'),1)
