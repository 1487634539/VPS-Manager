"""v0.7 candidate deployment orchestration, policy and recovery tests."""
import contextlib
import copy
import json
import pathlib
import time
import unittest
from unittest.mock import Mock,patch

import deploy_wizard as w
import manager as m
import node_registration as registration
import test_deploy_wizard as legacy


def plan(**options):
    p=legacy.WizardTests().plan()
    p['options']={'mode':'auto','region':'JP','center':True,
                  'center_public':True,'publish_auto':True}
    p['options'].update(options)
    return p


class PlanTests(unittest.TestCase):
    def test_full_master_plan(self):
        p=plan()
        seq=w.steps(p)
        for a,b in [('firewall-trial','ssh-confirm'),('ssh-confirm','firewall-persist'),
                    ('client','activate'),('subscription','publish-authorized'),
                    ('publish-authorized','subscription-ready'),('subscription-ready','public'),
                    ('public','cert-reload'),('cert-reload','center-local'),('center-local','backup')]:
            self.assertLess(seq.index(a),seq.index(b))
        self.assertEqual(w.extra_ports(p),{2443})

    def test_worker_is_preparation_only(self):
        p=plan(center=False,center_public=False,publish_auto=False)
        del p['domains']['subscription']
        p.update(role='node',user='',protocols=[],quota=0,days=0,reset='never',public=False)
        seq=w.steps(p)
        self.assertEqual(seq[-3:],['panel','drafts','worker-handoff'])
        self.assertNotIn('dns:subscription',seq)
        self.assertNotIn('client',seq)
        self.assertNotIn('center-local',seq)
        self.assertNotIn('cert-issue:subscription',seq)

    def test_worker_rejects_users_and_publication(self):
        p=plan(center=False,center_public=False,publish_auto=False)
        p['role']='node'
        del p['domains']['subscription']
        with self.assertRaises(w.DeployError):
            w.validate(p)

    def test_semi_mode_independent_api_choices(self):
        p=plan(mode='semi',center=False,center_public=False,publish_auto=False)
        p.update(cloudflare_mode='manual',acme='http',xui_mode='manual',public=False)
        seq=w.steps(p)
        self.assertNotIn('dns:panel',seq)
        self.assertEqual(seq[-1],'manual-panel')
        self.assertNotIn('panel',seq)

    def test_full_mode_rejects_manual_api(self):
        with self.assertRaises(w.DeployError):
            w.validate(dict(plan(),cloudflare_mode='manual',acme='http'))

    def test_center_requires_explicit_choice(self):
        with self.assertRaises(w.DeployError):
            w.validate(plan(center=False))
        self.assertEqual(w.extra_ports(plan(center_public=False)),set())

    def test_options_strict(self):
        for key,value in [('region','jp'),('center','yes'),('publish_auto',1),('mode','unknown')]:
            p=plan(**{key:value})
            with self.assertRaises(w.DeployError):
                w.validate(p)

    def test_legacy_format_stays_readable(self):
        p=legacy.WizardTests().plan()
        with patch.object(w,'machine',return_value='fixture'):
            s=w.new_state(p)
            with patch.object(w.boot,'private_json',return_value=s):
                self.assertEqual(w.read_state(),s)
        self.assertEqual(s['schema'],1)
        self.assertNotIn('pending_since',s)
        self.assertNotIn('publish-authorized',w.steps(p))
        self.assertNotIn('center-local',w.steps(p))
        self.assertFalse(w.extra_ports(p))

    def test_v2_format_and_integrity(self):
        with patch.object(w,'machine',return_value='fixture'):
            s=w.new_state(plan())
            with patch.object(w.boot,'private_json',return_value=s):
                self.assertEqual(w.read_state(),s)
                s['plan']['options']['center_public']=False
                with self.assertRaises(w.DeployError):
                    w.read_state()

    def test_auto_confirmation_no_second_prompt(self):
        def fake(*,ask):
            self.assertEqual(ask('confirm'),'YES')
            return True
        with patch('builtins.input',side_effect=AssertionError('unexpected prompt')):
            self.assertTrue(w.approved_stage(plan(),fake,'confirm'))

    def test_semi_confirmation_cancel(self):
        def fake(*,ask):
            return True if ask('confirm')=='YES' else None
        with patch('builtins.input',return_value='NO'):
            self.assertFalse(w.approved_stage(plan(mode='semi'),fake,'confirm'))

    def test_optional_firewall_port_is_exact_and_legacy_unchanged(self):
        original=w.fw.render({22})
        self.assertNotIn('2443',original)
        self.assertIn('tcp dport { 22, 80, 443, 2053, 2096, 2443, 8443 }',
                      w.fw.render({22},[2443]))
        self.assertEqual(original,w.fw.render({22},[]))
        for extra in ([2444],[2443,2443],['2443'],[True],{2443}):
            with self.assertRaises(w.fw.FirewallError):
                w.fw.render({22},extra)

    def test_firewall_manifest_versioned(self):
        old={'schema':1,'ssh_ports':[22],'rule_digest':'a'*64,'ssh_digest':'b'*64,
             'script':'/opt/vps-manager/releases/0.7.0/firewall_persist.py'}
        new=dict(old,schema=2,extra_tcp=[2443])
        self.assertEqual(w.persist.validate_manifest(old),old)
        self.assertEqual(w.persist.validate_manifest(new),new)
        for bad in (dict(old,extra_tcp=[2443]),dict(new,extra_tcp=[]),dict(new,extra_tcp=[2053])):
            with self.assertRaises(w.fw.FirewallError):
                w.persist.validate_manifest(bad)

    def test_public_center_requires_confirmed_firewall_manifest(self):
        with patch.object(w.public,'check_firewall'),patch.object(w.persist,'read_manifest',return_value={}):
            with self.assertRaises(w.DeployError):
                w.check_deploy_firewall(plan())
        with patch.object(w.public,'check_firewall'),patch.object(w.persist,'read_manifest',return_value={'extra_tcp':[2443]}):
            w.check_deploy_firewall(plan())


class RecoveryTests(unittest.TestCase):
    def state(self,step):
        with patch.object(w,'machine',return_value='fixture'):
            s=w.new_state(plan())
        seq=w.steps(s['plan'])
        i=seq.index(step)
        s.update(next=i,history=seq[:i],phase='pending',pending_since=int(time.time()))
        return s

    def test_pending_evidence_is_rechecked_and_only_progress_written(self):
        s=self.state('yaml-dependency')
        with patch.object(w,'lock',return_value=contextlib.nullcontext()),patch.object(w,'read_state',return_value=s), \
             patch.object(w,'reconcile_evidence',return_value=True) as evidence,patch.object(w,'save') as save, \
             patch.object(w,'stage') as stage,patch('builtins.input',return_value='YES'):
            self.assertTrue(w.deploy_reconcile())
            self.assertEqual(evidence.call_count,2)
            stage.assert_not_called()
            save.assert_called_once()
            self.assertEqual(s['phase'],'ready')
            self.assertIsNone(s['pending_since'])
            self.assertEqual(s['history'][-1],'yaml-dependency')

    def test_drift_after_confirm_remains_pending(self):
        s=self.state('yaml-dependency')
        with patch.object(w,'lock',return_value=contextlib.nullcontext()),patch.object(w,'read_state',return_value=s), \
             patch.object(w,'reconcile_evidence',side_effect=[True,False]),patch.object(w,'save') as save, \
             patch.object(w,'stage') as stage,patch('builtins.input',return_value='YES'):
            with self.assertRaises(w.DeployError):
                w.deploy_reconcile()
            save.assert_not_called()
            stage.assert_not_called()
            self.assertEqual(s['phase'],'pending')

    def test_unproven_step_not_recoverable(self):
        for step in ('init','cert-test:panel','renew-test:node','backup'):
            with self.subTest(step=step),self.assertRaises(w.DeployError):
                w.reconcile_evidence(step,plan())

    def test_dns_readback_only(self):
        p=plan()
        spec=m.dns_plan(p['zone'],p['domains']['panel'],p['ip'])
        zone={'name':p['zone'],'id':'a'*32}
        with patch.object(m,'request',side_effect=[{'result':[zone]},{'result':[spec]}]) as req:
            self.assertTrue(m.dns_verify(p['zone'],spec['name'],p['ip'],'token'))
            self.assertTrue(all(len(c.args)==2 for c in req.call_args_list))
        with patch.object(m,'request',side_effect=[{'result':[zone]},{'result':[dict(spec,proxied=True)]}]):
            self.assertFalse(m.dns_verify(p['zone'],spec['name'],p['ip'],'token'))

    def test_dns_recovery_uses_exact_plan(self):
        verify=Mock(return_value=True)
        token=Mock(return_value='private')
        p=plan()
        self.assertTrue(w.reconcile_evidence('dns:node',p,dns_verify=verify,token=token))
        verify.assert_called_once_with(p['zone'],p['domains']['node'],p['ip'],'private')

    def test_pending_timestamp_preserved_after_unknown_write(self):
        s=self.state('init')
        s.update(phase='ready',pending_since=None)
        with patch.object(w,'save'),patch.object(w,'stage',side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                w.execute(s,Mock(),Mock(),Mock())
        self.assertEqual(s['phase'],'pending')
        self.assertIsInstance(s['pending_since'],int)

    def test_user_policy_requires_correct_quota_expiry_and_reset(self):
        p=plan()
        now=int(time.time())
        row={'email':p['user'],'enable':True,'totalGB':p['quota']*1024**3,
             'trafficReset':p['reset'],'trafficResetDay':p['reset_day'],
             'expiryTime':now*1000+p['days']*86400000}
        w.verify_user_policy(p,row,pending_since=now)
        for change in ({'totalGB':0},{'trafficReset':'never'},{'expiryTime':0},{'enable':False}):
            with self.assertRaises(w.DeployError):
                w.verify_user_policy(p,dict(row,**change),pending_since=now)


class PublishTests(unittest.TestCase):
    def before(self):
        rows=w.drafts.payloads('Test','node.example.com','target.example.net',pathlib.Path('/tmp/cert'),
                               ('a'*43,'b'*43),'a'*16)
        result={i:dict(row,id=i,nodeId=0,tag='tag'+str(i)) for i,row in enumerate(rows,1)}
        result[4]['enable']=True
        return ('a'*64,result,{})

    def test_only_publication_bit_changes(self):
        before=self.before()
        after=copy.deepcopy(before)
        after[1][4]['excludeFromSub']=False
        with patch.object(w.daily,'response',return_value=b'{"success":true}') as response, \
             patch.object(registration,'snap',return_value=after):
            self.assertEqual(w.publish_inbound(Mock(),before,4),after)
        self.assertEqual(response.call_count,1)
        args=response.call_args.args
        self.assertEqual(args[1:3],('POST','inbounds/update/4'))
        self.assertFalse(args[3]['excludeFromSub'])
        self.assertEqual(json.loads(args[3]['settings']),before[1][4]['settings'])
        self.assertTrue(all(after[1][i]['excludeFromSub'] for i in (1,2,3)))

    def test_unenabled_or_remote_inbound_never_written(self):
        before=self.before()
        with patch.object(w.daily,'response') as response:
            with self.assertRaises(w.DeployError):
                w.publish_inbound(Mock(),before,1)
            before[1][4]['nodeId']=1
            with self.assertRaises(w.DeployError):
                w.publish_inbound(Mock(),before,4)
            response.assert_not_called()

    def test_unexpected_other_inbound_change_stops(self):
        before=self.before()
        after=copy.deepcopy(before)
        after[1][4]['excludeFromSub']=False
        after[1][3]['excludeFromSub']=False
        with patch.object(w.daily,'response',return_value=b'{"success":true}') as response, \
             patch.object(registration,'snap',return_value=after):
            with self.assertRaises(w.DeployError):
                w.publish_inbound(Mock(),before,4)
        response.assert_called_once()


if __name__=='__main__':
    unittest.main()
