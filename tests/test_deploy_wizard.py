import ast
import inspect
import unittest
from unittest.mock import Mock,patch
import deploy_wizard as w


class WizardTests(unittest.TestCase):
    def plan(self):
        return {'role':'master','cloudflare_mode':'auto','xui_mode':'auto','zone':'example.com',
                'ip':'1.1.1.1','domains':{'panel':'panel.example.com','node':'node.example.com','subscription':'sub.example.com'},
                'acme':'dns','email':'ops@example.com','staging':True,'timezone':'Asia/Shanghai','swap':512,'bbr':True,
                'prefix':'Test','target':'target.example.net','user':'tester','protocols':['vless','hysteria'],
                'quota':100,'days':30,'reset':'monthly','reset_day':1,'public':True}

    def test_order(self):
        s=w.steps(self.plan())
        for first,second in [('firewall-trial','ssh-confirm'),('ssh-confirm','firewall-persist'),
                             ('cert-issue:subscription','panel'),('panel','drafts'),('drafts','client'),
                             ('client','activate'),('subscription','subscription-ready'),
                             ('subscription-ready','public'),('public','cert-reload'),('cert-reload','backup')]:
            self.assertLess(s.index(first),s.index(second))

    def test_manual_dns(self):
        p=dict(self.plan(),cloudflare_mode='manual',acme='http')
        self.assertFalse(any(s.startswith('dns:') for s in w.steps(p)))
        self.assertIn('dns-ready',w.steps(p))

    def test_manual_panel(self):
        s=w.steps(dict(self.plan(),xui_mode='manual',public=False))
        self.assertEqual(s[-1],'manual-panel')
        self.assertNotIn('panel',s)
        self.assertNotIn('public',s)

    def test_domain_scope(self):
        p=self.plan()
        p['domains']['node']='other.net'
        with self.assertRaises(w.DeployError):
            w.validate(p)

    def test_duplicate_domain(self):
        p=self.plan()
        p['domains']['node']=p['domains']['panel']
        with self.assertRaises(w.DeployError):
            w.validate(p)

    def test_protocols(self):
        for protocols in ([],['vless','vless'],['bad']):
            with self.assertRaises(w.DeployError):
                w.validate(dict(self.plan(),protocols=protocols))

    def test_dns_token_required(self):
        with self.assertRaises(w.DeployError):
            w.validate(dict(self.plan(),cloudflare_mode='manual'))

    def test_manual_public_blocked(self):
        with self.assertRaises(w.DeployError):
            w.validate(dict(self.plan(),xui_mode='manual'))

    def test_unexpected_prompt(self):
        with self.assertRaises(w.DeployError):
            w.Answers({'known':'1'})('unknown')

    def test_exact_prompt(self):
        def action(*,ask):
            self.assertEqual(ask('value'),'1')
            self.assertEqual(ask('confirm'),'YES')
            return True
        self.assertTrue(w.invoke(action,{'value':'1'},approved=['confirm']))

    def test_unconsumed_param(self):
        with self.assertRaises(w.DeployError):
            w.invoke(lambda **kw: True,{'unused':'1'})

    def test_not_complete(self):
        with self.assertRaises(w.DeployError):
            w.invoke(lambda **kw: None)

    def test_explicit_cancel(self):
        def action(*,ask):
            self.assertEqual(ask('confirm'),'NO')
        with patch('builtins.input',return_value='NO'):
            self.assertFalse(w.invoke(action,interactive=['confirm']))

    def state(self):
        with patch.object(w,'machine',return_value='test'):
            return w.new_state(self.plan())

    def test_pending_no_retry(self):
        s=self.state()
        s['phase']='pending'
        with patch.object(w,'stage') as stage:
            with self.assertRaises(w.DeployError):
                w.execute(s,Mock(),Mock(),Mock())
            stage.assert_not_called()

    def test_failure_retains_pending(self):
        s=self.state()
        with patch.object(w,'save'),patch.object(w,'stage',side_effect=RuntimeError('unknown')):
            with self.assertRaises(RuntimeError):
                w.execute(s,Mock(),Mock(),Mock())
            self.assertEqual(s['phase'],'pending')
            self.assertEqual(s['history'],[])

    def test_cancel_retry_ready(self):
        s=self.state()
        with patch.object(w,'save'),patch.object(w,'stage',return_value=False):
            w.execute(s,Mock(),Mock(),Mock())
            self.assertEqual(s['phase'],'ready')
            self.assertEqual(s['next'],0)

    def test_firewall_pause(self):
        s=self.state()
        seq=w.steps(s['plan'])
        i=seq.index('firewall-trial')
        s.update(next=i,history=seq[:i])
        with patch.object(w,'save'),patch.object(w,'stage',return_value=True) as stage,patch.object(w,'checkpoint') as checkpoint:
            w.execute(s,Mock(),Mock(),Mock())
            stage.assert_called_once()
            checkpoint.assert_not_called()
            self.assertEqual(s['phase'],'waiting')
            self.assertEqual(seq[s['next']],'ssh-confirm')

    def test_wait_checkpoint_no_write(self):
        s=self.state()
        seq=w.steps(s['plan'])
        i=seq.index('dns-ready')
        s.update(next=i,history=seq[:i])
        with patch.object(w,'save'),patch.object(w,'checkpoint',return_value=False),patch.object(w,'stage') as stage:
            w.execute(s,Mock(),Mock(),Mock())
            stage.assert_not_called()
            self.assertEqual(s['phase'],'waiting')
            self.assertEqual(s['next'],i)

    def test_resume_does_not_repeat(self):
        s=self.state()
        seq=w.steps(s['plan'])
        i=len(seq)-1
        s.update(next=i,history=seq[:i])
        with patch.object(w,'save'),patch.object(w.public,'check_firewall'),patch.object(w,'stage',return_value=True) as stage:
            w.execute(s,Mock(),Mock(),Mock())
            self.assertEqual(stage.call_args.args[0],'backup')
            self.assertEqual(s['phase'],'complete')
            self.assertEqual(s['history'],seq)

    def test_no_secret_keys(self):
        s=self.state()
        self.assertNotIn('token',s['plan'])
        self.assertNotIn('password',s['plan'])
        self.assertNotIn('subId',s['plan'])

    def test_resume_firewall_drift_stops_before_write(self):
        s=self.state()
        seq=w.steps(s['plan'])
        i=seq.index('panel')
        s.update(next=i,history=seq[:i])
        with patch.object(w.public,'check_firewall',side_effect=w.public.PublicError('drift')),patch.object(w,'save') as save,patch.object(w,'stage') as stage:
            with self.assertRaises(w.public.PublicError):
                w.execute(s,Mock(),Mock(),Mock())
            stage.assert_not_called()
            save.assert_not_called()
            self.assertEqual(s['phase'],'ready')

    def test_token_failure_before_pending(self):
        s=self.state()
        seq=w.steps(s['plan'])
        i=seq.index('dns:panel')
        s.update(next=i,history=seq[:i])
        with patch.object(w,'Token',return_value=Mock(side_effect=KeyboardInterrupt)),patch.object(w,'save') as save,patch.object(w,'stage') as stage:
            with self.assertRaises(KeyboardInterrupt):
                w.execute(s,Mock(),Mock(),Mock())
            self.assertEqual(s['phase'],'ready')
            save.assert_not_called()
            stage.assert_not_called()

    def test_plan_integrity(self):
        s=self.state()
        s['plan']['quota']=200
        with patch.object(w.boot,'private_json',return_value=s),patch.object(w,'machine',return_value='test'):
            with self.assertRaises(w.DeployError):
                w.read_state()

    def test_history_integrity(self):
        s=self.state()
        s.update(next=1,history=['panel'])
        with patch.object(w.boot,'private_json',return_value=s),patch.object(w,'machine',return_value='test'):
            with self.assertRaises(w.DeployError):
                w.read_state()

    def test_adapter_contracts(self):
        # Read the actual module's ask() literals and execute the coordinator's
        # adapter against them, without running any privileged code.
        cases=[
            ('init',w.init,'system_init',()),
            ('firewall-trial',w.fw,'firewall',()),
            ('firewall-persist',w.persist,'persist_enable',()),
            ('cert-test:node',w.cert,'cert_issue',('域名应解析的公网 IP（IPv4/IPv6 用英文逗号分隔）：',)),
            ('cert-issue:panel',w.cert,'cert_issue',('域名应解析的公网 IP（IPv4/IPv6 用英文逗号分隔）：',)),
            ('renew-test:subscription',w.cert,'cert_renew_test',()),
            ('cert-timer',w.cert,'cert_timer',()),
            ('panel',w.panel,'install_panel',()),
            ('drafts',w.drafts,'inbound_drafts',()),
            ('activate',w.boot,'inbound_activate',()),
            ('subscription',w.sub,'subscription_setup',()),
            ('public',w.public,'public_publish',()),
            ('cert-reload',w.reload,'reload_enable',()),
            ('client',w.boot,'client_create',())]
        rows={i:{'protocol':spec[0],'remark':'Test-'+spec[1],'shareAddr':'node.example.com'} for i,spec in enumerate(w.drafts.SPECS,1)}
        for step,module,name,skip in cases:
            with self.subTest(step=step):
                source=inspect.getsource(getattr(module,name))
                prompts=[n.args[0].value for n in ast.walk(ast.parse(source))
                         if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='ask'
                         and isinstance(n.args[0],ast.Constant) and n.args[0].value not in skip]
                def simulate(*,ask,**kwargs):
                    for prompt in prompts:
                        self.assertIsInstance(ask(prompt),str)
                    return True
                with patch.object(module,name,side_effect=simulate),patch('builtins.input',return_value='YES'),patch.object(w.fw,'read_state',return_value={'phase':'pending','rule_digest':'test','id':'a'*16}),patch.object(w.drafts,'private_record'),patch.object(w.drafts,'API'),patch.object(w.boot,'empty_catalog',return_value=rows):
                    self.assertTrue(w.stage(step,self.state(),Mock(),Mock(),Mock(),Mock()))

    def test_http_and_no_monthly_adapter(self):
        s=self.state()
        s['plan'].update(acme='http',reset='never')
        for step,module,name,skip in [('cert-issue:node',w.cert,'cert_issue',()),
                                      ('client',w.boot,'client_create',('每月重置日 [1～28]：',))]:
            prompts=[n.args[0].value for n in ast.walk(ast.parse(inspect.getsource(getattr(module,name))))
                     if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='ask'
                     and n.args[0].value not in skip]
            def simulate(*,ask,**kwargs):
                for prompt in prompts:
                    ask(prompt)
                return True
            rows={i:{'protocol':spec[0],'remark':'Test-'+spec[1],'shareAddr':'node.example.com'} for i,spec in enumerate(w.drafts.SPECS,1)}
            with patch.object(module,name,side_effect=simulate),patch.object(w.drafts,'private_record'),patch.object(w.drafts,'API'),patch.object(w.boot,'empty_catalog',return_value=rows):
                self.assertTrue(w.stage(step,s,Mock(),Mock(),Mock(),Mock()))


if __name__=='__main__':
    unittest.main()
