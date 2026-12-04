import unittest, tempfile, pathlib, sqlite3
from unittest.mock import patch
import manager as m

class Tests(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(m.valid_domain('JP.Example.COM.'),'jp.example.com')
        for s in ('example','a..com','-a.com','a.com/path'):
            with self.assertRaises(m.Failure): m.valid_domain(s)
    def test_dns(self):
        spec=m.dns_plan('example.com','jp.example.com','1.1.1.1')
        self.assertEqual(spec['type'],'A'); self.assertFalse(spec['proxied'])
        self.assertEqual(m.dns_decision([],spec),'create')
        self.assertEqual(m.dns_decision([spec],spec),'same')
        self.assertEqual(m.dns_decision([dict(spec,content='8.8.8.8')],spec),'conflict')
        self.assertEqual(m.dns_decision([spec,spec],spec),'conflict')
        for name,ip in [('evil.com','1.1.1.1'),('example.com','1.1.1.1'),('a.example.com','127.0.0.1')]:
            with self.assertRaises(m.Failure): m.dns_plan('example.com',name,ip)
    def test_ipv6(self):
        self.assertEqual(m.dns_plan('example.com','jp.example.com','2606:4700:4700::1111')['type'],'AAAA')
    def test_url(self):
        self.assertEqual(m.panel_url('https://example.com:2053/abc/'),'https://example.com:2053/abc')
        for s in ('http://example.com','https://u:p@example.com','https://example.com/?x=1'):
            with self.assertRaises(m.Failure): m.panel_url(s)
    def test_schema(self):
        with self.assertRaises(m.Failure): m.list_result({'obj':{}},'obj')
    def test_manual_dns_no_api(self):
        with patch.object(m,'load',return_value={'zone':'example.com','cloudflare_mode':'manual'}),patch('builtins.input',side_effect=['jp.example.com','1.1.1.1']),patch.object(m,'request') as r:
            m.dns_action(); r.assert_not_called()
    def test_api_readonly(self):
        with patch.object(m,'load',return_value={'panel_url':'https://example.com/base','xui_mode':'auto'}),patch.object(m.getpass,'getpass',return_value='test-token'),patch.object(m,'request',return_value={'obj':[{'id':1,'password':'DO_NOT_PRINT'}]}) as r,patch('builtins.print') as p:
            m.xui_check(); self.assertEqual(r.call_count,2); self.assertNotIn('DO_NOT_PRINT',str(p.call_args_list)); self.assertTrue(all(len(c.args)==2 for c in r.call_args_list))
    def test_subscription_audit_cli_exit_status(self):
        with patch.object(m.center,'audit',return_value=True):
            self.assertEqual(m.run('subscription-center-audit'),0)
        with patch.object(m.center,'audit',return_value=False),patch('sys.stderr'):
            self.assertEqual(m.run('subscription-center-audit'),1)

    def test_no_redirect(self):
        self.assertIsNone(m.NoRedirect().redirect_request(None,None,None,None,None,None))
if __name__=='__main__': unittest.main()
