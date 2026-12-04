import unittest
from unittest.mock import patch
import deploy_wizard as w
import public_entry as public
from test_deploy_v07 import plan


class ProxyTests(unittest.TestCase):
    def test_opt_in_only_and_old_order_unchanged(self):
        old=plan()
        new=plan(center_proxy=True)
        self.assertNotIn('center-proxy',w.steps(old))
        self.assertEqual(w.steps(new)[-3:],['center-local','center-proxy','backup'])
        self.assertEqual(w.center_bind(new),'127.0.0.1')
        self.assertEqual(w.center_bind(old),old['ip'])
        self.assertEqual(w.extra_ports(new),{2443})
        with self.assertRaises(w.DeployError):
            w.validate(plan(center_proxy=True,center_public=False))

    def test_fixed_tls_socket_not_reality(self):
        units=public.center_proxy_units('1.1.1.1','/opt/vps-manager/releases/0.7.0/public_entry.py')
        self.assertIn('ListenStream=1.1.1.1:2443',units[public.CENTER_PROXY+'.socket'])
        self.assertIn('DefaultDependencies=no',units[public.CENTER_PROXY+'.socket'])
        self.assertIn('WantedBy=multi-user.target',units[public.CENTER_PROXY+'.socket'])
        self.assertIn('Before=shutdown.target',units[public.CENTER_PROXY+'.socket'])
        self.assertIn('127.0.0.1:2443',units[public.CENTER_PROXY+'.service'])
        self.assertNotIn('ListenStream=1.1.1.1:443',units[public.CENTER_PROXY+'.socket'])
        with self.assertRaises(public.PublicError):
            public.center_proxy_units('1.1.1.1','/tmp/x.py')

    def test_profile_rejects_unapproved_plan(self):
        with patch.object(w,'check_deploy_firewall') as firewall:
            with self.assertRaises(public.PublicError):
                public.center_proxy_profile(plan())
            firewall.assert_not_called()
