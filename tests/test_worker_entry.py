import socket
import threading
import unittest
from unittest.mock import patch

import deploy_wizard as w
import firewall as fw
import firewall_persist as persist
import worker_entry as worker
from test_deploy_v07 import plan


class WorkerTests(unittest.TestCase):
    def test_restricted_rule_and_ssh_conflict(self):
        rules=fw.render({22},[],'8.8.8.8')
        self.assertIn('ip saddr 8.8.8.8 tcp dport 2053 accept',rules)
        self.assertIn('tcp dport { 22, 80, 443, 2096, 8443 }',rules)
        self.assertNotIn('ip saddr',fw.render({22}))
        with self.assertRaises(fw.FirewallError):
            fw.render({2053},[],'8.8.8.8')
        for invalid in ('0.0.0.0','127.0.0.1','8.8.8.8/24','::1','224.0.0.1',None):
            with self.assertRaises(fw.FirewallError):
                fw.checked_panel_peer(invalid)

    def test_manifest(self):
        old={'schema':1,'ssh_ports':[22],'rule_digest':'a'*64,'ssh_digest':'b'*64,
             'script':'/opt/vps-manager/releases/0.7.0/firewall_persist.py'}
        new=dict(old,schema=2,panel_peer='8.8.8.8')
        self.assertEqual(persist.validate_manifest(new),new)
        for bad in (dict(old,panel_peer='8.8.8.8'),dict(new,panel_peer=''),dict(new,ssh_ports=[2053])):
            with self.assertRaises(fw.FirewallError):
                persist.validate_manifest(bad)

    def test_worker_plan_and_profile(self):
        p=plan(center=False,center_public=False,publish_auto=False,worker_master_ip='8.8.8.8')
        del p['domains']['subscription']
        p.update(role='node',user='',protocols=[],quota=0,days=0,reset='never',public=False)
        self.assertEqual(w.steps(p)[-3:],['worker-entry','backup','worker-handoff'])
        self.assertTrue(w.firewall_profile({'panel_peer':'8.8.8.8'},p))
        self.assertFalse(w.firewall_profile({},p))
        with self.assertRaises(w.DeployError):
            w.validate(plan(worker_master_ip='8.8.8.8'))

    def test_uncommitted_worker_entry_not_reconciled(self):
        with patch.object(worker,'profile',return_value=('1.1.1.1','8.8.8.8')),patch.object(worker.boot,'private_json',return_value={'schema':1,'phase':'pending','ip':'1.1.1.1','peer':'8.8.8.8','region':'JP'}):
            with self.assertRaises(worker.public.PublicError):
                worker.verify({'options':{'region':'JP'}})

    def test_unit_fixed_backend_and_privilege(self):
        unit=worker.unit_text('1.1.1.1','8.8.8.8','/opt/vps-manager/releases/0.7.0/worker_entry.py')
        self.assertIn(' --serve 1.1.1.1 8.8.8.8',unit)
        self.assertIn('DynamicUser=yes',unit)
        with self.assertRaises(worker.public.PublicError):
            worker.unit_text('1.1.1.1','8.8.8.8','/tmp/x.py')

    def test_relay_actual_bytes_and_denied_source(self):
        with socket.socket() as backend:
            backend.bind(('127.0.0.1',0))
            backend.listen(1)
            backend.settimeout(3)
            with worker.Relay(('127.0.0.1',0),'127.0.0.2',backend.getsockname()) as relay:
                thread=threading.Thread(target=relay.serve_forever,daemon=True)
                thread.start()
                try:
                    with socket.create_connection(relay.server_address,timeout=2,source_address=('127.0.0.3',0)) as bad:
                        self.assertEqual(bad.recv(1),b'')
                    with socket.create_connection(relay.server_address,timeout=2,source_address=('127.0.0.2',0)) as client:
                        with backend.accept()[0] as upstream:
                            upstream.settimeout(2)
                            client.sendall(b'test')
                            self.assertEqual(upstream.recv(4),b'test')
                            upstream.sendall(b'pass')
                            self.assertEqual(client.recv(4),b'pass')
                finally:
                    relay.shutdown()
                    thread.join(2)
