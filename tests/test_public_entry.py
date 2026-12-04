import contextlib
import unittest
from unittest.mock import patch
import public_entry as p


class PublicTests(unittest.TestCase):
    def setUp(self):
        import pathlib
        self.script=patch.object(p,'SCRIPT',pathlib.Path('/opt/vps-manager/releases/0.1.11/public_entry.py'))
        self.script.start()
        self.addCleanup(self.script.stop)
    def test_ip(self):
        self.assertEqual(p.public_ip('1.1.1.1'),'1.1.1.1')
        for ip in ('127.0.0.1','10.0.0.1','::1','224.1.1.1','0.0.0.0','1.1.1.1:80'):
            with self.assertRaises(p.PublicError):
                p.public_ip(ip)

    def test_units(self):
        units=p.units('1.1.1.1')
        self.assertIn('ListenStream=1.1.1.1:2096',units[p.NAME+'.socket'])
        self.assertIn('127.0.0.1:2096',units[p.NAME+'.service'])
        self.assertNotIn('2053',str(units))
        self.assertIn('DynamicUser=yes',units[p.NAME+'.service'])
        self.assertIn('ExecStartPre=',units[p.NAME+'.socket'])
        self.assertIn('WantedBy=multi-user.target',units[p.NAME+'.socket'])
        self.assertNotIn('Requires=x-ui.service',str(units))
        self.assertNotIn('Requires=vps-manager-firewall.service',str(units))

    def test_dns_mismatch(self):
        with patch.object(p.socket,'getaddrinfo',return_value=[(2,1,6,'',('8.8.8.8',2096))]):
            with self.assertRaises(p.PublicError):
                p.dns_check('example.com','1.1.1.1')

    def test_dns_match(self):
        with patch.object(p.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',2096))]):
            p.dns_check('example.com','1.1.1.1')

    def test_interface(self):
        with patch.object(p.panel,'cmd',return_value='[{"flags":["UP"],"addr_info":[{"family":"inet","local":"1.1.1.1"}]}]'):
            p.interface_check('1.1.1.1')
            with self.assertRaises(p.PublicError):
                p.interface_check('8.8.8.8')

    def test_manual(self):
        with patch('builtins.input',return_value='1'),patch.object(p,'guard') as guard:
            p.public_publish()
            guard.assert_not_called()

    def test_cancel(self):
        with patch('builtins.input',side_effect=['2','1.1.1.1','NO']),patch.object(p,'guard',return_value=('example.com','x',{},{})),patch.object(p,'publish') as publish:
            p.public_publish()
            publish.assert_not_called()

    def test_existing_reload(self):
        with patch.object(p.os.path,'lexists',return_value=True):
            with self.assertRaises(p.PublicError):
                p.require_no_reload()

    def test_probe_invalid(self):
        with patch.object(p,'endpoint_factory') as f:
            f.return_value.return_value.getresponse.return_value.status=404
            p.probe_denied('example.com','1.1.1.1','a'*32)
            f.return_value.return_value.getresponse.return_value.status=200
            with self.assertRaises(p.PublicError):
                p.probe_denied('example.com','1.1.1.1','a'*32)

    def test_verify_wrong_listener(self):
        with patch.object(p,'local_addresses',return_value=['0.0.0.0:2096']),patch.object(p.sub,'fetch_yaml') as fetch:
            with self.assertRaises(p.PublicError):
                p.verify_endpoint('1.1.1.1',('example.com',[('x',{},False)],{}))
            fetch.assert_not_called()

    def test_publish_before_enable(self):
        with patch.object(p.boot,'save_to') as save,patch.object(p.system_init,'create_exact'),patch.object(p.cert,'ok',side_effect=['','','','','enabled']) as cmd,patch.object(p,'verify_endpoint') as verify:
            p.publish('1.1.1.1',('example.com','x',{},{}))
            verify.assert_called_once()
            self.assertEqual(cmd.call_args_list[2].args[0],['systemctl','start',p.NAME+'.socket'])
            self.assertEqual(cmd.call_args_list[3].args[0],['systemctl','enable',p.NAME+'.socket'])
            self.assertEqual(save.call_count,2)

    def test_failed_publish_stops(self):
        with patch.object(p.boot,'save_to'),patch.object(p.system_init,'create_exact'),patch.object(p.cert,'ok') as cmd,patch.object(p,'verify_endpoint',side_effect=p.PublicError('bad TLS')),patch.object(p,'stop_units') as stop:
            with self.assertRaises(p.PublicError):
                p.publish('1.1.1.1',('example.com','x',{},{}))
            stop.assert_called_once()
            self.assertFalse(any(c.args[0][:2]==['systemctl','enable'] for c in cmd.call_args_list))

    def test_boot_ready_disabled(self):
        with patch.object(p.cert,'root_required'),patch.object(p.boot,'private_json',return_value={'phase':'disabled'}),patch.object(p,'check_firewall') as guard:
            with self.assertRaises(p.PublicError):
                p.check_ready()
            guard.assert_not_called()

    def test_boot_ready_wrong_digest(self):
        record={'phase':'published','script':str(p.SCRIPT),'ip':'1.1.1.1','units_hash':'bad'}
        with patch.object(p.cert,'root_required'),patch.object(p.boot,'private_json',return_value=record),patch.object(p,'check_firewall') as guard:
            with self.assertRaises(p.PublicError):
                p.check_ready()
            guard.assert_not_called()


if __name__=='__main__':
    unittest.main()
