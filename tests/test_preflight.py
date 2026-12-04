import unittest
from unittest.mock import patch
import preflight as p


class PreflightTests(unittest.TestCase):
    def clean(self):
        return {'os': {'ID': 'debian', 'VERSION_ID': '13'}, 'root': True,
                'ports': {('tcp', 22)}, 'services': {s: 'not-found' for s in p.SERVICES},
                'paths': [], 'systemd': True, 'free_bytes': 2 * 1024**3}

    def test_clean_master(self):
        self.assertEqual(p.assess(self.clean(), 'master'), [])

    def test_protocol_specific_ports(self):
        self.assertEqual(p.parse_ports('tcp LISTEN 0 4096 [::]:443 [::]:*\nudp UNCONN 0 0 *:443 *:*\n'), {('tcp', 443), ('udp', 443)})

    def test_unknown_ports_fail_closed(self):
        d = self.clean(); d['ports'] = None
        self.assertTrue(any('无法确认端口' in x for x in p.assess(d, 'node')))
        with self.assertRaises(ValueError):
            p.parse_ports('unexpected output')

    def test_existing_service_blocks_fresh(self):
        d = self.clean(); d['services']['sing-box'] = 'loaded'; d['ports'].add(('tcp', 443))
        issues = p.assess(d, 'master')
        self.assertTrue(any('禁止覆盖' in x for x in issues))
        self.assertTrue(any('TCP 443' in x for x in issues))

    def test_existing_role_never_fresh(self):
        self.assertTrue(p.assess(self.clean(), 'existing'))

    def test_unknown_service_fail_closed(self):
        d = self.clean(); d['services']['x-ui'] = 'unknown'
        self.assertTrue(any('无法确认' in x for x in p.assess(d, 'master')))

    def test_disk_and_os(self):
        d = self.clean(); d['free_bytes'] = 0; d['os']['ID'] = 'ubuntu'
        self.assertEqual(len(p.assess(d, 'node')), 2)

    def test_report_readonly(self):
        with patch.object(p, 'collect', return_value=self.clean()), patch('builtins.input', return_value='3'), patch('builtins.print') as out, patch.object(p, 'command') as cmd:
            p.preflight()
            cmd.assert_not_called()
            self.assertIn('未执行任何部署', str(out.call_args_list))


if __name__ == '__main__':
    unittest.main()
