import contextlib
import unittest
from unittest.mock import patch, MagicMock
import firewall as f


class FirewallTests(unittest.TestCase):
    def test_render_scope(self):
        rules = f.render({2222})
        self.assertIn('create table inet vps_manager_filter', rules)
        self.assertIn('tcp dport { 80, 443, 2053, 2096, 2222, 8443 }', rules)
        self.assertIn('udp dport { 443, 8443 }', rules)
        self.assertNotIn('flush ruleset', rules)
        self.assertNotIn('delete table', rules)
        self.assertNotIn('hook forward', rules)

    def test_bad_ports(self):
        for ports in (set(), {0}, {65536}, {True}, {'22'}):
            with self.assertRaises(f.FirewallError):
                f.render(ports)

    def test_ssh_session(self):
        port, digest = f.parse_session('192.0.2.1 1234 192.0.2.2 2222')
        self.assertEqual(port, 2222)
        self.assertNotEqual(digest, f.parse_session('192.0.2.1 1235 192.0.2.2 2222')[1])
        self.assertEqual(f.parse_session('2001:db8::1 1234 2001:db8::2 22')[0], 22)
        for value in ('', 'x 22 y 22', '192.0.2.1 0 192.0.2.2 22'):
            with self.assertRaises(f.FirewallError):
                f.parse_session(value)

    def test_listeners(self):
        raw = 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 128 [::]:443 [::]:* users:(("xray",pid=2,fd=4))'
        self.assertEqual(f.parse_listeners(raw), ({2222,443}, {2222}))
        with self.assertRaises(f.FirewallError):
            f.parse_listeners('broken')

    def test_unknown_tables(self):
        self.assertTrue(f.allowed_tables({('inet','f2b-table')}))
        self.assertFalse(f.allowed_tables({('inet',f.TABLE)}))
        self.assertFalse(f.allowed_tables({('ip','filter')}))

    def test_parse_tables(self):
        self.assertEqual(f.parse_tables('{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"f2b-table"}}]}'), {('inet','f2b-table')})
        with self.assertRaises(f.FirewallError):
            f.parse_tables('{}')

    def test_preview_no_writes(self):
        with patch('builtins.input',return_value='1'),patch.object(f,'checked') as cmd,patch.object(f,'safety_check') as check:
            f.firewall()
            cmd.assert_not_called()
            check.assert_not_called()

    def test_cancel_no_writes(self):
        with patch('builtins.input',side_effect=['2','NO']),patch.object(f,'safety_check',return_value=(set(),{22},'session')),patch.object(f,'checked') as cmd:
            f.firewall()
            cmd.assert_not_called()

    def trial_mocks(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch('builtins.input',side_effect=['2','YES']))
        stack.enter_context(patch.object(f,'locked',return_value=contextlib.nullcontext()))
        stack.enter_context(patch.object(f,'safety_check',return_value=(set(),{22},'session')))
        stack.enter_context(patch.object(f,'read_state',return_value=None))
        stack.enter_context(patch.object(f,'write_state'))
        stack.enter_context(patch.object(f,'STATE',MagicMock()))
        stack.enter_context(patch.object(f,'fingerprint',return_value='a'*64))
        stack.enter_context(patch.object(f,'replace_state'))
        stack.enter_context(patch.object(f.os.path,'lexists',return_value=False))
        stack.enter_context(patch.object(f,'nft_binary',return_value='/usr/sbin/nft'))
        return stack

    def test_timer_before_apply(self):
        stack = self.trial_mocks()
        stack.enter_context(patch.object(f,'tables',side_effect=[set(),{('inet',f.TABLE)},{('inet',f.TABLE)}]))
        cmd = stack.enter_context(patch.object(f,'checked',side_effect=['','','active','']))
        f.firewall()
        args = [x.args[0] for x in cmd.call_args_list]
        self.assertEqual(args[0][1:3], ['-c','-f'])
        self.assertEqual(args[1][0], 'systemd-run')
        self.assertEqual(args[2][0], 'systemctl')
        self.assertEqual(args[3][1:3], ['-f','-'])

    def test_timer_failure_no_apply(self):
        stack = self.trial_mocks()
        cmd = stack.enter_context(patch.object(f,'checked',side_effect=['',f.FirewallError('timer error')]))
        with self.assertRaises(f.FirewallError):
            f.firewall()
        self.assertEqual(cmd.call_count,2)

    def test_rollback_scope(self):
        with patch.object(f,'tables',side_effect=[{('inet',f.TABLE),('inet','f2b-table')},{('inet','f2b-table')}]),patch.object(f,'nft_binary',return_value='/usr/sbin/nft'),patch.object(f,'checked') as cmd:
            f.remove_own_table()
            cmd.assert_called_once_with(['/usr/sbin/nft','delete','table','inet',f.TABLE])

    def test_stale_timer_no_delete(self):
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(f,'read_state',return_value={'id':'different','phase':'pending'}),patch.object(f,'remove_own_table') as delete:
            f.rollback('old')
            delete.assert_not_called()

    def test_kept_timer_no_delete(self):
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(f,'read_state',return_value={'id':'same','phase':'kept'}),patch.object(f,'remove_own_table') as delete:
            f.rollback('same')
            delete.assert_not_called()

    def test_same_ssh_cannot_keep(self):
        with patch('builtins.input',return_value='YES'),patch.object(f,'parse_session',return_value=(22,'same')),patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(f,'read_state',return_value={'id':'trial','phase':'pending','session':'same'}),patch.object(f,'checked') as cmd:
            with self.assertRaises(f.FirewallError):
                f.firewall_keep()
            cmd.assert_not_called()

    def test_expiring_trial_cannot_keep(self):
        with patch('builtins.input',return_value='YES'),patch.object(f,'parse_session',return_value=(22,'new')),patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(f,'read_state',return_value={'id':'trial','phase':'pending','session':'old','deadline':100}),patch.object(f.time,'monotonic',return_value=95),patch.object(f,'checked') as cmd:
            with self.assertRaises(f.FirewallError):
                f.firewall_keep()
            cmd.assert_not_called()


if __name__ == '__main__':
    unittest.main()
