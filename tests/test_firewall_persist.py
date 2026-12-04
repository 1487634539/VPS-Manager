import contextlib
import pathlib
import unittest
from unittest.mock import patch,Mock
import firewall as f
import firewall_persist as p


class PersistTests(unittest.TestCase):
    def plan(self):
        return {'schema':1,'ssh_ports':[22,2222],'rule_digest':'a'*64,
                'ssh_digest':'b'*64,'script':'/opt/vps-manager/releases/0.1.9/firewall_persist.py'}

    def test_unit_order(self):
        u=p.unit_text(self.plan()['script'])
        self.assertIn('Before=network-pre.target fail2ban.service x-ui.service shutdown.target',u)
        self.assertIn('WantedBy=multi-user.target',u)
        self.assertNotIn('ExecStop=',u)
        self.assertNotIn('flush ruleset',u)

    def test_path_rejected(self):
        for path in ('/tmp/test.py','/opt/vps-manager/current/firewall_persist.py','/opt/vps-manager/releases/0.1.9/firewall_persist.py\n'):
            with self.assertRaises(f.FirewallError):
                p.unit_text(path)

    def test_digest_stable(self):
        x='{"nftables":[{"metainfo":{"version":"1"}},{"rule":{"handle":3,"expr":[{"counter":{"packets":1,"bytes":50}},{"drop":null}]}}]}'
        y=x.replace('"version":"1"','"version":"2"').replace('"handle":3','"handle":99').replace('"packets":1','"packets":99')
        self.assertEqual(f.rule_digest(x),f.rule_digest(y))
        self.assertNotEqual(f.rule_digest(x),f.rule_digest(y.replace('"drop"','"accept"')))

    def test_manifest(self):
        self.assertEqual(p.validate_manifest(self.plan()),self.plan())
        for v in ([22,22],[],[0],['22']):
            with self.assertRaises(f.FirewallError):
                p.validate_manifest(dict(self.plan(),ssh_ports=v))

    def test_conflict_enabled(self):
        with patch.object(f,'run',side_effect=[(0,'loaded'),(0,'enabled'),(3,'inactive')]):
            with self.assertRaises(f.FirewallError):
                p.system_unit_idle('nftables.service')

    def test_conflict_disabled(self):
        with patch.object(f,'run',side_effect=[(0,'loaded'),(1,'disabled'),(3,'inactive')]):
            p.system_unit_idle('nftables.service')

    def test_missing_unit(self):
        with patch.object(f,'run',return_value=(1,'not-found')) as r:
            p.system_unit_idle('nftables.service')
            r.assert_called_once()

    def test_cancel_no_writes(self):
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(p,'candidate',return_value=self.plan()),patch('builtins.input',return_value='NO'),patch.object(p.system_init,'create_exact') as write:
            p.persist_enable()
            write.assert_not_called()

    def test_enable_no_restart(self):
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(p,'candidate',return_value=self.plan()),patch('builtins.input',return_value='YES'),patch.object(p.system_init,'create_exact'),patch.object(f,'checked',side_effect=['','','','enabled']) as cmd:
            p.persist_enable()
        calls=[c.args[0] for c in cmd.call_args_list]
        self.assertIn(['systemctl','enable',p.NAME],calls)
        self.assertFalse(any('--now' in c or 'restart' in c for c in calls))

    def test_boot_ssh_changed(self):
        plan=self.plan()
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(p,'read_manifest',return_value=plan),patch.object(p,'SCRIPT',pathlib.Path(plan['script'])),patch.object(p,'ssh_config_digest',return_value='c'*64),patch.object(f,'checked') as cmd:
            with self.assertRaises(f.FirewallError):
                p.boot_apply()
            cmd.assert_not_called()

    def boot_mocks(self):
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        plan=self.plan()
        for target in [patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(p,'read_manifest',return_value=plan),patch.object(p,'SCRIPT',pathlib.Path(plan['script'])),patch.object(p,'ssh_config_digest',return_value=plan['ssh_digest']),patch.object(p,'conflicts'),patch.object(f,'read_state',return_value=None),patch.object(f,'nft_binary',return_value='/usr/sbin/nft')]:
            stack.enter_context(target)
        return stack

    def test_boot_unknown_table(self):
        stack=self.boot_mocks()
        stack.enter_context(patch.object(f,'tables',return_value={('inet','foreign')}))
        cmd=stack.enter_context(patch.object(f,'checked'))
        with self.assertRaises(f.FirewallError):
            p.boot_apply()
        cmd.assert_not_called()

    def test_boot_success(self):
        stack=self.boot_mocks()
        old={('inet','f2b-table')}
        stack.enter_context(patch.object(f,'tables',side_effect=[old,old,old|{('inet',f.TABLE)}]))
        stack.enter_context(patch.object(f,'fingerprint',return_value='a'*64))
        cmd=stack.enter_context(patch.object(f,'checked'))
        state=stack.enter_context(patch.object(f,'write_state'))
        p.boot_apply()
        self.assertEqual(cmd.call_args_list[0].args[0][1:3],['-c','-f'])
        self.assertEqual(state.call_args.args[0]['origin'],'boot')

    def test_boot_mismatch_cleanup(self):
        stack=self.boot_mocks()
        stack.enter_context(patch.object(f,'tables',return_value=set()))
        stack.enter_context(patch.object(f,'fingerprint',return_value='c'*64))
        stack.enter_context(patch.object(f,'checked'))
        remove=stack.enter_context(patch.object(f,'remove_own_table'))
        with self.assertRaises(f.FirewallError):
            p.boot_apply()
        remove.assert_called_once()

    def test_rollback_blocks_persistence(self):
        with patch.object(f,'locked',return_value=contextlib.nullcontext()),patch.object(f.os.path,'lexists',return_value=True),patch.object(f,'remove_own_table') as remove:
            with self.assertRaises(f.FirewallError):
                f.rollback()
            remove.assert_not_called()


if __name__=='__main__':
    unittest.main()
