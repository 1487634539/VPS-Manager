import pathlib
import tempfile
import unittest
from unittest.mock import patch
import system_init as s


class InitTests(unittest.TestCase):
    def test_swap_size(self):
        self.assertEqual(s.check_swap_size(512), 512)
        self.assertEqual(s.check_swap_size(0), 0)
        for val in (-1, 64, 4097, True):
            with self.assertRaises(s.InitError):
                s.check_swap_size(val)

    def test_swap_existing(self):
        header = 'Filename Type Size Used Priority\n'
        self.assertEqual(s.existing_swap(header, '# none\n'), 'none')
        self.assertEqual(s.existing_swap(header, '/swapfile none swap sw 0 0\n'), 'configured')
        self.assertEqual(s.existing_swap(header+'/dev/zram0 partition 512 0 100\n', ''), 'active')

    def test_bbr_conflicts(self):
        self.assertEqual(s.sysctl_conflicts('net.core.default_qdisc = fq\n# net.core.default_qdisc = no\n'), [])
        self.assertEqual(s.sysctl_conflicts('-net/ipv4/tcp_congestion_control = cubic # local\n'),
                         ['net.ipv4.tcp_congestion_control'])

    def test_create_exact(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)/'test.conf'
            self.assertTrue(s.create_exact(path, 'hello\n'))
            self.assertFalse(s.create_exact(path, 'hello\n'))
            with self.assertRaises(s.InitError):
                s.create_exact(path, 'different')
            self.assertEqual(path.read_text(), 'hello\n')

    def test_no_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d)/'link'
            path.symlink_to(pathlib.Path(d)/'absent')
            with self.assertRaises(s.InitError):
                s.create_exact(path, 'test')

    def test_timezone(self):
        with patch.object(s, 'capture', return_value=(0, 'Asia/Shanghai\nEtc/UTC')):
            self.assertEqual(s.check_timezone('Asia/Shanghai'), 'Asia/Shanghai')
            for v in ('/etc/passwd', '../x', 'Unknown'):
                with self.assertRaises(s.InitError):
                    s.check_timezone(v)

    def test_package_install_missing_only(self):
        with patch.object(s, 'execute') as run, patch.object(s, 'installed', return_value=True):
            s.apply_packages(['curl'])
            self.assertEqual(run.call_count, 2)
            args = run.call_args.args[0]
            self.assertIn('--no-remove', args)
            self.assertIn('--no-upgrade', args)
            self.assertNotIn('upgrade', args)
            self.assertEqual(args[-1], 'curl')

    def test_package_noop(self):
        with patch.object(s, 'execute') as run:
            s.apply_packages([])
            run.assert_not_called()

    def test_existing_role_no_writes(self):
        with patch('builtins.input', return_value='3'), patch.object(s.preflight,'collect',return_value={}), patch.object(s.preflight,'preflight_report'), patch.object(s,'execute') as run, patch.object(s,'plan') as plan:
            s.system_init()
            run.assert_not_called()
            plan.assert_not_called()

    def test_cancel_no_writes(self):
        p={'zone':'Asia/Shanghai','size':512,'bbr':True,'ntp':'timesyncd','missing':[],'swap':'create'}
        with patch('builtins.input',side_effect=['1','','','','NO']),patch.object(s,'ensure_fresh'),patch.object(s,'plan',return_value=p),patch.object(s,'execute') as run:
            s.system_init()
            run.assert_not_called()

    def test_conflict_blocks_before_plan(self):
        with patch('builtins.input',return_value='1'),patch.object(s.preflight,'collect'),patch.object(s.preflight,'assess',return_value=['已有服务']),patch.object(s,'plan') as plan:
            with self.assertRaises(s.InitError):
                s.system_init()
            plan.assert_not_called()

    def test_fstab_compare_and_replace(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'fstab'
            path.write_text('old\n'); path.chmod(0o640)
            with patch.object(s,'FSTAB',path):
                with self.assertRaises(s.InitError):
                    s.replace_fstab('different\n','new\n')
                self.assertEqual(path.read_text(),'old\n')
                s.replace_fstab('old\n','new\n')
                self.assertEqual(path.read_text(),'new\n')
                self.assertEqual(path.stat().st_mode & 0o777,0o640)


if __name__ == '__main__':
    unittest.main()
