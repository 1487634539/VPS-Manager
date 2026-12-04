import contextlib
import pathlib
import unittest
from unittest.mock import patch
import cert_reload as r


class ReloadTests(unittest.TestCase):
    def plan(self):
        return {'panel':'panel.example.com','subscription':'sub.example.com',
                'domains':['panel.example.com','sub.example.com'],'ports':[['tcp',443]],'binding_hash':'test'}

    def state(self):
        return {'phase':'armed','plan':self.plan(),'loaded':{'panel.example.com':'old'},'pending':None}

    def test_binding_path(self):
        r.require_pair(r.pair('panel.example.com'),'panel.example.com')
        with self.assertRaises(r.ReloadError):
            r.require_pair(('/root/cert/fullchain.pem','/root/cert/privkey.pem'),'panel.example.com')

    def test_unchanged(self):
        s=self.state()
        with patch.object(r,'snapshots',return_value=s['loaded']),patch.object(r.panel,'cmd') as cmd,patch.object(r,'save') as save:
            r.reconcile(s,self.plan())
            cmd.assert_not_called()
            save.assert_not_called()

    def test_config_drift(self):
        with patch.object(r,'snapshots') as snap,patch.object(r.panel,'cmd') as cmd:
            with self.assertRaises(r.ReloadError):
                r.reconcile(self.state(),dict(self.plan(),binding_hash='changed'))
            snap.assert_not_called()
            cmd.assert_not_called()

    def test_pending_blocks(self):
        with patch.object(r.panel,'cmd') as cmd:
            with self.assertRaises(r.ReloadError):
                r.reconcile(dict(self.state(),phase='pending'),self.plan())
            cmd.assert_not_called()

    def test_change_restart_once(self):
        s=self.state()
        new={'panel.example.com':'new'}
        with patch.object(r,'snapshots',return_value=new),patch.object(r,'catalog',return_value=self.plan()),patch.object(r,'verify') as verify,patch.object(r,'save') as save,patch.object(r.panel,'cmd') as cmd:
            r.reconcile(s,self.plan())
            cmd.assert_called_once_with(['systemctl','restart','x-ui'],timeout=60)
            verify.assert_called_once_with(self.plan())
            self.assertEqual(save.call_count,2)
            self.assertEqual(s['phase'],'armed')
            self.assertEqual(s['loaded'],new)

    def test_restart_failure_blocks_next(self):
        s=self.state()
        with patch.object(r,'snapshots',return_value={'panel.example.com':'new'}),patch.object(r,'save'),patch.object(r.panel,'cmd',side_effect=r.panel.PanelError('failure')) as cmd:
            with self.assertRaises(r.panel.PanelError):
                r.reconcile(s,self.plan())
            self.assertEqual(s['phase'],'failed')
            with self.assertRaises(r.ReloadError):
                r.reconcile(s,self.plan())
            cmd.assert_called_once()

    def test_post_verify_failure(self):
        s=self.state()
        with patch.object(r,'snapshots',return_value={'panel.example.com':'new'}),patch.object(r,'save'),patch.object(r.panel,'cmd'),patch.object(r,'verify',side_effect=r.ReloadError('bad TLS')):
            with self.assertRaises(r.ReloadError):
                r.reconcile(s,self.plan())
            self.assertEqual(s['phase'],'failed')
            self.assertEqual(s['loaded'],{'panel.example.com':'old'})

    def test_second_change_during_restart(self):
        s=self.state()
        with patch.object(r,'snapshots',side_effect=[{'panel.example.com':'new'},{'panel.example.com':'newer'}]),patch.object(r,'save'),patch.object(r.panel,'cmd'),patch.object(r,'verify'),patch.object(r,'catalog',return_value=self.plan()):
            with self.assertRaises(r.ReloadError):
                r.reconcile(s,self.plan())
            self.assertEqual(s['phase'],'failed')

    def test_timer_pinned(self):
        units=r.unit_contents('/opt/vps-manager/releases/0.1.10/cert_reload.py')
        self.assertIn('OnUnitInactiveSec=15min',units[r.NAME+'.timer'])
        self.assertIn('--reconcile',units[r.NAME+'.service'])
        self.assertNotIn('certbot renew',units[r.NAME+'.service'])
        with self.assertRaises(r.ReloadError):
            r.unit_contents('/opt/vps-manager/current/cert_reload.py')

    def test_skip_during_renewal(self):
        s=dict(self.state(),script=str(r.SCRIPT))
        with patch.object(r.cert,'locked',return_value=contextlib.nullcontext()),patch.object(r.drafts,'lock',return_value=contextlib.nullcontext()),patch.object(r.boot,'private_json',return_value=s),patch.object(r.cert,'call',return_value=(0,'active')),patch.object(r,'catalog') as catalog:
            r.scheduled()
            catalog.assert_not_called()

    def test_scheduled_failed_no_restart(self):
        s=dict(self.state(),phase='failed',script=str(r.SCRIPT))
        with patch.object(r.cert,'locked',return_value=contextlib.nullcontext()),patch.object(r.drafts,'lock',return_value=contextlib.nullcontext()),patch.object(r.boot,'private_json',return_value=s),patch.object(r,'reconcile') as run:
            r.scheduled()
            run.assert_not_called()

    def test_cancel_enable(self):
        with patch.object(r.cert,'root_required'),patch.object(r,'unit_contents',return_value={}),patch.object(r.os.path,'lexists',return_value=False),patch('builtins.input',return_value='NO'),patch.object(r,'save') as save,patch.object(r,'catalog') as catalog:
            r.reload_enable()
            save.assert_not_called()
            catalog.assert_not_called()


if __name__=='__main__':
    unittest.main()
