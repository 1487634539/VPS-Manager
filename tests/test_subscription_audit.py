"""Read-only online subscription deployment audit regression tests."""
import contextlib
import pathlib
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch

import subscription_center as admin


class AuditTests(unittest.TestCase):
    def test_private_file_permissions(self):
        path=Mock()
        good=SimpleNamespace(st_mode=stat.S_IFREG | 0o600,st_uid=0)
        path.lstat.return_value=good
        self.assertTrue(admin.private_file_ok(path))
        for mode,owner in ((stat.S_IFREG | 0o640,0),
                           (stat.S_IFREG | 0o600,1000),
                           (stat.S_IFLNK | 0o777,0),
                           (stat.S_IFDIR | 0o700,0)):
            path.lstat.return_value=SimpleNamespace(st_mode=mode,st_uid=owner)
            self.assertFalse(admin.private_file_ok(path))

    def audit_fixture(self,*,phase='verified',active=True,timer=True,cert_ok=True,upstream_ok=True):
        cfg={'panels':[{'guid':'x'}],'accounts':{'sensitive-user':{'binding':'hidden'}},
             'domain':'example.test'}
        state={'phase':phase,'cert_digest':'correct'}
        folder=pathlib.Path('/root/fake-certificate')
        calls=[]
        original=admin.call
        def unit_call(*args,**kwargs):
            calls.append(args)
            if '--property=FragmentPath' in args:
                return str(admin.UNITS/(admin.NAME+'.service'))
            return ''
        def active_fn(unit=None):
            return timer if unit==admin.RENEW+'.timer' else active
        snapshot=object()
        def capture(_):
            if not upstream_ok:
                raise RuntimeError('SECRET-UPSTREAM-TOKEN')
            return snapshot
        def cert_digest(*_):
            return 'correct' if cert_ok else 'different'
        return cfg,state,folder,calls,unit_call,active_fn,capture,cert_digest

    def execute(self,*,phase='verified',active=True,timer=True,cert_ok=True,upstream_ok=True):
        cfg,state,folder,calls,unit_call,active_fn,capture,cert_digest=self.audit_fixture(
            phase=phase,active=active,timer=timer,cert_ok=cert_ok,upstream_ok=upstream_ok)
        prints=[]
        safe_dir=SimpleNamespace(st_mode=stat.S_IFDIR|0o700,st_uid=0)
        with patch.object(admin,'locked',return_value=contextlib.nullcontext()),\
             patch.object(admin.os.path,'lexists',side_effect=lambda path:path!=admin.public.CENTER_PROXY_STATE),\
             patch.object(admin,'load',return_value=cfg),\
             patch.object(admin,'state_for',return_value=state),\
             patch.object(admin,'folder_for',return_value=folder),\
             patch.object(admin,'private_file_ok',return_value=True),\
             patch.object(pathlib.Path,'lstat',return_value=safe_dir),\
             patch.object(admin,'cert_digest',side_effect=cert_digest),\
             patch.object(admin,'ensure_units') as ensure,\
             patch.object(admin,'call',side_effect=unit_call),\
             patch.object(admin,'is_active',side_effect=active_fn),\
             patch.object(admin,'tls_probe') as tls,\
             patch.object(admin.center,'capture',side_effect=capture) as upstream,\
             patch.object(admin.center,'signature',return_value='unchanged'),\
             patch.object(admin.center,'authorized_nodes',return_value=([],{})) as users,\
             patch.object(admin,'save_config') as save_cfg,\
             patch.object(admin,'save_state') as save_state,\
             patch.object(admin,'stop_service') as stop,\
             patch.object(admin,'activate') as activate,\
             patch('builtins.print',side_effect=lambda *args,**kwargs:prints.append(' '.join(map(str,args)))):
            result=admin.audit()
        save_cfg.assert_not_called()
        save_state.assert_not_called()
        stop.assert_not_called()
        activate.assert_not_called()
        self.assertNotIn('sensitive-user',' '.join(prints))
        self.assertNotIn('SECRET-UPSTREAM-TOKEN',' '.join(prints))
        return result,prints,tls,upstream,users,ensure,calls

    def test_healthy_deployment_reads_all_and_never_writes(self):
        ok,lines,tls,upstream,users,ensure,calls=self.execute()
        self.assertTrue(ok)
        tls.assert_called_once()
        self.assertEqual(upstream.call_count,2)
        users.assert_called_once()
        ensure.assert_called_once()
        self.assertTrue(any('全部通过' in line for line in lines))

    def test_upstream_failure_fails_closed_and_redacts_error(self):
        ok,lines,_,upstream,_,_,_=self.execute(upstream_ok=False)
        self.assertFalse(ok)
        self.assertEqual(upstream.call_count,1)
        self.assertTrue(any('真实主从拓扑' in line and '失败' in line for line in lines))

    def test_certificate_drift_is_visible_without_reload(self):
        ok,lines,_,_,_,_,_=self.execute(cert_ok=False)
        self.assertFalse(ok)
        self.assertTrue(any('证书有效性' in line and '失败' in line for line in lines))

    def test_stopped_service_skips_tls_and_reports_healthy_stop(self):
        ok,lines,tls,upstream,_,_,_=self.execute(phase='stopped',active=False,timer=False)
        self.assertTrue(ok)
        tls.assert_not_called()
        self.assertEqual(upstream.call_count,2)
        self.assertTrue(any('HTTPS' in line and '跳过' in line for line in lines))

    def test_mismatched_service_state_fails(self):
        ok,lines,tls,_,_,_,_=self.execute(active=False)
        self.assertFalse(ok)
        tls.assert_not_called()
        self.assertTrue(any('服务与证书定时器' in line and '失败' in line for line in lines))


if __name__=='__main__':
    unittest.main()
