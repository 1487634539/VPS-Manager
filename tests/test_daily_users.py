import contextlib
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock,patch
import daily_users as u
import manager_menu as m


class MenuTests(unittest.TestCase):
    def test_nine_categories_and_back(self):
        self.assertEqual(len(m.GROUPS),9)
        run=Mock()
        answers=iter(['4','1','0','1','1','0','0'])
        self.assertEqual(m.show('test',run,lambda _:next(answers)),0)
        self.assertEqual([c.args[0] for c in run.call_args_list],['users','deploy-start'])

    def test_all_actions_reachable(self):
        import manager
        names=[a for _,items in m.GROUPS for _,a in items]+[a for _,a in m.FLEET_GROUP]
        self.assertEqual(len(names),len(set(names)))
        self.assertEqual(set(names),set(manager.ACTIONS))

    def test_quick_shortcuts_keep_numbering(self):
        run=Mock()
        answers=iter(['q4','Q2','Q9','4','1','0','0'])
        self.assertEqual(m.show('test',run,lambda _:next(answers)),0)
        self.assertEqual([c.args[0] for c in run.call_args_list],['cluster-users','release-check','deploy-import','users'])
        import manager
        self.assertTrue(all(a in manager.ACTIONS for _,_,a in m.QUICK))

    def test_eof(self):
        self.assertEqual(m.show('test',Mock(),Mock(side_effect=EOFError)),0)


class UserTests(unittest.TestCase):
    def test_allowlist(self):
        api=u.UserAPI(Mock())
        with patch.object(u,'response') as req:
            for kind in ('nodes/add','clients/del','server/importDB'):
                with self.assertRaises(u.UserError):
                    api.read(kind)
            with self.assertRaises(u.UserError):
                api.write('edit','tester',{'uuid':'bad'})
            with self.assertRaises(u.UserError):
                api.write('nodes/add','tester',{})
            req.assert_not_called()

    def test_single_target(self):
        api=u.UserAPI(Mock())
        with patch.object(u,'response',return_value=b'{"success":true}') as req:
            api.write('edit','tester',{'enable':False})
            self.assertEqual(req.call_args.args[1:3],('POST','clients/update/tester'))
            api.write('detach','tester',{'inboundIds':[2]})
            self.assertEqual(req.call_args.args[1:3],('POST','clients/tester/detach'))

    def test_backup_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp)/'src.db'
            with contextlib.closing(sqlite3.connect(p)) as db:
                db.execute('CREATE TABLE clients(id INTEGER)')
                db.execute('CREATE TABLE inbounds(id INTEGER)')
                db.commit()
            out=u.backup_file(p.read_bytes(),pathlib.Path(tmp))
            self.assertEqual(out.stat().st_mode&0o777,0o600)
            with self.assertRaises(u.UserError):
                u.backup_file(b'not sqlite',pathlib.Path(tmp))

    def test_remote_topology_block(self):
        api=Mock()
        api.read.side_effect=[{'panelVersion':'3.12.0','panelGuid':'one'},[{'id':1}]]
        with self.assertRaises(u.UserError):
            u.snapshot(api)
        self.assertEqual(api.read.call_count,2)

    def test_inconsistent_membership(self):
        api=Mock()
        row={'id':1,'protocol':'trojan','enable':True,'settings':'{"clients":[]}'}
        api.read.side_effect=[{'panelVersion':'3.12.0','panelGuid':'one'},[],[row],
                              [{'id':1,'email':'tester','inboundIds':[1]}]]
        with self.assertRaises(u.UserError):
            u.snapshot(api)

    def test_pending_blocks(self):
        with patch.object(u.os.path,'lexists',return_value=True),patch.object(u.boot,'private_json',return_value={'phase':'pending'}):
            with self.assertRaises(u.UserError):
                u.assert_available(pathlib.Path('/tmp/state'))

    def test_protect_old_deployment(self):
        with patch.object(u.certificate,'root_required'),patch('managed_panel.present',return_value=False),patch.object(u.os.path,'lexists',return_value=True):
            with self.assertRaises(u.UserError):
                u.guard_environment()

    def test_scope_and_no_retries(self):
        api=Mock()
        snap=('a'*64,{}, {})
        with tempfile.TemporaryDirectory() as tmp,patch.object(u,'guard_environment'),patch.object(u.drafts,'lock',return_value=contextlib.nullcontext()),patch.object(u,'journal_folder',return_value=pathlib.Path(tmp)),patch.object(u,'snapshot',return_value=snap),patch.object(u,'backup_file',return_value=pathlib.Path(tmp)/'backup.db'),patch.object(u.boot,'save_to') as save:
            api.write.side_effect=u.UserError('unknown')
            with self.assertRaises(u.UserError):
                u.apply(api,snap,'tester','add',{'email':'tester'},[1])
            api.write.assert_called_once_with('add','tester',{'client':{'email':'tester'},'inboundIds':[1]})
            self.assertEqual(save.call_count,1)
            self.assertEqual(save.call_args.args[1]['phase'],'pending')

    def test_permissions_remove_first(self):
        api=Mock()
        snap=('a'*64,{}, {})
        old={'client':{'id':1,'email':'tester'},'inboundIds':[1,2]}
        with tempfile.TemporaryDirectory() as tmp,patch.object(u,'guard_environment'),patch.object(u.drafts,'lock',return_value=contextlib.nullcontext()),patch.object(u,'journal_folder',return_value=pathlib.Path(tmp)),patch.object(u,'snapshot',return_value=snap),patch.object(u,'detail',return_value=old),patch.object(u,'backup_file',return_value=pathlib.Path(tmp)/'backup.db'),patch.object(u.boot,'save_to'),patch.object(u,'verify_change') as verify:
            u.apply(api,snap,'tester','permissions',{},[2,3],old)
            self.assertEqual([c.args[0] for c in api.write.call_args_list],['detach','attach'])
            self.assertEqual(verify.call_count,2)

    def test_reset_guard(self):
        api=Mock()
        snap=('a'*64,{}, {})
        old={'client':{'id':1,'email':'tester','enable':False,'totalGB':100},'inboundIds':[1],'usedTraffic':100}
        with tempfile.TemporaryDirectory() as tmp,patch.object(u,'guard_environment'),patch.object(u.drafts,'lock',return_value=contextlib.nullcontext()),patch.object(u,'journal_folder',return_value=pathlib.Path(tmp)),patch.object(u,'snapshot',return_value=snap),patch.object(u,'detail',return_value=old):
            with self.assertRaises(u.UserError):
                u.apply(api,snap,'tester','reset',{},[1],old)
            api.write.assert_not_called()
            api.backup.assert_not_called()

    def test_stable_ignores_only_embedded_update_timestamp(self):
        def snap(client):
            return ('a',{1:{'id':1,'enable':True,'settings':{'clients':[client]}}},{})
        original={'email':'x','password':'secret','enable':True,'created_at':1,'updated_at':2}
        self.assertEqual(u.stable(snap(original)),u.stable(snap(dict(original,updated_at=3))))
        for change in ({'password':'other'},{'enable':False},{'created_at':4},{'totalGB':123}):
            self.assertNotEqual(u.stable(snap(original)),u.stable(snap(dict(original,**change))))

    def test_verify_other_change(self):
        api=Mock()
        before=('a'*64,{}, {})
        after=('a'*64,{}, {'other':{'email':'other'}})
        with patch.object(u,'snapshot',return_value=after):
            with self.assertRaises(u.UserError):
                u.verify_change(api,before,'tester','delete',{},[],None)

    def test_reject_shared_subid(self):
        api=Mock()
        row={'id':1,'email':'tester','subId':'shared','inboundIds':[1]}
        api.read.return_value={'client':row,'inboundIds':[1],'externalLinks':[]}
        with self.assertRaises(u.UserError):
            u.detail(api,'tester',('a'*64,{}, {'tester':row,'other':{'subId':'shared'}}))

    def test_cancellation(self):
        with patch.object(u.server_registry,'select_api',return_value=None),patch.object(u,'UserAPI') as api:
            u.users()
            api.assert_not_called()


if __name__=='__main__':
    unittest.main()
