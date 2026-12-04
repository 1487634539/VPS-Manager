import unittest
from unittest.mock import Mock,patch
import managed_panel as m
import subscription as sub
import public_entry as public


class ManagedTests(unittest.TestCase):
    def row(self,clients=(),**kw):
        return dict({'id':1,'protocol':'trojan','port':8443,'enable':True,'excludeFromSub':False,
                     'settings':{'clients':list(clients)},'streamSettings':{},'sniffing':{}},**kw)

    def test_static_topology(self):
        a=m.topology({1:self.row()})
        b=m.topology({1:self.row([{'email':'test','password':'secret'}])})
        self.assertEqual(a,b)
        self.assertNotEqual(a,m.topology({1:self.row(enable=False)}))
        self.assertNotEqual(a,m.topology({1:self.row(excludeFromSub=True)}))
        self.assertNotEqual(a,m.topology({1:self.row(port=8444)}))

    def test_allowed(self):
        s={'topology':{'1':{'enabled':True,'published':True},'2':{'enabled':True,'published':False},
                       '3':{'enabled':False,'published':True}}}
        self.assertEqual(m.allowed(s),{1})

    def test_pending_state_blocks(self):
        with patch.object(m.boot,'private_json',return_value={'schema':1,'phase':'migrating'}):
            with self.assertRaises(m.ManagedError):
                m.state_ready()

    def test_bundle_routes_each_user(self):
        d='example.com'
        a={'type':'vless'}
        b={'type':'trojan'}
        with patch.object(sub,'fetch_yaml',side_effect=[{'a':1},{'b':2}]) as fetch,patch.object(sub,'verify_document') as verify:
            count=sub.verify_bundle((d,[('a'*32,a,False),('b'*32,b,False)],{}))
            self.assertEqual(count,2)
            self.assertEqual(verify.call_args_list[0].args,({'a':1},a,{}))
            self.assertEqual(verify.call_args_list[1].args,({'b':2},b,{}))
            self.assertEqual(fetch.call_count,2)

    def test_duplicate_subid(self):
        with patch.object(sub,'fetch_yaml',return_value=None):
            with self.assertRaises(sub.SubscriptionError):
                sub.verify_bundle(('example.com',[('a'*32,{},True),('a'*32,{},True)],{}))

    def test_optional_empty_not_provider(self):
        with patch.object(sub,'fetch_yaml',return_value={'proxies':[],'proxy-providers':{'x':{}}}):
            with self.assertRaises(sub.SubscriptionError):
                sub.verify_bundle(('example.com',[('a'*32,{},True)],{}))

    def test_optional_denial(self):
        with patch.object(sub,'fetch_yaml',return_value=None),patch.object(sub,'verify_document') as verify:
            self.assertEqual(sub.verify_bundle(('example.com',[('a'*32,{},True)],{})),1)
            verify.assert_not_called()

    def test_public_bundle(self):
        bundle=('example.com',[('a'*32,{},False),('b'*32,{},True)],{})
        with patch.object(public,'local_addresses',return_value=['127.0.0.1:2096','1.1.1.1:2096']),patch.object(public.sub,'verify_bundle') as verify,patch.object(public,'probe_denied') as denied,patch.object(public.panel,'listeners_check'):
            public.verify_endpoint('1.1.1.1',bundle)
            self.assertEqual(verify.call_args.args[0],bundle)
            self.assertEqual(denied.call_args.args[2],{'a'*32,'b'*32})

    def test_legacy_bundle(self):
        with patch.object(m,'present',return_value=False),patch.object(sub,'verified_context',return_value=('example.com','a'*32,{},{})):
            self.assertEqual(sub.subscription_bundle(),('example.com',[('a'*32,{},False)],{}))

    def test_migrate_cancel(self):
        with patch.object(m.cert,'root_required'),patch('builtins.input',return_value='NO'),patch.object(m,'migration_plan') as plan:
            self.assertFalse(m.migrate())
            plan.assert_not_called()

    def test_managed_pending_journal_blocks(self):
        import daily_users as users
        row=self.row()
        snap=('a'*64,{1:row},{})
        state={'guid':snap[0],'topology':m.topology(snap[1])}
        with patch.object(m,'state_ready',return_value=state),patch.object(m,'is_local',return_value=True),patch.object(users,'snapshot',return_value=snap),patch.object(users,'assert_available',side_effect=users.UserError('pending')):
            with self.assertRaises(users.UserError):
                m.inspect(Mock())

    def test_topology_drift_blocks(self):
        import daily_users as users
        snap=('a'*64,{1:self.row(port=1234)},{})
        state={'guid':snap[0],'topology':m.topology({1:self.row()})}
        with patch.object(m,'state_ready',return_value=state),patch.object(m,'is_local',return_value=True),patch.object(users,'snapshot',return_value=snap):
            with self.assertRaises(m.ManagedError):
                m.inspect(Mock())

    def test_migration_state_not_ready(self):
        record={'schema':1,'phase':'migrating','guid':'a'*64,'topology':{str(i):{} for i in range(1,5)}}
        with patch.object(m.boot,'private_json',return_value=record):
            with self.assertRaises(m.ManagedError):
                m.state_ready()
            self.assertEqual(m.state_ready(allow_migrating=True),record)

    def test_inactive_service_blocks_write(self):
        with patch.object(m.os.path,'lexists',return_value=True),patch.object(m.boot,'private_json',return_value={'phase':'armed'}),patch.object(m.cert,'call',return_value=(3,'inactive')):
            with self.assertRaises(m.ManagedError):
                m.services_ready()


if __name__=='__main__':
    unittest.main()
