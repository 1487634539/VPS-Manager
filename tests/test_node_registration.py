import unittest
from unittest.mock import Mock,patch
import node_registration as r


class RegistrationTests(unittest.TestCase):
    def fixture(self):
        a=('a'*64,{}, {})
        b=('b'*64,{1:{'tag':'one','protocol':'trojan','port':8443,'enable':True,'shareAddrStrategy':'node','shareAddr':''},
                    2:{'tag':'two','protocol':'trojan','port':8444,'enable':True,'shareAddrStrategy':'node','shareAddr':''}}, {})
        return a,b

    def test_partial_user_blocked(self):
        a,b=self.fixture()
        client={'client':{'email':'x'},'inboundIds':[1,2]}
        with patch.object(r,'snap',side_effect=[a,b]),patch.object(r,'validated_users',side_effect=[{}, {'x':client}]),patch.object(r.users,'stable',return_value='hash'):
            with self.assertRaises(r.nodes.NodeError):
                r.prepare(Mock(),Mock(),['one'])

    def test_credential_collision(self):
        a,b=self.fixture()
        left={'client':{'email':'x','password':'same'},'inboundIds':[1]}
        right={'client':{'email':'y','password':'same'},'inboundIds':[1]}
        with patch.object(r,'snap',side_effect=[a,b]),patch.object(r,'validated_users',side_effect=[{'x':left},{'y':right}]):
            with self.assertRaises(r.nodes.NodeError):
                r.prepare(Mock(),Mock(),['one'])

    def test_empty_master_and_selected_scope(self):
        a,b=self.fixture()
        with patch.object(r,'snap',side_effect=[a,b]),patch.object(r,'validated_users',side_effect=[{},{}]),patch.object(r.users,'stable',return_value='hash'):
            p=r.prepare(Mock(),Mock(),['one'])
            self.assertEqual(p['selected'],{1:'one'})

    def test_registration_rejects_custom_before_write(self):
        a,b=self.fixture()
        b[1][1].update(shareAddrStrategy='custom',shareAddr='node.example.com')
        with patch.object(r,'snap',side_effect=[a,b]),patch.object(r.users,'response') as response:
            with self.assertRaises(r.nodes.NodeError):
                r.prepare(Mock(),Mock(),['one'])
            response.assert_not_called()

    def test_custom_migration_requires_explicit_opt_in(self):
        a,b=self.fixture()
        b[1][1].update(shareAddrStrategy='custom',shareAddr='node.example.com')
        with patch.object(r,'snap',side_effect=[a,b]),patch.object(r,'validated_users',side_effect=[{},{}]),patch.object(r.users,'stable',return_value='hash'):
            plan=r.prepare(Mock(),Mock(),['one'],migrate_custom=True)
        self.assertTrue(plan['migrate_custom'])
        self.assertEqual(plan['selected'],{1:'one'})

    def test_share_strategy_exact_match(self):
        default={'shareAddrStrategy':'node','shareAddr':''}
        custom={'shareAddrStrategy':'custom','shareAddr':'node.example.com'}
        r.verify_share_addresses(default,default)
        r.verify_share_addresses(custom,custom)
        for other in (default,dict(custom,shareAddr='different.example.com')):
            with self.assertRaises(r.nodes.NodeError):
                r.verify_share_addresses(custom,other)
        with self.assertRaises(r.nodes.NodeError):
            r.verify_share_addresses({},default)

    def test_unselected_projection_rejected(self):
        _,b=self.fixture()
        with self.assertRaises(r.nodes.NodeError):
            r.projection_map({9:{'nodeId':7,'tag':'n7-two'}},{1:'one'},b[1],7)

    def test_correct_projection(self):
        _,b=self.fixture()
        row=dict(b[1][1],nodeId=7,tag='n7-one')
        self.assertEqual(r.projection_map({9:row},{1:'one'},b[1],7),{1:9})

    def test_explicit_enable_true(self):
        with patch.object(r.nodes,'connection',return_value={'enable':False,'inboundTags':['one']}),patch.object(r.users,'response',return_value=b'{"success":true,"obj":{"id":1}}') as req:
            self.assertEqual(r.send(Mock(),Mock(),'edge',['one']),{'id':1})
            self.assertIs(req.call_args.args[3]['enable'],True)

    def test_no_id_no_pause(self):
        master=Mock()
        with patch.object(r.users,'response') as req:
            r.pause_if_known(master,None,'edge',['one'],'a'*64)
            master.get.assert_not_called()
            req.assert_not_called()


if __name__=='__main__':
    unittest.main()
