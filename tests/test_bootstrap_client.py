import pathlib
import unittest
from unittest.mock import Mock, patch
import bootstrap_client as b
import inbound_drafts as d


class BootstrapTests(unittest.TestCase):
    def body(self):
        return b.payload('tester',[1,2,3,4],list(b.PROTOCOLS),50,30,'monthly',1,now=1000)

    def test_quota_bytes(self):
        c=self.body()['client']
        self.assertEqual(c['totalGB'],50*1024**3)
        self.assertEqual(c['expiryTime'],1000000+30*86400000)
        self.assertEqual(c['trafficReset'],'monthly')
        self.assertEqual(c['trafficResetDay'],1)

    def test_all_supported_cycles(self):
        for cycle in ('never','daily','weekly','monthly'):
            day=28 if cycle=='monthly' else 1
            client=b.payload('tester',[1],['trojan'],1,0,cycle,day)['client']
            self.assertEqual(client['trafficReset'],cycle)
            self.assertEqual(client['trafficResetDay'],day)
        with self.assertRaises(b.ClientError):
            b.payload('tester',[1],['trojan'],1,0,'weekly',2)

    def test_unlimited(self):
        c=b.payload('tester',[2],['hysteria'],0,0,'never',1)['client']
        self.assertEqual(c['totalGB'],0)
        self.assertEqual(c['expiryTime'],0)
        self.assertNotIn('password',c)
        self.assertNotIn('id',c)
        self.assertTrue(c['auth'])

    def test_credentials(self):
        x,y=self.body()['client'],self.body()['client']
        for k in ('id','password','auth','subId'):
            self.assertNotEqual(x[k],y[k])
        self.assertEqual(x['flow'],b.FLOW)
        self.assertNotEqual(x['password'],x['auth'])

    def test_bad_quota(self):
        for n in (-1,1000001,True):
            with self.assertRaises(b.ClientError):
                b.payload('tester',[1],['vless'],n,0,'never',1)
        with self.assertRaises(b.ClientError):
            b.payload('tester',[1],['vless'],0,0,'monthly',1)

    def test_selection(self):
        self.assertEqual(b.pick('3, 1',{1,2,3,4}),[1,3])
        for s in ('','1,1','5','1;2','0'):
            with self.assertRaises(b.ClientError):
                b.pick(s,{1,2,3,4})

    def test_bad_name(self):
        for s in ('','..','a/b','x y'):
            with self.assertRaises(b.ClientError):
                b.name(s)

    def test_exact_permissions(self):
        api=Mock()
        api.call.return_value={'client':{},'inboundIds':[1,3],'externalLinks':[]}
        self.assertEqual(b.attached(api,'tester',[1,3]),{})
        with self.assertRaises(b.ClientError):
            b.attached(api,'tester',[1])
        api.call.return_value={'client':{},'inboundIds':[1,3],'externalLinks':[{}]}
        with self.assertRaises(b.ClientError):
            b.attached(api,'tester',[1,3])

    def test_verify_record(self):
        want=self.body()['client']
        actual=dict(want,uuid=want['id'])
        b.verify_client(want,actual)
        for field in ('totalGB','auth','subId','flow'):
            wrong=dict(actual,**{field:'wrong'})
            with self.assertRaises(b.ClientError):
                b.verify_client(want,wrong)

    def test_membership(self):
        record=dict(self.body()['client'])
        record['uuid']=record['id']
        rows={1:{'protocol':'vless','settings':{'clients':[record]}},
              2:{'protocol':'hysteria','settings':{'clients':[]}}}
        b.check_membership(rows,record,[1])
        rows[2]['settings']['clients']=[record]
        with self.assertRaises(b.ClientError):
            b.check_membership(rows,record,[1])

    def test_hash_ignores_counters_and_enable(self):
        row={'id':1,'settings':{'clients':[]},'enable':False,'up':0}
        self.assertEqual(b.config_hash(row),b.config_hash(dict(row,up=42,enable=True)))
        self.assertNotEqual(b.config_hash(row),b.config_hash(dict(row,settings={'clients':[{}]})))

    def test_manual_no_api(self):
        with patch('builtins.input',return_value='1'),patch.object(d,'private_record') as rec:
            b.client_create()
            b.inbound_activate()
            rec.assert_not_called()

    def test_existing_clients_block(self):
        api=Mock()
        api.call.return_value=[{'email':'other'}]
        with patch.object(b,'draft_catalog',return_value={}):
            with self.assertRaises(b.ClientError):
                b.empty_catalog(api)

    def test_client_write_no_retry(self):
        api=Mock()
        api.call.side_effect=d.InboundError('unknown')
        with patch.object(d,'backup_database',return_value='/backup'),patch.object(b,'save') as save:
            with self.assertRaises(d.InboundError):
                b.create_initial(api,self.body(),{})
            api.call.assert_called_once()
            self.assertTrue(save.call_args.kwargs['initial'])

    def test_activation_port_conflict(self):
        with patch.object(b,'ready',return_value={1:{'protocol':'vless'}}),patch.object(b,'listeners',return_value={('tcp',443)}):
            api=Mock()
            with self.assertRaises(b.ClientError):
                b.activate(api,{'ids':[1]})
            api.call.assert_not_called()

    def test_activation_selected_only(self):
        state={'ids':[1]}
        rows={1:{'protocol':'vless'}}
        api=Mock()
        with patch.object(b,'ready',return_value=rows),patch.object(b,'listeners',return_value=set()),patch.object(d,'backup_database',return_value='/backup'),patch.object(b,'save'),patch.object(b,'wait_listener') as wait:
            b.activate(api,state)
        api.call.assert_called_once_with('inbounds/setEnable/1','POST',{'enable':True})
        wait.assert_called_once_with(('tcp',443))
        self.assertEqual(state['phase'],'activated')
        self.assertEqual(state['enabled'],[1])

    def test_activation_unknown_not_retried(self):
        state={'ids':[1]}
        api=Mock()
        api.call.side_effect=d.InboundError('unknown')
        with patch.object(b,'ready',return_value={1:{'protocol':'vless'}}),patch.object(b,'listeners',return_value=set()),patch.object(d,'backup_database',return_value='/backup'),patch.object(b,'save'):
            with self.assertRaises(d.InboundError):
                b.activate(api,state)
        self.assertEqual(api.call.call_count,1)
        self.assertEqual(state['pending'],1)

    def test_listener_timeout(self):
        with patch.object(b,'listeners',return_value=set()),patch.object(b.time,'sleep'):
            with self.assertRaises(b.ClientError):
                b.wait_listener(('udp',443),attempts=2)

    def test_api_post_without_obj(self):
        api=d.API({'domain':'panel.example.com','base_path':'a'*32,'api_token':'x'*40})
        with patch.object(d,'LocalHTTPS') as conn:
            r=conn.return_value.getresponse.return_value
            r.status=200
            r.read.return_value=b'{"success":true,"msg":"ok"}'
            self.assertIsNone(api.call('clients/add','POST',{}))
            with self.assertRaises(d.InboundError):
                api.call('clients/list')
            with self.assertRaises(d.InboundError):
                api.call('clients/del/tester','POST',{})
            with self.assertRaises(d.InboundError):
                api.call('inbounds/setEnable/1','GET')

if __name__=='__main__':
    unittest.main()
