import unittest
from unittest.mock import Mock,patch
import existing_inventory as m


class InventoryTests(unittest.TestCase):
    def status(self,guid='one'):
        return {'panelVersion':'v3.12.0','panelGuid':guid}

    def inbound(self,**kw):
        return dict({'id':1,'port':443,'protocol':'vless','tag':'in-443','nodeId':None,
                     'enable':True,'tuicServer':{'private_key':'secret-key'}},**kw)

    def client(self,**kw):
        return dict({'id':1,'email':'alice','totalGB':100,'expiryTime':0,'enable':True,
                     'inboundIds':[1],'traffic':{'up':50,'down':50},'uuid':'secret-uuid',
                     'password':'secret-password','subId':'secret-sub'},**kw)

    def snap(self,guid='one',clients=None,nodes=None,inbounds=None):
        return m.summarize(self.status(guid),[self.inbound()] if inbounds is None else inbounds,
                           [] if nodes is None else nodes,[self.client()] if clients is None else clients)

    def test_endpoint(self):
        self.assertEqual(m.endpoint('https://panel.example.com:2053/abc/'),('panel.example.com',2053,'/abc'))
        self.assertEqual(m.endpoint('https://panel.example.com'),('panel.example.com',443,''))

    def test_bad_endpoint(self):
        for u in ('http://panel.example.com','https://a:b@panel.example.com',
                  'https://panel.example.com/a?token=x','https://panel.example.com/%2f',
                  'https://panel.example.com/../x','https://panel.example.com:0',
                  'https://panel.example.com/\nabc'):
            with self.subTest(u=u),self.assertRaises(m.InventoryError):
                m.endpoint(u)

    def test_read_only_allowlist(self):
        api=m.ReadAPI('https://panel.example.com','a'*40)
        with patch.object(m,'DirectHTTPS') as conn:
            for action in ('nodes/add','clients/update','inbounds/get/1','setting/all'):
                with self.assertRaises(m.InventoryError):
                    api.get(action)
            conn.assert_not_called()

    def test_get_no_redirect(self):
        api=m.ReadAPI('https://panel.example.com:2053/abc','a'*40,True)
        with patch.object(m,'DirectHTTPS') as conn:
            conn.return_value.getresponse.return_value.status=302
            with self.assertRaises(m.InventoryError):
                api.get('server/status')
            self.assertEqual(conn.call_args.kwargs['dial_host'],'127.0.0.1')
            self.assertEqual(conn.return_value.request.call_args.args,('GET','/abc/panel/api/server/status'))
            conn.assert_called_once()

    def test_get_success(self):
        api=m.ReadAPI('https://panel.example.com','a'*40)
        with patch.object(m,'DirectHTTPS') as conn:
            r=conn.return_value.getresponse.return_value
            r.status=200
            r.read.return_value=b'{"success":true,"obj":[]}'
            self.assertEqual(api.get('nodes/list'),[])
            conn.return_value.close.assert_called_once()

    def test_wrong_version_blocks_sensitive_queries(self):
        api=Mock()
        api.get.return_value={'panelVersion':'3.13.0'}
        with self.assertRaises(m.InventoryError):
            m.snapshot(api)
        api.get.assert_called_once_with('server/status')

    def test_redaction(self):
        summary,_,_,_=self.snap()
        raw=m.json.dumps(summary)
        for secret in ('alice','secret-key','secret-uuid','secret-password','secret-sub','in-443'):
            self.assertNotIn(secret,raw)
        self.assertEqual(summary['inbounds'][0]['clients'],1)
        self.assertEqual(summary['quota_at_or_over_limit'],1)

    def test_orphan_and_missing_traffic(self):
        s,*_=self.snap(clients=[self.client(inboundIds=None,traffic=None,totalGB=0)])
        self.assertEqual(s['unattached_clients'],1)
        self.assertEqual(s['missing_traffic_records'],1)
        self.assertEqual(s['unlimited_clients'],1)

    def test_unknown_ref(self):
        s,*_=self.snap(clients=[self.client(inboundIds=[99])])
        self.assertEqual(s['unknown_inbound_references'],1)

    def test_duplicate_ids(self):
        with self.assertRaises(m.InventoryError):
            self.snap(inbounds=[self.inbound(),self.inbound()])
        with self.assertRaises(m.InventoryError):
            self.snap(clients=[self.client(),self.client(id=2)])
        with self.assertRaises(m.InventoryError):
            self.snap(clients=[self.client(inboundIds=[1,1])])

    def test_remote_inbound(self):
        s,*_=self.snap(inbounds=[self.inbound(nodeId=2)])
        self.assertEqual(s['remote_inbounds'],1)
        self.assertEqual(s['local_inbounds'],0)

    def test_duplicate_tag(self):
        s,*_=self.snap(inbounds=[self.inbound(),self.inbound(id=2)])
        self.assertEqual(s['duplicate_local_tags'],1)

    def test_same_panel(self):
        self.assertTrue(m.compare(self.snap(),self.snap())['same_panel'])

    def test_overlap(self):
        r=m.compare(self.snap(),self.snap('two',clients=[self.client(totalGB=200)]))
        self.assertEqual(r['overlapping_client_identifiers'],1)
        self.assertEqual(r['overlapping_policy_differences'],1)
        self.assertEqual(r['assessment'],'manual-review')
        self.assertNotIn('alice',m.json.dumps(r))

    def test_existing_link(self):
        a=self.snap(nodes=[{'id':1,'guid':'two','scheme':'http','status':'offline'}])
        self.assertEqual(a[0]['insecure_node_transport'],1)
        self.assertEqual(a[0]['offline_or_unknown_nodes'],1)
        self.assertTrue(m.compare(a,self.snap('two'))['existing_relationship'])

    def test_candidate_only(self):
        r=m.compare(self.snap(),self.snap('two',clients=[self.client(email='bob')]))
        self.assertEqual(r['assessment'],'candidate-only')

    def test_negative_counter(self):
        with self.assertRaises(m.InventoryError):
            self.snap(clients=[self.client(traffic={'up':-1,'down':0})])

    def test_local_other_proxy(self):
        data={'os':{'ID':'debian','VERSION_ID':'12'},'root':True,'systemd':True,
              'free_bytes':1024**3,'ports':{('tcp',443)},'services':{'sing-box':'loaded'},
              'paths':['/etc/sing-box']}
        r=m.local_report(data)
        self.assertEqual(r['environment'],'other-proxy')
        self.assertTrue(r['new_install_blockers'])

    def test_cancel_no_api(self):
        with patch.object(m,'input_panel',return_value=None),patch.object(m,'snapshot') as s:
            m.panel_inventory()
            s.assert_not_called()


if __name__=='__main__':
    unittest.main()
