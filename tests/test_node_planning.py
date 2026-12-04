import unittest
from unittest.mock import Mock,patch
import node_planning as n


class NodePlanningTests(unittest.TestCase):
    def api(self,host='node.example.com',loopback=False):
        return n.inv.ReadAPI('https://'+host+':2053/private','x'*40,loopback)

    def payload(self):
        with patch.object(n,'public_resolution'):
            return n.connection(self.api(),'edge',['in-443'])

    def test_connection_scope(self):
        p=self.payload()
        self.assertEqual(p['inboundSyncMode'],'selected')
        self.assertEqual(p['inboundTags'],['in-443'])
        self.assertIs(p['enable'],False)
        self.assertIs(p['allowPrivateAddress'],False)
        self.assertEqual(p['tlsVerifyMode'],'verify')
        self.assertEqual(p['basePath'],'/private/')

    def test_worker_loopback_rejected(self):
        with self.assertRaises(n.NodeError):
            n.connection(self.api(loopback=True),'edge')

    def test_private_dns(self):
        with patch.object(n.socket,'getaddrinfo',return_value=[(2,1,6,'',('10.0.0.1',2053))]):
            with self.assertRaises(n.NodeError):
                n.public_resolution('node.example.com',2053)

    def test_mixed_dns(self):
        with patch.object(n.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',2053)),(2,1,6,'',('127.0.0.1',2053))]):
            with self.assertRaises(n.NodeError):
                n.public_resolution('node.example.com',2053)

    def test_probe_write_block(self):
        with patch.object(n.inv,'DirectHTTPS') as conn:
            for action in ('nodes/add','nodes/update/1','nodes/setEnable/1','nodes/del/1','nodes/probe/1'):
                with self.assertRaises(n.NodeError):
                    n.probe(self.api(),action,self.api(),'edge')
            conn.assert_not_called()

    def test_probe_request(self):
        with patch.object(n,'public_resolution'),patch.object(n.inv,'DirectHTTPS') as conn:
            response=conn.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=b'{"success":true,"obj":{"status":"online"}}'
            self.assertEqual(n.probe(self.api('master.example.com'),'nodes/test',self.api(),'edge'),{'status':'online'})
            self.assertEqual(conn.return_value.request.call_args.args,('POST','/private/panel/api/nodes/test'))
            conn.return_value.close.assert_called_once()

    def test_probe_no_redirect(self):
        with patch.object(n,'public_resolution'),patch.object(n.inv,'DirectHTTPS') as conn:
            conn.return_value.getresponse.return_value.status=302
            with self.assertRaises(n.NodeError):
                n.probe(self.api(),'nodes/test',self.api(),'edge')
            conn.assert_called_once()

    def test_health(self):
        h=n.health_probe({'status':'online','panelVersion':'v3.12.0','latencyMs':3,'xrayState':'running','error':'secret'})
        self.assertEqual(h['latency_ms'],3)
        self.assertNotIn('error',h)
        with self.assertRaises(n.NodeError):
            n.health_probe({'status':'offline'})

    def test_health_version(self):
        with self.assertRaises(n.inv.InventoryError):
            n.health_probe({'status':'online','panelVersion':'v3.13.0','latencyMs':1})

    def test_options(self):
        r={'tag':'in-443','protocol':'vless','port':443}
        self.assertEqual(n.options([r],direct=True),{'in-443':('vless',443)})
        with self.assertRaises(n.NodeError):
            n.options([dict(r,nodeId=2)],direct=True)
        with self.assertRaises(n.NodeError):
            n.options([r,r],direct=False)

    def test_compare_mismatch(self):
        with self.assertRaises(n.NodeError):
            n.compare_options({'a':('vless',443)},{'a':('vless',8443)})
        with self.assertRaises(n.NodeError):
            n.compare_options({},{})

    def test_selection(self):
        self.assertEqual(n.selection('2,1',['a','b']),['a','b'])
        for v in ('','0','1,1','3','1;2'):
            with self.assertRaises(n.NodeError):
                n.selection(v,['a','b'])

    def test_readiness_conflict(self):
        with patch.object(n.inv,'snapshot'),patch.object(n.inv,'compare',return_value={'assessment':'manual-review'}):
            with self.assertRaises(n.NodeError):
                n.readiness(Mock(),Mock())

    def test_lifecycle_report(self):
        row={'id':7,'enable':True,'status':'online','scheme':'https','tlsVerifyMode':'verify',
             'latencyMs':12,'heartbeatAgeMillis':123,'configDirty':False,'inboundSyncMode':'selected',
             'apiToken':'secret-token','basePath':'secret-path'}
        report=n.health_report([row],[{'id':1,'nodeId':7},{'id':2,'nodeId':8}])
        self.assertEqual(report['nodes'][0]['removal_assessment'],'blocked-attached')
        self.assertEqual(report['unresolved_node_references'],1)
        self.assertNotIn('secret',n.json.dumps(report))
        report=n.health_report([dict(row,id=0,transitive=True)],[])
        self.assertEqual(report['nodes'][0]['removal_assessment'],'transitive-read-only')

    def test_cancel_no_probe(self):
        with patch.object(n.inv,'input_panel',return_value=None),patch.object(n,'probe') as probe:
            n.node_plan()
            probe.assert_not_called()

    def test_inventory_still_get_only(self):
        with patch.object(n.inv,'DirectHTTPS') as conn:
            with self.assertRaises(n.inv.InventoryError):
                self.api().get('nodes/test')
            conn.assert_not_called()


if __name__=='__main__':
    unittest.main()
