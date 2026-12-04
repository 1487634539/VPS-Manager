import json
import unittest
from unittest.mock import Mock,patch
import inbound_catalog as c


class CatalogTests(unittest.TestCase):
    def row(self,**kw):
        return dict({'id':1,'tag':'in-443','protocol':'vless','port':443,
                     'enable':True,'network':'tcp','security':'reality','privateKey':'SECRET'},**kw)

    def user(self,**kw):
        return dict({'id':1,'email':'alice','enable':True,'expiryTime':0,
                     'totalGB':100,'inboundIds':[1],'uuid':'SECRET'},**kw)

    def edge(self,**kw):
        return dict({'id':7,'guid':'worker-guid','enable':True,
                     'inboundSyncMode':'selected','apiToken':'SECRET'},**kw)

    def panel(self,label='JP',region='JP',guid='master-guid',rows=None,nodes=None,users=None):
        return c.normalize(label,region,{'panelVersion':'v3.12.0','panelGuid':guid},
                           [self.row()] if rows is None else rows,
                           [] if nodes is None else nodes,
                           [self.user()] if users is None else users)

    def worker(self,**kw):
        return self.panel('US','US-LA','worker-guid',**kw)

    def master(self,**kw):
        return self.panel(rows=[self.row(id=1),self.row(id=2,nodeId=7,tag='n7-in-443')],
                          nodes=[self.edge()],users=[self.user(inboundIds=[1,2])],**kw)

    def test_dedup_projection(self):
        r=c.catalog([self.master(),self.worker()])
        self.assertEqual(r['observed_local_inbounds'],2)
        self.assertEqual(r['remote_projections'],1)
        self.assertEqual(r['unresolved_projections'],0)
        self.assertEqual(r['remote_projection_catalog'][0]['candidate_origin_server'],'US')
        self.assertEqual(r['by_region']['JP']['observed_local_inbounds'],1)
        self.assertNotIn('SECRET',json.dumps(r))
        self.assertNotIn('alice',json.dumps(r))

    def test_ids_scoped(self):
        r=c.catalog([self.panel(),self.worker()])
        self.assertNotEqual(r['local_catalog'][0]['key'],r['local_catalog'][1]['key'])

    def test_duplicate_guid(self):
        with self.assertRaises(c.CatalogError):
            c.catalog([self.panel(),self.panel('US','US')])

    def test_duplicate_label(self):
        with self.assertRaises(c.CatalogError):
            c.catalog([self.panel(),self.panel(guid='other')])

    def test_missing_origin(self):
        r=c.catalog([self.master()])
        self.assertEqual(r['observed_local_inbounds'],1)
        self.assertEqual(r['remote_projection_catalog'][0]['mapping'],'origin-not-inspected')

    def test_unknown_node(self):
        p=self.panel(rows=[self.row(nodeId=99)])
        self.assertEqual(c.catalog([p])['remote_projection_catalog'][0]['mapping'],'unknown-node')

    def test_tag_mismatch_no_port_fallback(self):
        r=c.catalog([self.master(),self.worker(rows=[self.row(tag='different')])])
        self.assertEqual(r['remote_projection_catalog'][0]['mapping'],'tag-not-matched')

    def test_ambiguous_tag(self):
        w=self.worker(rows=[self.row(),self.row(id=2,tag='n7-in-443')])
        self.assertEqual(c.catalog([self.master(),w])['remote_projection_catalog'][0]['mapping'],'ambiguous-tag')

    def test_ambiguous_node(self):
        m=self.master()
        m['direct'][8]=dict(m['direct'][7])
        self.assertEqual(c.catalog([m,self.worker()])['remote_projection_catalog'][0]['mapping'],'ambiguous-node')

    def test_self_reference(self):
        m=self.master()
        m['direct'][7]['guid']=m['guid']
        self.assertEqual(c.catalog([m])['remote_projection_catalog'][0]['mapping'],'self-reference')

    def test_config_and_membership_diff(self):
        w=self.worker(rows=[self.row(port=8443,enable=False)],users=[self.user(email='bob')])
        r=c.catalog([self.master(),w])['remote_projection_catalog'][0]['comparison']
        self.assertEqual(r['different_fields'],['port','enabled'])
        self.assertEqual(r['only_projection_identifiers'],1)
        self.assertEqual(r['only_origin_identifiers'],1)

    def test_unknown_hints(self):
        w=self.worker(rows=[self.row(network='',security='')])
        r=c.catalog([self.master(),w])['remote_projection_catalog'][0]['comparison']
        self.assertEqual(r['unknown_fields'],['network','security'])

    def test_audit_no_merge(self):
        r=c.audit([self.master(),self.worker(users=[self.user(enable=False)])],'alice')
        self.assertEqual(r['same_identifier_count'],2)
        self.assertFalse(r['identity_verified'])
        self.assertFalse(r['effective_access_verified'])
        self.assertEqual(r['records'][0]['attachments'][1]['scope'],'remote-projection')
        self.assertFalse(r['records'][1]['client_enabled'])
        self.assertNotIn('alice',json.dumps(r))

    def test_audit_missing(self):
        r=c.audit([self.panel(),self.worker(users=[])],'alice')
        self.assertFalse(r['records'][1]['record_found'])

    def test_unknown_reference(self):
        p=self.panel(users=[self.user(inboundIds=[99])])
        self.assertEqual(c.catalog([p])['panels'][0]['unknown_inbound_references'],1)
        self.assertEqual(c.audit([p],'alice')['records'][0]['attachments'][0]['scope'],'unresolved')

    def test_expiry_semantics(self):
        for value,state in [(0,'permanent'),(-100,'relative-or-unknown'),(999,'expired'),(1001,'future')]:
            p=self.panel(users=[self.user(expiryTime=value)])
            self.assertEqual(c.audit([p],'alice',1000)['records'][0]['expiry_state'],state)

    def test_duplicate_rows_rejected(self):
        with self.assertRaises(c.CatalogError):
            self.panel(rows=[self.row(),self.row(id=2)])
        with self.assertRaises(c.CatalogError):
            self.panel(users=[self.user(),self.user(id=2)])

    def test_wrong_version_no_sensitive_read(self):
        api=Mock()
        api.get.return_value={'panelVersion':'3.13.0'}
        with self.assertRaises(c.inv.InventoryError):
            c.capture(api,'JP','JP')
        api.get.assert_called_once_with('server/status')

    def test_instance_drift(self):
        api=Mock()
        api.get.side_effect=[{'panelVersion':'3.12.0','panelGuid':'one'},[],[],[],
                             {'panelVersion':'3.12.0','panelGuid':'two'}]
        with self.assertRaises(c.CatalogError):
            c.capture(api,'JP','JP')

    def test_valid_capture(self):
        api=Mock()
        status={'panelVersion':'3.12.0','panelGuid':'one'}
        api.get.side_effect=[status,[self.row()],[],[self.user()],status]
        self.assertEqual(c.capture(api,'JP','JP')['records'][1]['members'],{'alice'})
        self.assertEqual([x.args[0] for x in api.get.call_args_list],
                         ['server/status','inbounds/options','nodes/list','clients/list','server/status'])

    def test_cancel(self):
        with patch.object(c,'collect',return_value=None),patch.object(c,'catalog') as cat,patch.object(c.getpass,'getpass') as secret:
            c.inbound_catalog()
            c.user_access_audit()
            cat.assert_not_called()
            secret.assert_not_called()

    def test_region_validation(self):
        self.assertEqual(c.label_region('JP-MAIN','JP'),('JP-MAIN','JP'))
        with self.assertRaises(c.CatalogError):
            c.label_region('bad name','JP')
        with self.assertRaises(c.CatalogError):
            c.label_region('JP','Japan')


if __name__=='__main__':
    unittest.main()
