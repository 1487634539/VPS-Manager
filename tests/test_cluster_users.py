import unittest
from unittest.mock import Mock,patch
import cluster_users as c
import unified_profile as p


class ClusterTests(unittest.TestCase):
    def test_multi_peer_authorization_and_reset(self):
        data={'master':('m',{1:{'enable':True,'protocol':'trojan'},
                             2:{'enable':True,'protocol':'trojan'},
                             3:{'enable':True,'protocol':'vless'}},{}),
              'au':{'x':{'client':{'enable':False,'totalGB':100,'expiryTime':0},
                         'usedTraffic':50,'inboundIds':[1,2,3]}},
              'bu':{},'peers':[{'node':8,'mapping':{1:2},'bu':{'x':{'usedTraffic':30,'inboundIds':[1],'client':{'enable':False}}}},
                              {'node':9,'mapping':{1:3},'bu':{'x':{'usedTraffic':20,'inboundIds':[1],'client':{'enable':False}}}}]}
        self.assertEqual(c.authorization_groups(data)['从节点 8'],[2])
        self.assertEqual(c.authorization_groups(data)['从节点 9'],[3])
        self.assertEqual(c.reset_counters(data,'x'),(50,30,20))
        c.precheck(data,'x','reset',{},[1,2,3])
        data['peers'][1]['bu']['x']['client']['enable']=True
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','reset',{},[1,2,3])
        self.assertEqual(c.quota_report(data,'x')['master_reported_used_bytes'],50)

    def test_multi_peer_missing_rejected(self):
        a=('m',{}, {})
        master=Mock()
        master.get.return_value=[{'id':1},{'id':2}]
        with patch.object(c.reg,'snap',return_value=a),patch.object(c.reg,'validated_users',return_value={}):
            with self.assertRaises(c.ClusterError):
                c.capture(master,Mock())

    def test_remove_rejects_attached_before_write(self):
        a=('m',{1:{'nodeId':2}}, {})
        master=Mock()
        master.get.return_value=[{'id':2,'enable':False}]
        with patch.object(c.reg,'snap',return_value=a),patch.object(c.daily,'response') as response:
            with self.assertRaises(c.ClusterError):
                c.remove_empty(master,[Mock()],2,lab=True)
            response.assert_not_called()

    def test_multi_sync_targets_exact_node(self):
        before={'node':3,'peers':[{'node':3},{'node':4}]}
        master,workers=Mock(),[Mock(),Mock()]
        with patch.object(c.daily,'response',return_value=b'{"success":true}') as response, \
             patch.object(c,'capture',return_value=before) as capture,patch.object(c,'baseline',return_value='same'):
            c.sync_mutation(master,workers,before,pause=True,node_id=4)
            response.assert_called_once_with(master,'POST','nodes/setEnable/4',{'enable':False})
            capture.assert_called_once_with(master,workers,lab=False,paused=4)

    def test_expand_scope_only_empty_explicit(self):
        row={'tag':'one','shareAddrStrategy':'node','shareAddr':'','settings':{'clients':[]}}
        extra=dict(row,tag='two')
        before={'peers':[{'node':2,'tags':['one'],'worker':('w',{1:row,2:extra},{})}]}
        self.assertEqual(c.scope_expansion_plan(before,2,['one','two'])['node'],2)
        for tags in (['two'],['one'],['one','three']):
            with self.assertRaises(c.ClusterError):
                c.scope_expansion_plan(before,2,tags)
        extra['settings']={'clients':[{'email':'x'}]}
        with self.assertRaises(c.ClusterError):
            c.scope_expansion_plan(before,2,['one','two'])

    def test_decommission_guard(self):
        row={'settings':{'clients':[]},'excludeFromSub':True,'enable':False,'up':0,'down':0}
        data={'master':('m',{5:dict(row)},{}),
              'peers':[{'node':2,'mapping':{1:5},'worker':('w',{1:dict(row)},{})}]}
        self.assertEqual(c.decommission_plan(data,2)['node'],2)
        for key,val in (('enable',True),('excludeFromSub',False),('up',1)):
            data['master'][1][5][key]=val
            with self.assertRaises(c.ClusterError):
                c.decommission_plan(data,2)
            data['master'][1][5][key]=row[key]
        data['peers'][0]['worker'][2]['x']={}
        with self.assertRaises(c.ClusterError):
            c.decommission_plan(data,2)

    def test_policy(self):
        self.assertTrue(c.policy_match({'enable':True},{'enable':True}))
        self.assertFalse(c.policy_match({'enable':True},{'enable':False}))

    def test_quota_not_summed(self):
        data={'au':{'x':{'client':{'totalGB':100,'enable':True},'usedTraffic':70,'inboundIds':[1,2]}},
              'bu':{'x':{'usedTraffic':70,'inboundIds':[4]}}}
        self.assertEqual(c.quota_report(data,'x')['master_reported_remaining_bytes'],30)
        self.assertFalse(c.quota_report(data,'x')['global_enforcement_verified'])

    def test_sync_write_once_and_verify(self):
        master=Mock()
        worker=Mock()
        before={'node':3}
        with patch.object(c.daily,'response',return_value=b'{"success":true}') as response, \
             patch.object(c,'capture',side_effect=[c.ClusterError('pending'),before]) as capture, \
             patch.object(c,'baseline',return_value='same'),patch.object(c.time,'sleep'):
            self.assertIs(c.sync_mutation(master,worker,before,pause=True,attempts=2),before)
            response.assert_called_once_with(master,'POST','nodes/setEnable/3',{'enable':False})
            self.assertEqual(capture.call_count,2)
            capture.assert_called_with(master,worker,lab=False,paused=True)

    def test_sync_reject_changed_config(self):
        before={'node':3}
        with patch.object(c.daily,'response',return_value=b'{"success":true}') as response, \
             patch.object(c,'capture',return_value={'node':3}), \
             patch.object(c,'baseline',side_effect=['changed','before']):
            with self.assertRaises(c.ClusterError):
                c.sync_mutation(Mock(),Mock(),before,pause=False)
            self.assertEqual(response.call_count,1)

    def test_batch_authorization_exact_enabled_scope(self):
        cdata={'master':('a',{1:{'enable':True,'protocol':'trojan'},
                             2:{'enable':True,'protocol':'vless'},
                             3:{'enable':False,'protocol':'trojan'},
                             4:{'enable':True,'protocol':'trojan'}},{}),
               'mapping':{9:2,10:3,11:4}}
        groups=c.authorization_groups(cdata)
        self.assertEqual(groups['全部'],[1,2,4])
        self.assertEqual(groups['主节点'],[1])
        self.assertEqual(groups['从节点'],[2,4])
        self.assertEqual(groups['从节点 / trojan'],[4])
        self.assertNotIn(3,[i for ids in groups.values() for i in ids])
        with patch('builtins.print'):
            self.assertEqual(c.select_authorization(cdata,ask=lambda _:'1'),[1,2,4])
            choices=iter(['0','1,4'])
            self.assertEqual(c.select_authorization(cdata,ask=lambda _:next(choices)),[1,4])
            choices=iter(['0','3'])
            with self.assertRaises(c.boot.ClientError):
                c.select_authorization(cdata,ask=lambda _:next(choices))
            with self.assertRaises(c.ClusterError):
                c.select_authorization(cdata,ask=lambda _:'999')

    def test_reset_and_delete_require_safe_scope(self):
        data={'au':{'x':{'client':{'enable':False,'totalGB':100,'expiryTime':0},
                         'usedTraffic':50,'inboundIds':[1,2]}},
              'bu':{'x':{'client':{'enable':False},'inboundIds':[9]}},
              'master':('a',{1:{},2:{}},{})}
        c.precheck(data,'x','reset',{},[1,2])
        c.precheck(data,'x','delete',{},[])
        for op,target in [('reset',[1]),('delete',[1])]:
            with self.assertRaises(c.ClusterError):
                c.precheck(data,'x',op,{},target)
        data['au']['x']['usedTraffic']=100
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','reset',{},[1,2])
        data['au']['x']['client']['enable']=True
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','delete',{},[])
        data['au']['x']['client']['enable']=False
        data['bu']['x']['inboundIds']=[]
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','delete',{},[])

    def test_reset_counters_check_each_panel(self):
        data={'au':{'x':{'usedTraffic':12}},'bu':{'x':{'usedTraffic':8}}}
        self.assertEqual(c.reset_counters(data,'x'),(12,8))
        data['bu']={}
        self.assertEqual(c.reset_counters(data,'x'),(12,None))
        data['au']['x']['usedTraffic']=-1
        with self.assertRaises(c.inv.InventoryError):
            c.reset_counters(data,'x')

    def test_reset_restore_explicit_exhaustion(self):
        data={'au':{'x':{'client':{'enable':False,'totalGB':100,'expiryTime':0},
                         'usedTraffic':120,'inboundIds':[1]}},
              'bu':{'x':{'client':{'enable':False},'inboundIds':[9]}},'master':('a',{1:{}},{})}
        c.precheck(data,'x','reset-restore',{'enable':True},[1])
        for expected in ({},{'enable':False},{'enable':True,'totalGB':0}):
            with self.assertRaises(c.ClusterError):
                c.precheck(data,'x','reset-restore',expected,[1])
        data['au']['x']['usedTraffic']=99
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','reset-restore',{'enable':True},[1])
        api=Mock()
        verify=Mock()
        c.mutations(api,data,'x','reset-restore',{'enable':True},[1],verify)
        api.write.assert_called_once_with('reset','x',None)
        verify.assert_called_once_with('reset-restore',{'enable':True},[1])

    def test_reset_delete_write_once(self):
        for op,target in [('reset',[1]),('delete',[])]:
            api=Mock()
            verify=Mock()
            c.mutations(api,{},'x',op,{},target,verify)
            api.write.assert_called_once_with(op,'x',None)
            verify.assert_called_once_with(op,{},target)

    def test_delete_readback_both_sides(self):
        before={}
        with patch.object(c,'capture',side_effect=[{'au':{},'bu':{'x':{}}},{'au':{},'bu':{}}]), \
             patch.object(c,'baseline',return_value='same'),patch.object(c.time,'sleep'):
            result=c.verify_result(Mock(),Mock(),before,'x','delete',{},[],attempts=2)
            self.assertEqual(result['bu'],{})

    def test_permission_retain_one(self):
        data={'au':{'x':{'inboundIds':[1],'client':{'password':'secret'}}},'bu':{},
              'master':('a',{1:{'enable':True,'protocol':'trojan'},2:{'enable':True,'protocol':'trojan'}},{})}
        with self.assertRaises(c.ClusterError):
            c.precheck(data,'x','permissions',{},[2])

    def test_permission_remove_first(self):
        api=Mock()
        before={'au':{'x':{'inboundIds':[1,2]}}}
        verify=Mock()
        c.mutations(api,before,'x','permissions',{},[2,3],verify)
        self.assertEqual([x.args[0] for x in api.write.call_args_list],['detach','attach'])
        self.assertEqual(verify.call_args_list[0].args,('permissions',{},[2]))

    def test_no_direct_worker_write(self):
        api=Mock()
        c.mutations(api,{},'x','add',{'email':'x'},[1],Mock())
        api.write.assert_called_once_with('add','x',{'client':{'email':'x'},'inboundIds':[1]})

    def test_unrecognized_region(self):
        with self.assertRaises(c.ClusterError):
            p.groups_doc({'proxies':[]},{},{},'example.com',2096,'a'*32,{'MASTER':'JP','WORKER':'JP'},'direct')


class ProfileTests(unittest.TestCase):
    def fixture(self):
        a=('trojan','jp.example.com',8443)
        b=('trojan','us.example.com',8443)
        doc={'proxies':[{'type':a[0],'server':a[1],'port':a[2],'name':'JP.(1)','password':'secret1'},
                        {'type':b[0],'server':b[1],'port':b[2],'name':'US+2','password':'secret2'}]}
        return doc,{a:{'password':'secret1'},b:{'password':'secret2'}},{a:'MASTER',b:'WORKER'}

    def make(self,mode):
        d,w,r=self.fixture()
        return p.groups_doc(d,w,r,'sub.example.com',2096,'a'*32,{'MASTER':'JP','WORKER':'US'},mode)

    def test_provider_no_inline_credentials(self):
        result=self.make('provider')
        self.assertNotIn('proxies',result)
        self.assertNotIn('secret1',str(result))
        groups={x['name']:x for x in result['proxy-groups']}
        self.assertEqual(groups['REGION-JP']['filter'],r'^(JP\.\(1\))$')
        self.assertEqual(groups['REGION-US']['filter'],r'^(US\+2)$')
        self.assertIn('GEOSITE,openai,AI',result['rules'])
        self.assertEqual(result['rules'][-1],'MATCH,PROXY')

    def test_region_defaults_by_verified_identity(self):
        c={'master':('m',{},{}),'worker':('w',{}, {})}
        items=[{'guid':'other','region':'FR'},{'guid':'w','region':'US-LA'},
               {'guid':'m','region':'JP'}]
        self.assertEqual(p.region_defaults(c,items),{'MASTER':'JP','WORKER':'US-LA'})
        with patch.object(p.registry,'load',return_value=items):
            self.assertEqual(p.ask_regions(c,ask=lambda _:''),{'MASTER':'JP','WORKER':'US-LA'})

    def test_region_missing_or_duplicate(self):
        c={'master':('m',{},{}),'worker':('w',{}, {})}
        with patch.object(p.registry,'load',return_value=[]):
            with self.assertRaises(p.cluster.ClusterError):
                p.ask_regions(c,ask=lambda _:'')
            with self.assertRaises(p.cluster.ClusterError):
                p.ask_regions(c,ask=lambda _:'JP')
            choices=iter(['jp','us-la'])
            self.assertEqual(p.ask_regions(c,ask=lambda _:next(choices)),{'MASTER':'JP','WORKER':'US-LA'})

    def test_resolve_remote_node_and_local_custom(self):
        cdata={'master':('a',{1:{'shareAddrStrategy':'custom','shareAddr':'jp.example.com'},
                             2:{'shareAddrStrategy':'node','shareAddr':'','nodeId':8}},{}),
               'mapping':{3:2},'node':8,'node_address':'us.example.com'}
        rows=p.resolved_rows(cdata,[1,2])
        self.assertEqual(rows[1]['shareAddr'],'jp.example.com')
        self.assertEqual(rows[2]['shareAddr'],'us.example.com')
        self.assertEqual(cdata['master'][1][2]['shareAddr'],'')
        cdata['master'][1][2]['nodeId']=9
        with self.assertRaises(c.ClusterError):
            p.resolved_rows(cdata,[2])
        cdata['master'][1][1]['shareAddrStrategy']='node'
        with self.assertRaises(c.ClusterError):
            p.resolved_rows(cdata,[1])

    def test_three_regions(self):
        d,w,r=self.fixture()
        a=('trojan','de.example.com',8443)
        d['proxies'].append({'type':a[0],'server':a[1],'port':a[2],'name':'DE','password':'secret3'})
        w[a]={'password':'secret3'}
        r[a]='WORKER-9'
        result=p.groups_doc(d,w,r,'sub.example.com',2096,'a'*32,
                            {'MASTER':'JP','WORKER':'US','WORKER-9':'DE'},'direct')
        self.assertIn('REGION-DE',{g['name'] for g in result['proxy-groups']})

    def test_direct(self):
        result=self.make('direct')
        self.assertNotIn('proxy-providers',result)
        self.assertEqual(len(result['proxies']),2)
        groups={x['name']:x for x in result['proxy-groups']}
        self.assertEqual(groups['REGION-US']['proxies'],['US+2'])

    def test_reject_unapproved_proxy(self):
        d,w,r=self.fixture()
        d['proxies'][0]['server']='unknown.example.com'
        with self.assertRaises(p.sub.SubscriptionError):
            p.groups_doc(d,w,r,'sub.example.com',2096,'a'*32,{'MASTER':'JP','WORKER':'US'},'provider')

    def test_no_ungranted_region(self):
        d,w,r=self.fixture()
        del d['proxies'][1]
        k=next(k for k in w if k[1]=='us.example.com')
        del w[k]
        del r[k]
        result=p.groups_doc(d,w,r,'sub.example.com',2096,'a'*32,{'MASTER':'JP','WORKER':'US'},'provider')
        self.assertNotIn('REGION-US',{x['name'] for x in result['proxy-groups']})


if __name__=='__main__':
    unittest.main()
