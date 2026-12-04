import copy
import unittest
from unittest.mock import Mock,patch

import managed_fleet as f
import cluster_transition as t
from test_worker_reload import fixture


def sample(n=2):
    _,snap,_,_=fixture()
    master=('a'*64,{}, {})
    peers=[]
    for i in range(n):
        guid=format(i+1,'064x')
        rows=copy.deepcopy(snap[1])
        for row in rows.values():
            row.update(up=0,down=0)
        worker=(guid,rows,{})
        mi=100+i
        master[1][mi]=dict(rows[1],id=mi,nodeId=i+1,tag='n'+str(i+1)+'-tag1')
        peers.append({'worker':worker,'mapping':{1:mi},'tags':['tag1'],'node':i+1,'node_address':'edge'+str(i)+'.example.com','bu':{}})
    c=dict(peers[0],master=master,peers=peers,au={})
    cfg={'panels':[{'guid':master[0]}]+[{'guid':p['worker'][0]} for p in peers],'accounts':{}}
    s={'master':master[0],'worker':peers[0]['worker'][0],'tags':['tag1'],
       'panels_hash':t.boot.digest(cfg['panels']),'fleet':{p['worker'][0]:p['tags'] for p in peers}}
    return s,cfg,c


class FleetTests(unittest.TestCase):
    def test_full_eight_panel_state_and_exact_scopes(self):
        s,cfg,c=sample(7)
        self.assertTrue(t.validate_fleet(s,cfg,c))
        c['peers'].pop()
        with self.assertRaises(t.cluster.ClusterError):
            t.validate_fleet(s,cfg,c)

    def test_legacy_and_upper_bound(self):
        s,cfg,c=sample(1)
        del s['fleet']
        self.assertTrue(t.validate_fleet(s,cfg,c))
        s,cfg,c=sample(8)
        with self.assertRaises(t.cluster.ClusterError):
            t.validate_fleet(s,cfg,c)

    def test_multi_worker_activation_duplicate_local_ids(self):
        _,_,c=sample(7)
        self.assertEqual(t.activation_plan(c,[100,103,106]),[(1,100),(1,103),(1,106)])
        c['peers'][3]['worker'][1][1]['enable']=True
        with self.assertRaises(t.cluster.ClusterError):
            t.activation_plan(c,[100,103])

    def test_projection_checks_all_peers_not_just_first(self):
        _,_,c=sample()
        b=c['peers'][1]['worker']
        others={c['peers'][0]['worker'][0]:t.daily.stable(c['peers'][0]['worker'])}
        with patch.object(t.cluster,'capture',return_value=c):
            self.assertIs(t.await_projection(Mock(),[Mock(),Mock()],c['master'],b,attempts=1,other_peers=others),c)
            c['peers'][0]['worker'][1][1]['enable']=True
            with self.assertRaises(t.cluster.ClusterError):
                t.await_projection(Mock(),[Mock(),Mock()],c['master'],b,attempts=1,other_peers=others)

    def test_scope_only_idle_changes(self):
        _,_,c=sample()
        peer=c['peers'][0]
        self.assertEqual(f.scope_plan(c,peer,['tag1','tag2']),{1:'tag1',2:'tag2'})
        peer['worker'][1][2]['up']=1
        with self.assertRaises(t.cluster.ClusterError):
            f.scope_plan(c,peer,['tag1','tag2'])
        with self.assertRaises(t.cluster.ClusterError):
            f.scope_plan(c,peer,[])
        peer['tags']=['tag1','tag2']
        with self.assertRaises(t.cluster.ClusterError):
            f.scope_plan(c,peer,['tag1'])

    def test_retained_detects_unrelated_peer_and_user_drift(self):
        _,_,c=sample()
        other=copy.deepcopy(c)
        f.verify_retained(c,other)
        other['peers'][1]['worker'][1][1]['enable']=True
        with self.assertRaises(t.cluster.ClusterError):
            f.verify_retained(c,other)
        other=copy.deepcopy(c)
        other['master'][2]['new']={}
        with self.assertRaises(t.cluster.ClusterError):
            f.verify_retained(c,other)

    def test_evidence_digest_contains_no_plaintext_proxy_password(self):
        _,cfg,c=sample()
        with patch.object(f,'visible_nodes',return_value={'user':[('JP',{'name':'JP-TROJAN-1','password':'secret','server':'edge.example.com'})]}):
            digest=f.visible_digest(cfg,c)
            self.assertNotIn('secret',str(digest))
            self.assertEqual(len(digest['user']),64)

    def test_pending_state_never_replayed_without_postwrite_proof(self):
        with patch.object(f.transition,'local_plan',return_value={}),patch.object(f.center,'locked'),patch.object(f.drafts,'lock'),patch.object(f.transition,'read_state',return_value={'fleet_evidence':'/tmp/mock.json','fleet_evidence_hash':'a'*64}),patch.object(f,'read_evidence',return_value={}),patch.object(f.boot,'private_json',return_value={'schema':1,'evidence_hash':'a'*64}),patch.object(f,'pause_services') as stop:
            with self.assertRaises(t.cluster.ClusterError):
                f.recover()
            stop.assert_not_called()

    def test_fixed_center_unit_template_old_and_new_paths(self):
        import pathlib
        old=pathlib.Path('/opt/vps-manager/releases/0.7.0/subscription_center.py')
        new=pathlib.Path('/opt/vps-manager/releases/0.8.0/subscription_center.py')
        a=f.center.unit_text('/etc/letsencrypt/live/example.com',script=old)
        b=f.center.unit_text('/etc/letsencrypt/live/example.com',script=new)
        self.assertEqual({k:v.replace('/releases/0.7.0/','/releases/0.8.0/') for k,v in a.items()},b)

    def test_migration_two_stage_preserves_source_then_switches(self):
        _,_,c=sample()
        c['master'][1][100].update(enable=True,excludeFromSub=False)
        c['master'][1][101].update(enable=True,excludeFromSub=False)
        c['au']={'u':{'client':{'email':'u','id':1,'password':'test','uuid':'test','auth':'test','flow':t.boot.FLOW},'inboundIds':[100]}}
        with patch.object(f.cluster,'precheck'):
            source,target=c['peers']
            add=f.access_plan(c,source,target,{100:101},'attach')
            self.assertEqual(add['u']['after'],[100,101])
            with self.assertRaises(t.cluster.ClusterError):
                f.access_plan(c,source,target,{100:101},'switch')
            c['au']['u']['inboundIds']=[100,101]
            switch=f.access_plan(c,source,target,{100:101},'switch')
            self.assertEqual(switch['u']['after'],[101])
            c['au']['u']['inboundIds']=[101]
            self.assertTrue(f.verify_access(c,switch))

    def test_migration_rejects_wrong_protocol(self):
        _,_,c=sample()
        c['master'][1][100].update(enable=True,excludeFromSub=False)
        c['master'][1][101].update(enable=True,excludeFromSub=False,protocol='trojan')
        with self.assertRaises(t.cluster.ClusterError):
            f.access_plan(c,*c['peers'],{100:101},'attach')

    def test_addition_refuses_unexpected_import_and_preserves_peer(self):
        _,_,old=sample(1)
        _,_,after=sample(2)
        peer=after['peers'][1]
        plan={'worker':peer['worker'],'imported':{}}
        self.assertTrue(f.verify_addition(old,after,plan,peer['tags']))
        after['master'][2]['unexpected']={}
        with self.assertRaises(t.cluster.ClusterError):
            f.verify_addition(old,after,plan,peer['tags'])

    def test_fleet_finish_rejects_token_change_before_service_write(self):
        s,cfg,c=sample()
        new=copy.deepcopy(cfg)
        new['accounts']={'u':{'token_hash':'changed'}}
        with patch.object(f.online,'validate',return_value=new),patch.object(f.center,'save_config') as save:
            with self.assertRaises(t.cluster.ClusterError):
                f.finish({},s,{'old_config':cfg,'new_config':new},c)
            save.assert_not_called()

    def test_fleet_finish_rejects_reload_drift_before_write(self):
        s,cfg,c=sample()
        cfg.update(schema=1,domain='example.com',port=2443,bind='127.0.0.1')
        with patch.object(f.online,'validate',return_value=cfg),patch.object(f.boot,'private_json',return_value={'changed':True}),patch.object(f.center,'save_config') as save:
            with self.assertRaises(t.cluster.ClusterError):
                f.finish({},s,{'old_config':cfg,'new_config':cfg,'old_reload':{}},c)
            save.assert_not_called()

    def test_prepared_endpoint_proves_same_identity_and_full_config(self):
        _,_,c=sample()
        master,other,target=Mock(),Mock(),Mock()
        one,two=c['peers']
        e={'before_master':t.daily.stable(c['master']),'before_peers':f.snapshot_map(c),
           'target':two['worker'][0],'node_metadata':[]}
        snaps={master:c['master'],other:one['worker'],target:two['worker']}
        with patch.object(f.reg,'snap',side_effect=lambda a,**kw:snaps[a]),patch.object(f,'node_metadata',return_value=[]),patch.object(f.registry,'identity',side_effect=lambda a:snaps[a][0]),patch.object(f.reg,'validated_users',return_value={}),patch.object(f.cluster,'mapping_for',side_effect=lambda a,b,n,tags:next(x['mapping'] for x in c['peers'] if x['node']==n)),patch.object(f.cluster,'validate_peer'):
            actual=f.prepared_snapshot(master,[other],target,e)
            self.assertEqual(f.snapshot_map(actual),e['before_peers'])
            two['worker'][1][1]['enable']=True
            with self.assertRaises(t.cluster.ClusterError):
                f.prepared_snapshot(master,[other],target,e)

    def test_prepared_endpoint_rejects_missing_peer_before_write(self):
        _,_,c=sample()
        master,target=Mock(),Mock()
        e={'before_master':t.daily.stable(c['master']),'before_peers':f.snapshot_map(c),
           'target':c['peers'][1]['worker'][0],'node_metadata':[]}
        with patch.object(f.reg,'snap',side_effect=[c['master'],c['peers'][1]['worker']]),patch.object(f,'node_metadata',return_value=[]):
            with self.assertRaises(t.cluster.ClusterError):
                f.prepared_snapshot(master,[],target,e)
