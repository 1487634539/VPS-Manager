import copy
import pathlib
import time
import unittest
from unittest.mock import Mock,patch
import online_subscription as s
import subscription_center as admin
import inbound_drafts as drafts
import bootstrap_client as boot


def fixture():
    guid='a'*64
    worker='b'*64
    cfg={'schema':1,'domain':'sub.example.com','port':2443,'bind':'127.0.0.1',
         'panels':[{'url':'https://jp.example.com:2053/private','token':'m'*32,'guid':guid,'region':'JP','loopback':True},
                   {'url':'https://us.example.com:2053/private','token':'w'*32,'guid':worker,'region':'US-LA','loopback':False}],
         'accounts':{}}
    rows={}
    for i,row in enumerate(drafts.payloads('Lab','jp.example.com','decoy.example.com',pathlib.Path('/tmp/cert'),
                                              ('a'*43,'b'*43),'a'*16),1):
        rows[i]=dict(row,id=i,tag='tag'+str(i),enable=True,excludeFromSub=False)
    remote=copy.deepcopy(rows[4])
    remote.update(id=1,tag='remote',shareAddr='us.example.com',port=8444)
    remote['streamSettings']['tlsSettings']['serverName']='us.example.com'
    rows[5]=dict(remote,id=5,nodeId=7)
    def record(email,ids,num):
        r=boot.payload(email,ids,['vless','hysteria','tuic','trojan'],1,0,'never',1)['client']
        r.update(id=num,uuid=r.get('uuid',r.get('id')))
        return {'client':r,'inboundIds':ids,'usedTraffic':123}
    a=record('owner',[1,2,3,4,5],1)
    b=record('friend',[4],2)
    for i,row in rows.items():
        row['settings']['clients']=[]
    c={'master':(guid,rows,{}),'au':{'owner':a,'friend':b},
       'peers':[{'worker':(worker,{1:remote},{}),'mapping':{1:5},'node':7,'tags':['remote'],'node_address':'us.example.com'}]}
    cfg,t1=s.issue(cfg,'owner',c)
    cfg,t2=s.issue(cfg,'friend',c)
    return cfg,c,t1,t2


class CenterTests(unittest.TestCase):
    def setUp(self):
        self.cfg,self.c,self.t1,self.t2=fixture()
        self.engine=s.Engine(self.cfg,capture_fn=lambda:self.c)
        self.host='sub.example.com:2443'

    def request(self,token,route,host=None):
        code,raw,h=self.engine.response('/v1/'+token+'/'+route,host or self.host)
        import json
        return code,json.loads(raw) if raw else None,h

    def test_all_and_friend_region(self):
        code,doc,headers=self.request(self.t1,'direct')
        self.assertEqual(code,200)
        self.assertEqual({p['type'] for p in doc['proxies']},set(s.PROTOS))
        self.assertEqual(len(doc['proxies']),5)
        self.assertIn('download=123',headers['Subscription-Userinfo'])
        self.assertNotIn(self.t1,str(doc))
        code,doc,_=self.request(self.t2,'direct')
        self.assertEqual(code,200)
        self.assertEqual(len(doc['proxies']),1)
        self.assertTrue(doc['proxies'][0]['name'].startswith('JP-'))
        self.assertNotIn('REGION-US-LA',{g['name'] for g in doc['proxy-groups']})
        self.assertNotIn(self.c['au']['owner']['client']['password'],str(doc))

    def test_provider_scopes_and_no_inline_credentials(self):
        code,doc,_=self.request(self.t1,'mihomo')
        self.assertEqual(code,200)
        self.assertNotIn('proxies',doc)
        self.assertNotIn(self.c['au']['owner']['client']['password'],str(doc))
        self.assertEqual(len(doc['proxy-providers']),7)
        for p in doc['proxy-providers'].values():
            self.assertTrue(p['url'].startswith('https://'+self.host+'/v1/'+self.t1+'/provider/'))
            self.assertEqual(p['proxy'],'DIRECT')
        self.assertEqual(self.request(self.t2,'provider/US-LA/all')[1],{'proxies':[]})
        self.assertEqual(len(self.request(self.t1,'provider/US-LA/trojan')[1]['proxies']),1)
        self.assertEqual(self.request(self.t1,'provider/US-LA/tuic')[1],{'proxies':[]})

    def test_sing_box_no_unverified_reality(self):
        code,doc,_=self.request(self.t1,'sing-box')
        self.assertEqual(code,200)
        types={p['type'] for p in doc['outbounds']}
        self.assertNotIn('vless',types)
        self.assertTrue({'trojan','tuic','hysteria2'}<=types)
        self.assertEqual(doc['route']['final'],'PROXY')
        self.c['au']['owner']['inboundIds']=[1]
        self.assertEqual(self.request(self.t1,'sing-box')[0],409)

    def test_revoke_and_rotate_and_identity_reuse(self):
        cfg,t=s.issue(self.cfg,'owner',self.c)
        self.engine=s.Engine(cfg,capture_fn=lambda:self.c)
        self.assertEqual(self.request(self.t1,'direct')[0],404)
        self.assertEqual(self.request(t,'direct')[0],200)
        self.c['au']['owner']['client']['subId']='f'*32
        self.assertEqual(self.request(t,'direct')[0],404)
        self.assertEqual(self.request(self.t2,'direct')[0],200)

    def test_disabled_expired_exhausted_and_deleted(self):
        r=self.c['au']['owner']['client']
        for key,value in [('enable',False),('expiryTime',1),('totalGB',100)]:
            old=r[key]
            r[key]=value
            self.assertEqual(self.request(self.t1,'direct')[0],404)
            r[key]=old
        del self.c['au']['owner']
        self.assertEqual(self.request(self.t1,'direct')[0],404)

    def test_live_permission_removal_and_unpublished(self):
        self.c['au']['owner']['inboundIds']=[1,2,3,4]
        self.assertEqual(self.request(self.t1,'provider/US-LA/all')[1],{'proxies':[]})
        self.c['master'][1][1]['excludeFromSub']=True
        self.assertEqual(self.request(self.t1,'provider/all/vless')[1],{'proxies':[]})
        self.c['master'][1][4]['enable']=False
        self.assertEqual(self.request(self.t2,'direct')[0],404)

    def test_bad_token_and_host_do_not_query(self):
        self.engine.capture_fn=Mock(side_effect=RuntimeError)
        for path,host in [('/v1/'+'0'*64+'/direct',self.host),
                          ('/v1/'+self.t1+'/direct?x=1',self.host),
                          ('/v1/'+self.t1+'/provider/../all',self.host),
                          ('/v1/'+self.t1+'/direct','evil.example.com:2443')]:
            self.assertEqual(self.engine.response(path,host)[0],404)
        self.engine.capture_fn.assert_not_called()

    def test_fail_closed_outage_drift_and_concurrency(self):
        self.engine.capture_fn=Mock(side_effect=RuntimeError('SECRET'))
        self.assertEqual(self.request(self.t1,'direct')[:2],(503,None))
        changed=copy.deepcopy(self.c)
        changed['master'][1][4]['enable']=False
        self.engine.capture_fn=Mock(side_effect=[self.c,changed])
        self.assertEqual(self.request(self.t1,'direct')[:2],(503,None))
        self.engine.slots.acquire()
        self.engine.slots.acquire()
        try:
            self.assertEqual(self.request(self.t1,'direct')[0],503)
        finally:
            self.engine.slots.release()
            self.engine.slots.release()

    def test_tls_private_keys_never_exported_and_unsupported(self):
        doc=self.request(self.t1,'direct')[1]
        self.assertNotIn('privateKey',str(doc))
        self.assertNotIn('keyFile',str(doc))
        self.assertNotIn('/tmp/cert',str(doc))
        self.c['master'][1][4]['streamSettings']['tlsSettings']['allowInsecure']=True
        self.assertEqual(self.request(self.t1,'direct')[0],503)

    def test_multi_peer_exact_region_same_region_allowed(self):
        cfg=copy.deepcopy(self.cfg)
        cfg['panels'][1]['region']='JP'
        engine=s.Engine(cfg,capture_fn=lambda:self.c)
        code,raw,_=engine.response('/v1/'+self.t1+'/provider/JP/all',self.host)
        self.assertEqual(code,200)
        import json
        self.assertEqual(len(json.loads(raw)['proxies']),5)

    def test_invalid_config(self):
        for change in ({'bind':'0.0.0.0'},{'port':443},{'domain':'sub.example.com/evil'}):
            with self.assertRaises((s.CenterError,ValueError,s.cert.CertError)):
                s.validate(dict(self.cfg,**change))
        cfg=copy.deepcopy(self.cfg)
        cfg['panels'][1]['guid']=cfg['panels'][0]['guid']
        with self.assertRaises(s.CenterError):
            s.validate(cfg)
        cfg=copy.deepcopy(self.cfg)
        cfg['accounts']['friend']['token_hash']=cfg['accounts']['owner']['token_hash']
        with self.assertRaises(s.CenterError):
            s.validate(cfg)

    def test_parallel_requests_share_only_inflight_capture(self):
        import threading
        entered=threading.Event()
        release=threading.Event()
        calls=[]
        def capture():
            calls.append(1)
            if len(calls)==1:
                entered.set()
                self.assertTrue(release.wait(5))
            return self.c
        engine=s.Engine(self.cfg,capture_fn=capture)
        results=[]
        first=threading.Thread(target=lambda:results.append(engine.response('/v1/'+self.t1+'/direct',self.host)[0]))
        first.start()
        self.assertTrue(entered.wait(5))
        second=threading.Thread(target=lambda:results.append(engine.response('/v1/'+self.t2+'/direct',self.host)[0]))
        second.start()
        time.sleep(.05)
        release.set()
        first.join(5)
        second.join(5)
        self.assertEqual(sorted(results),[200,200])
        self.assertEqual(len(calls),2)
        self.assertEqual(engine.response('/v1/'+self.t1+'/direct',self.host)[0],200)
        self.assertEqual(len(calls),4)

    def test_revoke_while_stopped_does_not_restart(self):
        from contextlib import nullcontext
        state={'phase':'stopped'}
        with patch.object(admin,'locked',return_value=nullcontext()),patch.object(admin,'load',return_value=self.cfg), \
             patch.object(admin,'state_for',return_value=state),patch.object(admin,'folder_for'), \
             patch.object(admin,'ensure_units'),patch.object(admin,'stop_service') as stop, \
             patch.object(admin,'save_config') as save,patch.object(admin,'save_state'), \
             patch.object(admin,'activate') as activate,patch('builtins.input',return_value='YES'),patch('builtins.print'):
            admin.change_account('owner','revoke')
            stop.assert_called_once()
            self.assertNotIn('owner',save.call_args.args[0]['accounts'])
            activate.assert_not_called()
            self.assertEqual(state['phase'],'stopped')

    def test_service_hardening_and_private_credentials(self):
        units=admin.unit_text(pathlib.Path('/root/cert/sub.example.com'))
        service=units[admin.NAME+'.service']
        for line in ('DynamicUser=yes','NoNewPrivileges=yes','ProtectSystem=strict',
                     'ProtectHome=yes','CapabilityBoundingSet=','LoadCredential=center.json:'):
            self.assertIn(line,service)
        self.assertNotIn(self.cfg['panels'][0]['token'],service)
        self.assertNotIn(self.t1,service)

if __name__=='__main__':
    unittest.main()
