#!/usr/bin/env python3
"""Real two-panel subscription, HTTPS token isolation and pinned client parsing.
All listener ports/credentials are temporary; no real VPS or public destination.
"""
import contextlib
import http.client
import json
import os
import pathlib
import secrets
import ssl
import sys
import tarfile
import tempfile
import threading
import time

import panel_contract_lab as lab
import protocol_contract_lab as proto
import online_subscription as center

SING_URL='https://github.com/SagerNet/sing-box/releases/download/v1.14.2/sing-box-1.14.2-linux-amd64.tar.gz'
SING_SHA='a684484d7477d1437282ee411f4d131d0340aaad60a7868841ebd5d87dd8a0c6'
GEO_REV='1c24a5c3e5fe263cf34cb6c0b57fa1fdd69d47e6'
GEO={'country.mmdb':'37f2a2d2942a4a3f7d489325e8cece84d37295db',
     'geoip.metadb':'4f5d19fd6edc9d7ead8589e309114c69be198668',
     'geoip.dat':'84f9ef97b4e7321d1eef3811c95fe6801870daf4',
     'geosite.dat':'af5116070e4b7cff8dca2bf4947bd0db860330c6'}
STAGE='guard'

def download_sing(root):
    path=root/'sing-box.tar.gz'
    lab.panel.download(SING_URL,path,100*1024*1024)
    lab.check(lab.panel.file_sha(path)==SING_SHA,'sing-box archive checksum mismatch')
    binary=root/'sing-box'
    with tarfile.open(path,'r:gz') as archive:
        files=[m for m in archive.getmembers() if m.name.endswith('/sing-box') and m.isfile()]
        lab.check(len(files)==1 and files[0].size<150*1024*1024,'sing-box archive structure invalid')
        with archive.extractfile(files[0]) as f:
            binary.write_bytes(f.read())
    binary.chmod(0o700)
    return binary

def download_geo(folder):
    import hashlib
    for name,digest in GEO.items():
        target=folder/name
        lab.panel.download('https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/'+GEO_REV+'/'+name,target,30*1024*1024)
        raw=target.read_bytes()
        lab.check(hashlib.sha1(('blob '+str(len(raw))+'\0').encode()+raw).hexdigest()==digest,'geodata blob checksum mismatch')

def inbound(p,protocol,decoy):
    keys=proto.keys(p) if protocol=='vless' else ('a'*43,'b'*43)
    body=next(r for r in lab.drafts.payloads('Center',lab.DOMAIN,'target.lab.test',p.folder,keys,secrets.token_hex(8))
              if r['protocol']==protocol)
    body.update(port=proto.udp_port() if protocol in ('hysteria','tuic') else lab.port(),listen='127.0.0.1',
                remark='Center-'+protocol,excludeFromSub=False)
    if protocol=='vless':
        body['streamSettings']['realitySettings'].update(target='127.0.0.1:'+str(decoy),serverNames=[lab.DOMAIN])
    row=p.request('inbounds/add',body)
    ident=row['id']
    p.request('inbounds/setEnable/'+str(ident),{'enable':True})
    tag=next(r['tag'] for r in p.api.get('inbounds/options') if r['id']==ident)
    return ident,tag

def cfg_panel(p,region,loopback):
    return {'url':'https://'+lab.DOMAIN+':'+str(p.port)+'/'+p.path,'token':p.token,
            'guid':center.registry.identity(p.api),'region':region,'loopback':loopback}

def capture(cfg,apis):
    deadline=time.monotonic()+60
    while True:
        try:
            return center.capture(cfg,apis=apis,lab=True)
        except (lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.inv.InventoryError,lab.boot.ClientError,center.CenterError):
            if time.monotonic()>=deadline:
                raise
            time.sleep(1)

@contextlib.contextmanager
def serving(cfg,master,worker):
    # Actual HTTPS socket, validated self-signed fixture certificate.
    context=center.tls_context(master.folder/'fullchain.pem',master.folder/'privkey.pem')
    engine=center.Engine(cfg,capture_fn=lambda:center.capture(cfg,apis=[master.api,worker.api],lab=True))
    with center.Server(('127.0.0.1',cfg['port']),engine,context) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)

def request(cfg,master,token,route,expected):
    conn=lab.inv.DirectHTTPS(lab.DOMAIN,cfg['port'],dial_host='127.0.0.1',timeout=90,
                            context=master.api.context)
    try:
        conn.request('GET','/v1/'+token+'/'+route,headers={'Host':lab.DOMAIN+':'+str(cfg['port'])})
        resp=conn.getresponse()
        data=resp.read(center.MAX_BODY+1)
        lab.check(resp.status==expected,'subscription HTTP status expected '+str(expected)+' got '+str(resp.status))
        lab.check(resp.getheader('Cache-Control')=='private, no-store, max-age=0','missing privacy headers')
        if expected!=200:
            lab.check(not data,'error body leaked')
            return None
        lab.check('Subscription-Userinfo' in resp.headers,'missing userinfo')
        return json.loads(data)
    finally:
        conn.close()

def check_client(binary,folder,doc,env,kind):
    path=folder/(kind+'.json')
    path.write_text(json.dumps(doc))
    if kind.startswith('sing'):
        args=[binary,'check','-c',path]
    else:
        args=[binary,'-t','-d',folder,'-f',path]
    lab.command(args,env,folder,timeout=90)

def use_sing(binary,folder,doc,proxy,server,env,certfile):
    # Keep the emitted protocol and credentials. Only route the known lab
    # endpoint to loopback and trust its temporary self-signed test cert.
    cfg=json.loads(json.dumps(doc))
    out=next(p for p in cfg['outbounds'] if p['tag']==proxy['name'])
    out['server']='127.0.0.1'
    out['tls']['certificate_path']=str(certfile)
    listen=lab.port()
    cfg['inbounds'][0]['listen_port']=listen
    cfg['route']['rules']=[]
    cfg['route']['final']=out['tag']
    cfg['dns']={'servers':[{'type':'udp','tag':'bootstrap','server':'127.0.0.1'}],'final':'bootstrap'}
    path=folder/'sing-data.json'
    path.write_text(json.dumps(cfg))
    with proto.process([binary,'run','-c',path],env,folder) as proc:
        proto.ready(proc,listen)
        token='/'+secrets.token_hex(16)
        lab.check(proto.single_request(listen,server,token,lab.PAYLOAD),'sing-box real request failed')
        lab.check(server.requests.get(token)==1,'sing-box origin request missing or duplicate')

def actual_provider_client(binary,folder,cfg,doc,server,env):
    # No changes to provider URL, token, endpoint, credentials or TLS verification.
    # Test-only local host mapping and routes prevent Internet traffic.
    conf=json.loads(json.dumps(doc))
    listen=lab.port()
    conf['mixed-port']=listen
    conf['hosts']={lab.DOMAIN:'127.0.0.1'}
    conf['dns']={'enable':False}
    conf['rules']=['MATCH,REGION-JP']
    for p in conf['proxy-providers'].values():
        p['health-check']['enable']=False
    for g in conf['proxy-groups']:
        if g.get('url'):
            g['url']='http://127.0.0.1:'+str(server.server_address[1])+'/probe/health'
    workspace=folder/'provider-runtime'
    workspace.mkdir()
    path=workspace/'config.json'
    path.write_text(json.dumps(conf))
    with (workspace/'client.log').open('w+b') as log,proto.process([binary,'-d',workspace,'-f',path],env,workspace,log) as proc:
        proto.ready(proc,listen,timeout=60)
        end=time.monotonic()+60
        while time.monotonic()<end:
            token='/'+secrets.token_hex(16)
            try:
                if proto.single_request(listen,server,token,lab.PAYLOAD):
                    lab.check(server.requests.get(token)==1,'provider origin request repeated')
                    break
            except (OSError,http.client.HTTPException):
                pass
            lab.check(token not in server.seen,'provider origin response failed')
            lab.check(proc.poll() is None,'provider client exited')
            time.sleep(1)
        else:
            log.flush()
            log.seek(0)
            text=log.read(1024*1024).decode(errors='replace').lower()
            print('LIVE CENTER provider diagnostic categories: '+','.join(x for x in
                  ('certificate','timeout','no such host','403','404','503','provider','connection refused','empty','proxy not found')
                  if x in text),flush=True)
            raise RuntimeError('live provider request failed')
        cache=workspace/'proxy_providers'
        lab.check(cache.is_dir() and any(p.is_file() for p in cache.iterdir()),'client provider cache absent')
    print('LIVE CENTER actual Mihomo HTTPS Provider download and proxy connection passed',flush=True)


def exercise(master,worker,server,mihomo,sing,folder,env):
    global STAGE
    decoy=lab.port()
    args=['openssl','s_server','-accept','127.0.0.1:'+str(decoy),'-cert',master.folder/'fullchain.pem',
          '-key',master.folder/'privkey.pem','-tls1_3','-alpn','h2,http/1.1','-www','-groups','X25519MLKEM768:X25519:P-256']
    with proto.process(args,master.env,master.folder) as decoy_process:
        proto.ready(decoy_process,decoy)
        STAGE='published inbounds and selected remote import'
        vless,_=inbound(master,'vless',decoy)
        hy,_=inbound(master,'hysteria',decoy)
        tr,_=inbound(master,'trojan',decoy)
        tu,tag=inbound(worker,'tuic',decoy)
        plan=lab.registration.prepare(master.api,worker.api,[tag],migrate_custom=True)
        body={'name':'center-worker','remark':'','scheme':'https','address':'127.0.0.1','port':worker.port,
              'basePath':'/'+worker.path+'/','apiToken':worker.token,'enable':True,'allowPrivateAddress':True,
              'tlsVerifyMode':'pin','pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],'outboundTag':''}
        node=master.request('nodes/add',body)['id']
        lab.registration.verify_sync(master.api,worker.api,plan,node,'center-worker',allow_lab=True)
        lab.registration.align_custom(master.api,worker.api,plan,node)
        cfg={'schema':1,'domain':lab.DOMAIN,'port':lab.port(),'bind':'127.0.0.1',
             'panels':[cfg_panel(master,'JP',True),cfg_panel(worker,'US-LA',False)],'accounts':{}}
        apis=[master.api,worker.api]
        before=capture(cfg,apis)
        remote=before['peers'][0]['mapping'][tu]
        all_ids=sorted([vless,hy,tr,remote])
        def mutate(before,email,op,expected,ids):
            lab.cluster.precheck(before,email,op,expected,ids)
            return lab.cluster.mutations(master.user,before,email,op,expected,ids,
                lambda o,e,t:lab.cluster.verify_result(master.api,apis[1:],before,email,o,e,t,lab=True))
        owner=lab.boot.payload('centerowner',all_ids,['vless','hysteria','trojan','tuic'],1,0,'never',1)
        friend=lab.boot.payload('centerfriend',[tr],['trojan'],1,0,'never',1)
        before=mutate(before,'centerowner','add',owner['client'],all_ids)
        before=mutate(before,'centerfriend','add',friend['client'],[tr])
        cfg,token=center.issue(cfg,'centerowner',before)
        cfg,friend_token=center.issue(cfg,'centerfriend',before)
        STAGE='real HTTPS authorization and configuration'
        with serving(cfg,master,worker):
            request(cfg,master,'0'*64,'direct',404)
            direct=request(cfg,master,token,'direct',200)
            provider=request(cfg,master,token,'mihomo',200)
            sb=request(cfg,master,token,'sing-box',200)
            friend_doc=request(cfg,master,friend_token,'direct',200)
            lab.check({p['type'] for p in direct['proxies']}==set(center.PROTOS),'four authorized types not exported')
            lab.check(len(friend_doc['proxies'])==1 and friend_doc['proxies'][0]['name'].startswith('JP-'),'friend unauthorized scope')
            lab.check(request(cfg,master,friend_token,'provider/US-LA/all',200)=={'proxies':[]},'foreign provider exposed')
            lab.check(len(request(cfg,master,token,'provider/US-LA/tuic',200)['proxies'])==1,'scoped provider missing')
            lab.check('proxies' not in provider and owner['client']['password'] not in str(provider),'provider leaked inline password')
            lab.check('privateKey' not in str(direct) and str(master.folder) not in str(direct),'private server keys leaked')
            STAGE='pinned client configuration parse'
            check_client(mihomo,folder,direct,env,'mihomo-direct')
            check_client(sing,folder,sb,env,'sing-box')
            # Provider configuration parse uses its actual URLs; the host
            # override and fixture trust bundle are confined to the runner.
            pdoc=json.loads(json.dumps(provider))
            pdoc['hosts']={lab.DOMAIN:'127.0.0.1'}
            pdoc['dns']['use-hosts']=True
            check_client(mihomo,folder,pdoc,env,'mihomo-provider')
            print('LIVE CENTER generated full Mihomo direct/provider and sing-box configurations parsed',flush=True)
            STAGE='actual generated proxy data plane'
            for p in direct['proxies']:
                print('LIVE CENTER data plane checking '+p['type'],flush=True)
                edge=worker if p['type']=='tuic' else master
                copy=dict(p,server='127.0.0.1',name='LAB')
                if p['type']!='vless':
                    copy['fingerprint']=edge.pin
                proto.fetch(edge,mihomo,copy,server,allowed=True)
                if p['type']!='vless':
                    use_sing(sing,folder,sb,p,server,env,edge.folder/'fullchain.pem')
            print('LIVE CENTER actual four Mihomo and three sing-box generated-node TCP connections passed',flush=True)
            STAGE='actual Mihomo HTTPS provider download'
            friend_provider=request(cfg,master,friend_token,'mihomo',200)
            actual_provider_client(mihomo,folder,cfg,friend_provider,server,env)
            STAGE='live permission revocation and disable'
            before=capture(cfg,apis)
            keep=sorted([vless,hy,tr])
            before=mutate(before,'centerowner','permissions',{},keep)
            lab.check(request(cfg,master,token,'provider/US-LA/all',200)=={'proxies':[]},'removed region still present')
            lab.check(len(request(cfg,master,token,'direct',200)['proxies'])==3,'removed node still present')
            before=mutate(before,'centerfriend','disable',{'enable':False},[tr])
            request(cfg,master,friend_token,'direct',404)
            before=mutate(before,'centerfriend','enable',{'enable':True},[tr])
            request(cfg,master,friend_token,'direct',200)
            print('LIVE CENTER real permission revocation, user disable and restore passed',flush=True)
        STAGE='token rotation'
        cfg,new_token=center.issue(cfg,'centerowner',before)
        with serving(cfg,master,worker):
            request(cfg,master,token,'direct',404)
            request(cfg,master,new_token,'direct',200)
            request(cfg,master,friend_token,'direct',200)
        print('LIVE CENTER HTTPS account isolation, region scopes, rotation and unchanged other user passed',flush=True)

def main():
    global STAGE
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted'
              and os.geteuid()!=0,'requires isolated unprivileged runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-center-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        STAGE='pinned downloads'
        mihomo=proto.download_client(root)
        sing=download_sing(root)
        client=root/'client'
        client.mkdir()
        download_geo(client)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'panel SHA mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as origin,lab.LabPanel(source,root/'master',env,origin.server_address[1]) as master,lab.LabPanel(source,root/'worker',env,origin.server_address[1]) as worker:
            bundle=client/'ca.pem'
            bundle.write_text((master.folder/'fullchain.pem').read_text()+(worker.folder/'fullchain.pem').read_text())
            client_env=dict(env,DISABLE_EMBED_CA='true',SSL_CERT_FILE=str(bundle))
            exercise(master,worker,origin,mihomo,sing,client,client_env)

if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE CENTER FAILED at '+STAGE+' ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,center.CenterError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.boot.ClientError,lab.inv.InventoryError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
