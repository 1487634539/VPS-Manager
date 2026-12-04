#!/usr/bin/env python3
"""Real interrupted TCP management path through a loopback relay.
The data plane remains independently reachable; no production network or
firewall is touched. No simulated traffic counters or database writes.
"""
import contextlib
import os
import pathlib
import select
import socket
import socketserver
import sys
import tempfile
import threading
import time
import panel_contract_lab as lab


class Relay(socketserver.ThreadingTCPServer):
    daemon_threads=True
    allow_reuse_address=True

    def __init__(self,upstream):
        super().__init__(('127.0.0.1',0),Handler)
        self.upstream=upstream
        self.lock=threading.Lock()
        self.active=set()
        self.blocked=False

    def disconnect(self):
        with self.lock:
            self.blocked=True
            for sock in self.active:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)

    def reconnect(self):
        with self.lock:
            self.blocked=False


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        relay=self.server
        with relay.lock:
            if relay.blocked:
                return
            relay.active.add(self.request)
        try:
            with socket.create_connection(('127.0.0.1',relay.upstream),timeout=3) as upstream:
                with relay.lock:
                    if relay.blocked:
                        return
                    relay.active.add(upstream)
                try:
                    sockets=(self.request,upstream)
                    for sock in sockets:
                        sock.settimeout(3)
                    while True:
                        readable,_,_=select.select(sockets,[],[],3)
                        for sock in readable:
                            data=sock.recv(65536)
                            if not data:
                                return
                            (sockets[1] if sock is sockets[0] else sockets[0]).sendall(data)
                        with relay.lock:
                            if relay.blocked:
                                return
                finally:
                    with relay.lock:
                        relay.active.discard(upstream)
        except OSError:
            return
        finally:
            with relay.lock:
                relay.active.discard(self.request)


@contextlib.contextmanager
def transport(upstream):
    with Relay(upstream) as relay:
        thread=threading.Thread(target=relay.serve_forever,daemon=True)
        thread.start()
        try:
            yield relay
        finally:
            relay.disconnect()
            relay.shutdown()
            thread.join(timeout=5)


def exercise(master,worker,server):
    local,_=lab.inbound(master,'Network-Master')
    remote,tag=lab.inbound(worker,'Network-Worker')
    master.request('inbounds/setEnable/'+str(local),{'enable':True})
    worker.request('inbounds/setEnable/'+str(remote),{'enable':True})
    with transport(worker.port) as relay:
        port=relay.server_address[1]
        edge=lab.inv.ReadAPI('https://'+lab.DOMAIN+':'+str(port)+'/'+worker.path,worker.token,True)
        edge.context=worker.api.context
        plan=lab.registration.prepare(master.api,edge,[tag])
        body={'name':'network-edge','remark':'','scheme':'https','address':'127.0.0.1',
              'port':port,'basePath':'/'+worker.path+'/','apiToken':worker.token,
              'enable':True,'allowPrivateAddress':True,'tlsVerifyMode':'pin',
              'pinnedCertSha256':worker.pin,'inboundSyncMode':'selected','inboundTags':[tag],
              'outboundTag':''}
        ident=master.request('nodes/add',body)['id']
        lab.registration.verify_sync(master.api,edge,plan,ident,'network-edge',allow_lab=True)
        before=lab.cluster.capture(master.api,edge,lab=True)
        ids=sorted([local,before['mapping'][remote]])
        email='netaccount'
        data=lab.boot.payload(email,ids,['trojan'],1,0,'never',1)
        lab.cluster.precheck(before,email,'add',data['client'],ids)
        after=lab.cluster.mutations(master.user,before,email,'add',data['client'],ids,
            lambda o,e,t:lab.cluster.verify_result(master.api,edge,before,email,o,e,t,lab=True))
        pw=after['au'][email]['client']['password']
        lab.trojan(master,local,pw,server,allowed=True)
        lab.trojan(worker,remote,pw,server,allowed=True)
        prior=lab.await_usage(master,email,2*len(lab.PAYLOAD))
        after=lab.cluster.capture(master.api,edge,lab=True)
        relay.disconnect()
        try:
            try:
                lab.cluster.capture(master.api,edge,lab=True)
            except (lab.cluster.ClusterError,lab.inv.InventoryError,lab.users.UserError,lab.registration.nodes.NodeError):
                pass
            else:
                raise RuntimeError('management transport loss not rejected')
            # No API write is attempted with incomplete fleet verification.
            lab.trojan(master,local,pw,server,allowed=True)
            lab.trojan(worker,remote,pw,server,allowed=True)
            deadline=time.monotonic()+60
            while time.monotonic()<deadline:
                row=next(r for r in master.api.get('nodes/list') if r['id']==ident)
                if row['status']=='offline':
                    break
                time.sleep(1)
            else:
                raise RuntimeError('master did not observe management transport loss')
        finally:
            relay.reconnect()
        deadline=time.monotonic()+90
        while True:
            try:
                recovered=lab.cluster.capture(master.api,edge,lab=True)
                break
            except (lab.cluster.ClusterError,lab.inv.InventoryError,lab.users.UserError,lab.registration.nodes.NodeError,lab.boot.ClientError):
                if time.monotonic()>=deadline:
                    raise
                time.sleep(1)
        lab.check(lab.cluster.baseline(recovered)==lab.cluster.baseline(after),'transport recovery changed configuration')
        used=lab.await_usage(master,email,prior+2*len(lab.PAYLOAD))
        lab.check(used<prior+2*len(lab.PAYLOAD)+32*1024,'recovery duplicated measured traffic')
        print('LIVE NETWORK management TCP disconnect, data plane continuity, recovery and aggregate traffic passed',flush=True)


def main():
    lab.check(os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted' and os.geteuid()!=0,
              'requires disposable runner')
    os.umask(0o077)
    rootpath=pathlib.Path(os.environ['RUNNER_TEMP'])
    env={k:v for k,v in os.environ.items() if not k.startswith(('XUI_','LD_','NODE_TOKEN_'))}
    with tempfile.TemporaryDirectory(prefix='vps-network-',dir=rootpath) as tmp:
        root=pathlib.Path(tmp)
        archive=root/'release.tar.gz'
        lab.panel.download(lab.panel.UPSTREAM+'/x-ui-linux-amd64.tar.gz',archive,lab.panel.MAX_ARCHIVE)
        lab.check(lab.panel.file_sha(archive)==lab.SHA,'release SHA mismatch')
        unpack=root/'unpack'
        unpack.mkdir()
        source=lab.panel.unpack(archive,unpack)
        with lab.origin() as server,lab.LabPanel(source,root/'master',env,server.server_address[1]) as master,lab.LabPanel(source,root/'worker',env,server.server_address[1]) as worker:
            exercise(master,worker,server)


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print('LIVE NETWORK FAILED ('+type(exc).__name__+')',file=sys.stderr)
        if isinstance(exc,(RuntimeError,lab.cluster.ClusterError,lab.registration.nodes.NodeError,lab.users.UserError,lab.boot.ClientError)):
            print(str(exc),file=sys.stderr)
        sys.exit(1)
