import pathlib
import unittest
from unittest.mock import Mock, patch
import inbound_drafts as d


class DraftTests(unittest.TestCase):
    def items(self):
        return d.payloads('JapanVps','node.example.com','target.example.net',
                          pathlib.Path('/cert'),('a'*43,'b'*43),'ab'*8)

    def test_ports(self):
        rows=self.items()
        self.assertEqual([(r['protocol'],r['port']) for r in rows],
                         [('vless',443),('hysteria',443),('tuic',8443),('trojan',8443)])

    def test_disabled_unpublished(self):
        for row in self.items():
            self.assertIs(row['enable'],False)
            self.assertIs(row['excludeFromSub'],True)
            self.assertEqual(row['settings']['clients'],[])

    def test_reality(self):
        row=self.items()[0]
        reality=row['streamSettings']['realitySettings']
        self.assertEqual(reality['target'],'target.example.net:443')
        self.assertEqual(reality['serverNames'],['target.example.net'])
        self.assertEqual(reality['settings']['publicKey'],'b'*43)
        self.assertEqual(row['settings']['decryption'],'none')

    def test_hy2(self):
        row=self.items()[1]
        self.assertEqual(row['streamSettings']['network'],'hysteria')
        self.assertEqual(row['settings']['version'],2)
        tls=row['streamSettings']['tlsSettings']
        self.assertEqual(tls['minVersion'],'1.3')
        self.assertEqual(tls['alpn'],['h3'])
        self.assertEqual(tls['settings']['fingerprint'],'')

    def test_tuic(self):
        row=self.items()[2]
        self.assertEqual(row['streamSettings'],'')
        server=row['settings']['server']
        self.assertEqual(server['congestion_control'],'bbr')
        self.assertFalse(server['zero_rtt_handshake'])
        self.assertEqual(server['private_key'],'/cert/privkey.pem')

    def test_trojan(self):
        tls=self.items()[3]['streamSettings']['tlsSettings']
        self.assertEqual(tls['minVersion'],'1.2')
        self.assertEqual(tls['alpn'],['h2','http/1.1'])

    def test_prefix(self):
        for bad in ('','a/b','x y','a'*41):
            with self.assertRaises(d.InboundError):
                d.validate_prefix(bad)

    def test_keys(self):
        for val in (None,{}, {'privateKey':'a'*43,'publicKey':'b'*42}):
            with self.assertRaises(d.InboundError):
                d.keypair(val)

    def test_readback(self):
        row=self.items()[0]
        actual=dict(row,id=9)
        self.assertEqual(d.readback(row,actual),9)
        for change in ({'enable':True},{'excludeFromSub':False},{'nodeId':3},
                       {'settings':{'clients':[{'email':'x'}]}},{'port':8443}):
            with self.assertRaises(d.InboundError):
                d.readback(row,dict(actual,**change))

    def test_preview_no_api(self):
        with patch('builtins.input',return_value='1'),patch.object(d,'private_record') as p:
            d.inbound_drafts()
            p.assert_not_called()

    def test_guard_existing(self):
        api=Mock()
        api.call.side_effect=[{'panelVersion':'3.12.0'},[],[{'id':1}]]
        with self.assertRaises(d.InboundError):
            d.guard(api)

    def test_guard_version(self):
        api=Mock()
        api.call.return_value={'panelVersion':'3.13.0'}
        with self.assertRaises(d.InboundError):
            d.guard(api)
        api.call.assert_called_once_with('server/status')

    def test_guard_ports(self):
        api=Mock()
        api.call.side_effect=[{'panelVersion':'3.12.0'},[],[]]
        with patch.object(d.preflight,'command',return_value=(True,'udp UNCONN 0 0 *:443 *:*')):
            with self.assertRaises(d.InboundError):
                d.guard(api)

    def test_create_one(self):
        item=self.items()[0]
        row=dict(item,id=1)
        api=Mock()
        api.call.side_effect=[[],None,[row],row]
        with patch.object(d,'backup_database',return_value='/private/backup.db'),patch.object(d,'save_progress') as save:
            d.create_drafts(api,[item])
        self.assertEqual(api.call.call_args_list[1].args,('inbounds/add','POST',item))
        self.assertEqual(save.call_count,4)

    def test_no_retry_on_unknown(self):
        api=Mock()
        api.call.side_effect=[[],d.InboundError('unknown')]
        with patch.object(d,'backup_database',return_value='/backup'),patch.object(d,'save_progress'):
            with self.assertRaises(d.InboundError):
                d.create_drafts(api,self.items())
        self.assertEqual(api.call.call_count,2)

    def test_guard_no_writes_on_conflict(self):
        api=Mock()
        api.call.return_value=[{'id':99}]
        with patch.object(d,'backup_database',return_value='/backup'),patch.object(d,'save_progress'):
            with self.assertRaises(d.InboundError):
                d.create_drafts(api,self.items())
        api.call.assert_called_once_with('inbounds/list')

    def test_api_path_allowlist(self):
        api=d.API({'domain':'panel.example.com','base_path':'a'*32,'api_token':'x'*40})
        with patch.object(d,'LocalHTTPS') as conn:
            for path,method in [('setting/update','POST'),('inbounds/add','GET'),('inbounds/del/1','POST')]:
                with self.assertRaises(d.InboundError):
                    api.call(path,method)
            conn.assert_not_called()


if __name__=='__main__':
    unittest.main()
