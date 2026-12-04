import pathlib
import unittest
from unittest.mock import Mock,patch
import subscription as s


class SubscriptionTests(unittest.TestCase):
    def template(self):
        return s.routing(['panel.example.com','node.example.com','sub.example.com'])

    def patch(self):
        return s.settings_patch('sub.example.com','Test',pathlib.Path('/cert'),self.template(),'a'*32)

    def test_template_no_credentials(self):
        t=self.template()
        self.assertNotIn('proxies',t)
        self.assertNotIn('proxy-providers',t)
        self.assertEqual(t['rules'][-1],'MATCH,PROXY')
        self.assertEqual(t['rules'][0],'DOMAIN,node.example.com,DIRECT')
        self.assertEqual([x['name'] for x in t['proxy-groups']],['PROXY','AUTO','FALLBACK'])

    def test_dns_bootstrap(self):
        dns=self.template()['dns']
        self.assertEqual(dns['enhanced-mode'],'fake-ip')
        self.assertIn('sub.example.com',dns['fake-ip-filter'])
        self.assertEqual(dns['nameserver-policy']['node.example.com'],dns['proxy-server-nameserver'])

    def test_settings_local_only(self):
        p=self.patch()
        self.assertEqual(p['subListen'],'127.0.0.1')
        self.assertEqual(p['subPort'],2096)
        self.assertFalse(p['subJsonEnable'])
        self.assertTrue(p['subClashEnable'])
        self.assertFalse(p['subClashRemoteDNS'])
        self.assertEqual(p['subRateLimit'],60)

    def before(self):
        return dict(self.patch(),webListen='127.0.0.1',webPort=2053,
                    webBasePath='/abc/',hasApiToken=True,sessionMaxAge=360)

    def test_preserve_settings(self):
        before=self.before()
        result=s.prepare_settings(before,self.patch(),{'base_path':'abc'})
        self.assertEqual(result['sessionMaxAge'],360)
        self.assertNotIn('hasApiToken',result)

    def test_protect_existing_secrets(self):
        for k in ('hasTwoFactorToken','hasLdapPassword','tgBotEnable'):
            with self.assertRaises(s.SubscriptionError):
                s.prepare_settings(dict(self.before(),**{k:True}),self.patch(),{'base_path':'abc'})

    def test_schema_mismatch(self):
        before=self.before()
        del before['subPort']
        with self.assertRaises(s.SubscriptionError):
            s.prepare_settings(before,self.patch(),{'base_path':'abc'})

    def test_public_panel_block(self):
        with self.assertRaises(s.SubscriptionError):
            s.prepare_settings(dict(self.before(),webListen=''),self.patch(),{'base_path':'abc'})

    def test_manual_no_api(self):
        with patch('builtins.input',return_value='1'),patch.object(s.drafts,'private_record') as rec:
            s.subscription_setup()
            rec.assert_not_called()

    def doc(self):
        doc=self.template()
        doc['proxies']=[{'name':'test','type':'trojan','server':'node.example.com','port':8443,'password':'test-only'}]
        return doc

    def expected(self):
        return {('trojan','node.example.com',8443):{'password':'test-only'}}

    def test_reality_requires_mlkem_on_pinned_core(self):
        rows={1:{'protocol':'vless','shareAddr':'node.example.com','port':443,
                 'streamSettings':{'realitySettings':{'settings':{'publicKey':'key'},
                                                     'shortIds':['abcd']}}}}
        expected=s.expected_proxies(rows,{'uuid':'uuid'},[1])
        want=expected[('vless','node.example.com',443)]
        self.assertIs(want['reality-opts']['support-x25519mlkem768'],True)
        proxy={'name':'node','type':'vless','server':'node.example.com','port':443,
               **want}
        s.verify_document({'proxies':[proxy]},expected,{})
        for bad in (False,None):
            reality=dict(proxy['reality-opts'])
            if bad is None:
                reality.pop('support-x25519mlkem768')
            else:
                reality['support-x25519mlkem768']=bad
            with self.assertRaises(s.SubscriptionError):
                s.verify_document({'proxies':[dict(proxy,**{'reality-opts':reality})]},expected,{})

    def test_valid_doc(self):
        s.verify_document(self.doc(),self.expected(),self.template())

    def test_unapproved_endpoint(self):
        doc=self.doc()
        doc['proxies'][0]['server']='other.example.com'
        with self.assertRaises(s.SubscriptionError):
            s.verify_document(doc,self.expected(),self.template())

    def test_bad_password(self):
        doc=self.doc()
        doc['proxies'][0]['password']='wrong'
        with self.assertRaises(s.SubscriptionError):
            s.verify_document(doc,self.expected(),self.template())

    def test_tls_skip_rejected(self):
        doc=self.doc()
        doc['proxies'][0]['skip-cert-verify']=True
        with self.assertRaises(s.SubscriptionError):
            s.verify_document(doc,self.expected(),self.template())

    def test_template_changed(self):
        doc=self.doc()
        doc['rules']=['MATCH,DIRECT']
        with self.assertRaises(s.SubscriptionError):
            s.verify_document(doc,self.expected(),self.template())

    def test_provider_rejected(self):
        doc=self.doc()
        doc['proxy-providers']={}
        with self.assertRaises(s.SubscriptionError):
            s.verify_document(doc,self.expected(),self.template())

    def test_settings_unknown_commit(self):
        api=Mock()
        api.call.side_effect=s.drafts.InboundError('unknown')
        with patch.object(s.drafts,'backup_database',return_value='/backup'),patch.object(s.panel_install,'write_private'),patch.object(s.panel_install,'cmd') as cmd:
            with self.assertRaises(s.drafts.InboundError):
                s.configure(api,{'base_path':'abc'},self.patch(),self.before())
            cmd.assert_not_called()
            api.call.assert_called_once()

    def test_api_methods(self):
        api=s.drafts.API({'domain':'panel.example.com','base_path':'a'*32,'api_token':'x'*40},allow_settings=True)
        with patch.object(s.drafts,'LocalHTTPS') as conn:
            for path,method in [('setting/all','GET'),('setting/updateUser','POST'),('setting/restartPanel','POST')]:
                with self.assertRaises(s.drafts.InboundError):
                    api.call(path,method)
            conn.assert_not_called()

    def test_readback_missing_field(self):
        with self.assertRaises(s.SubscriptionError):
            s.require_readback({'subEnable':True,'subPort':2096},{'subPort':2096})
        s.require_readback({'subEnable':True},{'subEnable':True,'extra':1})

    def test_setting_opt_in(self):
        api=s.drafts.API({'domain':'panel.example.com','base_path':'a'*32,'api_token':'x'*40})
        with patch.object(s.drafts,'LocalHTTPS') as conn:
            with self.assertRaises(s.drafts.InboundError):
                api.call('setting/update','POST',{})
            conn.assert_not_called()
        api=s.drafts.API({'domain':'panel.example.com','base_path':'a'*32,'api_token':'x'*40},allow_settings=True)
        with patch.object(s.drafts,'LocalHTTPS') as conn:
            r=conn.return_value.getresponse.return_value
            r.status=200
            r.read.return_value=b'{"success":true,"obj":{"subEnable":true}}'
            self.assertEqual(s.read_settings(api),{'subEnable':True})


if __name__=='__main__':
    unittest.main()
