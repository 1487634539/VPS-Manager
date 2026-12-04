import contextlib
import pathlib
import tempfile
import unittest
from unittest.mock import patch
import certificate as c


class CertificateTests(unittest.TestCase):
    def test_domain(self):
        self.assertEqual(c.domain_name('JP.Example.COM.'),'jp.example.com')
        for x in ('*.example.com','1.2.3.4','a/b.com','-a.com','a..com','example'):
            with self.assertRaises(c.CertError):
                c.domain_name(x)

    def test_http_args(self):
        a=c.issue_args('a.example.com','mail@example.com','http')
        self.assertIn('--standalone',a)
        self.assertIn(c.LE,a)
        self.assertIn('--keep-until-expiring',a)
        self.assertNotIn('--force-renewal',a)
        self.assertNotIn('--deploy-hook',a)

    def test_dns_args(self):
        a=c.issue_args('a.example.com','mail@example.com','dns',credential='/private/token.ini')
        self.assertIn('--dns-cloudflare',a)
        self.assertIn('/private/token.ini',a)
        self.assertNotIn('--standalone',a)

    def test_dry_run_no_production_server(self):
        a=c.issue_args('a.example.com','mail@example.com','http',True)
        self.assertIn('--dry-run',a)
        self.assertNotIn(c.LE,a)
        self.assertNotIn('--server',a)

    def test_bad_email(self):
        with self.assertRaises(c.CertError):
            c.issue_args('a.example.com','--x','http')

    def test_bad_credential_injection(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'token'
            with self.assertRaises(c.CertError):
                c.credentials(path,'abcdef0123456789abcdef\nother=1')
            self.assertFalse(path.exists())

    def test_secret_mode(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'token'
            c.credentials(path,'test-token-0123456789abcdef')
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            self.assertEqual(path.read_text(),'dns_cloudflare_api_token = test-token-0123456789abcdef\n')
            # GitHub runner is nonroot: existing file still fails closed.
            with self.assertRaises(c.CertError):
                c.credentials(path,'different-token-0123456789')

    def test_secret_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'token'
            path.symlink_to(pathlib.Path(d)/'target')
            with self.assertRaises(c.CertError):
                c.credentials(path,'test-token-0123456789abcdef')

    def test_dns_match(self):
        with patch.object(c.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',80))]):
            self.assertEqual(c.http_dns('a.example.com','1.1.1.1'),{'1.1.1.1'})
            with self.assertRaises(c.CertError):
                c.http_dns('a.example.com','8.8.8.8')

    def test_dns_unexpected_aaaa(self):
        with patch.object(c.socket,'getaddrinfo',return_value=[(2,1,6,'',('1.1.1.1',80)),(10,1,6,'',('2606:4700:4700::1111',80,0,0))]):
            with self.assertRaises(c.CertError):
                c.http_dns('a.example.com','1.1.1.1')

    def test_manual_no_commands(self):
        with patch('builtins.input',return_value='3'),patch.object(c,'call') as cmd,patch.object(c,'install_deps') as install:
            c.cert_issue()
            cmd.assert_not_called()
            install.assert_not_called()

    def test_cancel_no_writes(self):
        with patch('builtins.input',side_effect=['1','a.example.com','mail@example.com','1','1.1.1.1','NO']),patch.object(c,'issuance_guard'),patch.object(c,'http_dns'),patch.object(c,'install_deps') as install,patch.object(c,'certbot_run') as run:
            c.cert_issue()
            install.assert_not_called()
            run.assert_not_called()

    def test_existing_server_block(self):
        with patch.object(c,'root_required'),patch.object(c.preflight,'collect'),patch.object(c.preflight,'assess',return_value=['已有服务']):
            with self.assertRaises(c.CertError):
                c.issuance_guard('a.example.com')

    def test_renew_scope(self):
        args=c.renew_args('a.example.com',True)
        self.assertIn(str(c.CONFIG),args)
        self.assertIn('--dry-run',args)
        self.assertIn('--no-directory-hooks',args)
        self.assertNotIn('--force-renewal',args)

    def test_unit_no_restart(self):
        units=c.unit_contents()
        service=units[c.UNIT+'.service']
        self.assertIn(str(c.CONFIG),service)
        self.assertIn('UMask=0077',service)
        self.assertNotIn('restart',service)
        self.assertIn('Persistent=true',units[c.UNIT+'.timer'])

    def test_checkhost_negative(self):
        with tempfile.TemporaryDirectory() as d:
            folder=pathlib.Path(d)
            for x in ('fullchain.pem','privkey.pem'):
                (folder/x).touch()
            with patch.object(c,'ok',return_value='Hostname a.example.com does NOT match certificate'):
                with self.assertRaises(c.CertError):
                    c.inspect_pair(folder,'a.example.com')

    def test_mismatched_key(self):
        with tempfile.TemporaryDirectory() as d:
            folder=pathlib.Path(d)
            for x in ('fullchain.pem','privkey.pem'):
                (folder/x).touch()
            with patch.object(c,'ok',side_effect=['Hostname a.example.com does match certificate','public1','public2']):
                with self.assertRaises(c.CertError):
                    c.inspect_pair(folder,'a.example.com')

    def test_expiry_warning(self):
        with tempfile.TemporaryDirectory() as d:
            folder=pathlib.Path(d)
            for x in ('fullchain.pem','privkey.pem'):
                (folder/x).touch()
            with patch.object(c,'ok',side_effect=['Hostname a.example.com does match certificate','public','public','dates']),patch.object(c,'call',side_effect=[(0,''),(1,'')]):
                r=c.inspect_pair(folder,'a.example.com')
                self.assertTrue(r['valid'])
                self.assertTrue(r['warning'])


if __name__=='__main__':
    unittest.main()
