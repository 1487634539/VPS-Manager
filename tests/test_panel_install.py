import contextlib
import hashlib
import io
import pathlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import panel_install as p


class PanelTests(unittest.TestCase):
    def test_arch(self):
        self.assertEqual(p.arch_name('x86_64'),'amd64')
        self.assertEqual(p.arch_name('aarch64'),'arm64')
        with self.assertRaises(p.PanelError):
            p.arch_name('i686')

    def test_version(self):
        p.check_version('3.12.0')
        p.check_version('v3.12.0')
        with self.assertRaises(p.PanelError):
            p.check_version('3.12.1')

    def test_credentials(self):
        a,b=p.credentials(),p.credentials()
        self.assertNotEqual(a,b)
        self.assertEqual(len(a['password']),48)
        self.assertEqual(len(a['base_path']),32)

    def test_checksum(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'file'
            path.write_bytes(b'test')
            sha=hashlib.sha256(b'test').hexdigest()
            self.assertEqual(p.check_sidecar(path,sha+'  archive'),sha)
            for wrong in ('', '0'*64):
                with self.assertRaises(p.PanelError):
                    p.check_sidecar(path,wrong)

    def test_blob(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'script'
            path.write_bytes(b'hello')
            p.verify_blob(path,hashlib.sha1(b'blob 5\0hello').hexdigest())
            with self.assertRaises(p.PanelError):
                p.verify_blob(path,'0'*40)

    def archive(self,d,name,kind=tarfile.REGTYPE):
        file=d/'archive.tar.gz'
        with tarfile.open(file,'w:gz') as t:
            m=tarfile.TarInfo(name)
            m.type=kind
            if kind==tarfile.REGTYPE:
                m.size=4
                m.mode=0o4755
                t.addfile(m,io.BytesIO(b'test'))
            else:
                m.linkname='/etc/passwd'
                t.addfile(m)
        return file

    def test_unpack(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d)
            path=p.unpack(self.archive(d,'x-ui/x-ui'),d/'out')/'x-ui'
            self.assertEqual(path.read_bytes(),b'test')
            self.assertEqual(path.stat().st_mode & 0o7777,0o755)

    def test_traversal(self):
        for name in ('../evil','/etc/passwd','x-ui/../evil','other/file'):
            with tempfile.TemporaryDirectory() as d:
                d=pathlib.Path(d)
                with self.assertRaises(p.PanelError):
                    p.unpack(self.archive(d,name),d/'out')

    def test_link(self):
        with tempfile.TemporaryDirectory() as d:
            d=pathlib.Path(d)
            with self.assertRaises(p.PanelError):
                p.unpack(self.archive(d,'x-ui/link',tarfile.SYMTYPE),d/'out')

    def test_private_file(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'result'
            p.write_private(path,{'password':'test'})
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
            with self.assertRaises(FileExistsError):
                p.write_private(path,{})

    def test_expected_lines(self):
        p.expect_lines('hello\nworld',['world'])
        with self.assertRaises(p.PanelError):
            p.expect_lines('error',['success'])

    def test_configure_before_service(self):
        info={'username':'user','password':'secret','base_path':'path'}
        folder=pathlib.Path('/cert')
        outputs=['Port set successfully: 2053\nUsername and password updated successfully\nBase URI path set successfully\nlisten 127.0.0.1 set successfully',
                 'set certificate public key success\nset certificate private key success\nset certificate for subscription public key success\nset certificate for subscription private key success',
                 'port: 2053\nlistenIP: 127.0.0.1\ncert: /cert/fullchain.pem\nkey: /cert/privkey.pem\nhasDefaultCredential: false\nwebBasePath: /path/']
        with patch.object(p,'binary',side_effect=outputs) as binary:
            p.configure(info,folder)
            self.assertIn('127.0.0.1',binary.call_args_list[0].args)
            self.assertEqual(binary.call_args_list[1].args[0],'cert')

    def test_no_token_on_status(self):
        with patch.object(p,'MAIN') as main,patch.object(p,'binary',return_value='3.12.0') as binary,patch.object(p,'cmd',return_value='active'):
            main.__truediv__.return_value.is_file.return_value=True
            p.status()
            binary.assert_called_once_with('-v')

    def test_token_validation(self):
        with patch.object(p,'binary',return_value='apiToken: '+'x'*32):
            self.assertEqual(p.create_token(),'x'*32)
        with patch.object(p,'binary',return_value='error'):
            with self.assertRaises(p.PanelError):
                p.create_token()

    def test_manual_no_changes(self):
        with patch('builtins.input',return_value='2'),patch.object(p,'guard') as guard,patch.object(p,'cmd') as cmd:
            p.install_panel()
            guard.assert_not_called()
            cmd.assert_not_called()

    def test_cancel(self):
        with patch('builtins.input',side_effect=['1','panel.example.com','NO']),patch.object(p,'guard',return_value='amd64'),patch.object(p.certificate,'inspect_pair',return_value={'valid':True}),patch.object(p,'download') as download,patch.object(p,'lock') as lock:
            p.install_panel()
            download.assert_not_called()
            lock.assert_not_called()

    def test_existing_guard(self):
        with patch.object(p.preflight,'collect'),patch.object(p.preflight,'assess',return_value=['已有服务']):
            with self.assertRaises(p.PanelError):
                p.guard()

    def test_listen(self):
        with patch.object(p,'cmd',return_value='LISTEN 0 128 127.0.0.1:2053 0.0.0.0:*'):
            p.listeners_check()
        with patch.object(p,'cmd',return_value='LISTEN 0 128 0.0.0.0:2053 0.0.0.0:*'):
            with self.assertRaises(p.PanelError):
                p.listeners_check()

    def test_env(self):
        with patch.dict(p.os.environ,{'XUI_DB_FOLDER':'/evil','XUI_DB_TYPE':'postgres','LD_PRELOAD':'/evil'}):
            env=p.clean_env()
            self.assertNotIn('XUI_DB_FOLDER',env)
            self.assertNotIn('XUI_DB_TYPE',env)
            self.assertNotIn('LD_PRELOAD',env)


if __name__=='__main__':
    unittest.main()
