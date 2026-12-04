import unittest
from unittest.mock import Mock,patch
import server_registry as r


class RegistryTests(unittest.TestCase):
    def item(self,**kwargs):
        return dict({'label':'JP','region':'JP','url':'https://panel.example.com:2053/private',
                     'loopback':True,'guid':'a'*64},**kwargs)

    def test_no_token(self):
        item=self.item()
        r.validate([item])
        with self.assertRaises(r.RegistryError):
            r.validate([dict(item,token='secret')])

    def test_duplicate_identity_and_label(self):
        for other in (self.item(label='US'),self.item(guid='b'*64)):
            with self.assertRaises(r.RegistryError):
                r.validate([self.item(),other])

    def test_identity_check(self):
        with patch.object(r.sys.stdin,'isatty',return_value=True),patch.object(r.getpass,'getpass',return_value='x'*40),patch.object(r.inv,'ReadAPI') as api,patch.object(r,'identity',return_value='b'*64):
            with self.assertRaises(r.RegistryError):
                r.connect(self.item())
            api.assert_called_once_with(self.item()['url'],'x'*40,loopback=True)

    def test_entry(self):
        api=r.inv.ReadAPI('https://panel.example.com:2053/private/','x'*40,True)
        with patch.object(r,'identity',return_value='a'*64):
            self.assertEqual(r.entry(api,'JP','JP'),self.item())

    def test_select_registered(self):
        with patch.object(r,'load',return_value=[self.item()]),patch.object(r,'select',return_value=self.item()),patch.object(r,'connect',return_value='api') as c:
            self.assertEqual(r.select_api('目标'),'api')
            c.assert_called_once()

    def test_select_fallback(self):
        with patch.object(r,'load',return_value=[]),patch.object(r.inv,'input_panel',return_value='api'):
            self.assertEqual(r.select_api('目标'),'api')

    def test_collect_drift(self):
        with patch.object(r,'load',return_value=[self.item()]),patch('builtins.input',return_value='1'),patch.object(r,'connect'):
            with self.assertRaises(r.RegistryError):
                r.collect_registered(Mock(return_value={'guid':'b'*64}))

    def test_collect_all(self):
        item=self.item()
        with patch.object(r,'load',return_value=[item]),patch('builtins.input',return_value='1'),patch.object(r,'connect',return_value='api'):
            capture=Mock(return_value={'guid':item['guid']})
            self.assertEqual(r.collect_registered(capture),[{'guid':item['guid']}])
            capture.assert_called_once_with('api','JP','JP')

    def test_local_removal_only(self):
        item=self.item()
        with patch.object(r.certificate,'root_required'),patch.object(r,'load',side_effect=[[item],[]]),patch('builtins.input',side_effect=['4','1','YES','0']),patch.object(r,'replace') as replace,patch.object(r,'connect') as c:
            r.registry()
            replace.assert_called_once_with([item],[])
            c.assert_not_called()


if __name__=='__main__':
    unittest.main()
