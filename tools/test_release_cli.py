"""Verify CLI unit references without calling systemd or deploying anything."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
import offline_linux as packaging

class Services(unittest.TestCase):
    def test_verified_service_paths(self):
        for product in ('sandbox','stackliner'):
            with self.subTest(product=product), TemporaryDirectory() as tmp:
                root=Path(tmp)/'stage'
                folder=root/'desktop'
                folder.mkdir(parents=True)
                name=f'/opt/{product}-community-desktop'
                src=Path(__file__).resolve().parents[1]/'desktop'
                runtime=name+('/resources/sandbox' if product=='stackliner' else '')
                for unit in ('sandbox-ce-native','sandbox-ce-operator','sandbox-wasi-command'):
                    template=(src/(unit+'.service.in')).read_text()
                    content=template.replace('@ROOT@',runtime).replace('@NODE@',name+'/runtime/node/node')
                    (folder/(unit+'.service')).write_text(content)
                before={p:p.read_text() for p in folder.iterdir()}
                self.assertRaises(ValueError,packaging.cli_services,root,'stackliner' if product=='sandbox' else 'sandbox')
                self.assertEqual(before,{p:p.read_text() for p in folder.iterdir()})
                packaging.cli_services(root,product)
                for p,s in before.items():
                    updated=p.read_text()
                    self.assertNotIn(name,updated)
                    self.assertEqual(updated,s.replace(name,f'/opt/{product}-community-cli'))
                self.assertRaises(ValueError,packaging.cli_services,root,product)

if __name__=='__main__':
    unittest.main()
