"""Exercise the exact desktop entry and AppArmor scope without a service restart."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

@unittest.skipUnless(sys.platform=='linux' and shutil.which('dpkg-deb'), 'Linux dpkg-deb')
class PackageEntry(unittest.TestCase):
    def test_product_specific_desktop_launchers(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            for product in ('Sandbox','Stackliner'):
                root=base/product
                target=root/'payload/app/desktop/launch.py'
                target.parent.mkdir(parents=True)
                target.write_bytes(b'#!/usr/bin/python3 -I\npass\n')
                digest=hashlib.sha256(target.read_bytes()).hexdigest()
                (root/'files.json').write_text(json.dumps({'desktop/launch.py':digest}))
            subprocess.run([sys.executable,'-I',Path(__file__).with_name('deb.py'),base],
                           check=True,capture_output=True,umask=0o077)
            for product in ('Sandbox','Stackliner'):
                name=product.lower()+'-community-desktop'
                package=base/(name+'_1.0.1-1_amd64.deb')
                stage=base/(name+'-installed')
                subprocess.run(['dpkg-deb','-R',package,stage],check=True,capture_output=True)
                rel=f'/opt/{name}/desktop/launch.py'
                profile='/etc/apparmor.d/'+name
                self.assertEqual(stat.S_IMODE((stage/rel[1:]).stat().st_mode),0o755)
                entry=(stage/'usr/share/applications'/(name+'.desktop')).read_text().splitlines()
                self.assertEqual([l for l in entry if l.startswith('Exec=')],['Exec='+rel])
                policy=(stage/profile[1:]).read_text()
                self.assertIn(f'profile {name} {rel} flags=(unconfined)',policy)
                self.assertIn('  userns,',policy)
                self.assertNotIn('/usr/bin/',policy)
                self.assertEqual(policy.count('profile '),1)
                self.assertEqual((stage/'DEBIAN/conffiles').read_text(),profile+'\n')
                for event in ('postinst','prerm'):
                    script=stage/'DEBIAN'/event
                    self.assertTrue(os.access(script,os.X_OK))
                    subprocess.run(['/bin/sh','-n',script],check=True)
                    self.assertIn('profile='+profile,script.read_text())
                    self.assertNotIn('sysctl',script.read_text())
                    self.assertNotIn('systemctl',script.read_text())
if __name__=='__main__':
    unittest.main()
