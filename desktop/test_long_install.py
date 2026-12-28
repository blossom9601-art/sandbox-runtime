from pathlib import Path
import os
import tempfile
import unittest
from verify_windows import installed_root

class LongInstallation(unittest.TestCase):
    def test_walk_checks_long_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = installed_root(Path(tmp))
            child = base / ('a' * 110) / ('b' * 120) / ('schema' * 7 + '.json')
            child.parent.mkdir(parents=True)
            try:
                child.write_bytes(b'{}')
                self.assertEqual([child], [p for p in base.rglob('*') if p.is_file()])
                self.assertEqual(installed_root(base), base)
            finally:
                if child.exists():
                    child.unlink()
                child.parent.rmdir()
                child.parent.parent.rmdir()

    @unittest.skipUnless(os.name == 'nt', 'Windows UNC')
    def test_unc_prefix(self):
        self.assertEqual(str(installed_root(Path(r'\\server\share\test'))),r'\\?\UNC\server\share\test')
