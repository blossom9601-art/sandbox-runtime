"""Offline structural checks for the desktop identity artwork."""
import struct
import tempfile
import unittest
from pathlib import Path

import store_assets


class StoreAssetsTest(unittest.TestCase):
    def test_sizes_and_qualifiers(self):
        sizes = store_assets.icons()
        self.assertEqual(len(sizes), 63)
        self.assertEqual(sizes['Square150x150Logo.png'], 150)
        self.assertEqual(sizes['Square150x150Logo.scale-125.png'], 188)
        self.assertEqual(sizes['StoreLogo.png'], 50)
        self.assertEqual(sizes['StoreLogo.scale-125.png'], 63)
        self.assertEqual(sizes['Square44x44Logo.png'], 44)
        for size in (16, 24, 32, 48, 256):
            for form in ('', '_altform-unplated', '_altform-lightunplated'):
                self.assertEqual(sizes['Square44x44Logo.targetsize-%d%s.png' % (size, form)], size)
        self.assertEqual(len(sizes), len({name.lower() for name in sizes}))

    def test_source_mark_is_not_a_store_scale(self):
        mark = (Path(__file__).parent / 'product.png').read_bytes()
        self.assertEqual(struct.unpack('>II', mark[16:24]), (256, 256))
        self.assertEqual(store_assets.dimensions(mark), 256)
        for invalid in (b'', mark[:23], b'bad' + mark, mark[:25] + b'\x02' + mark[26:],
                        mark[:16] + struct.pack('>I', 70) + mark[20:]):
            with self.assertRaises(ValueError):
                store_assets.dimensions(invalid)

    def test_no_implicit_files(self):
        with tempfile.TemporaryDirectory() as temp:
            d = Path(temp)
            mark = (Path(__file__).parent / 'product.png').read_bytes()
            (d/'StoreLogo.png').write_bytes(mark)
            with self.assertRaises(ValueError):
                store_assets.check_assets(d)
            (d/'other.dat').write_bytes(b'1')
            with self.assertRaises(ValueError):
                store_assets.check_assets(d)

    def test_index_must_cover_each_expected_path(self):
        with tempfile.TemporaryDirectory() as temp:
            dump = Path(temp)/'test.xml'
            dump.write_text('<PriInfo/>', encoding='utf8')
            with self.assertRaises(ValueError):
                store_assets.check_dump(dump, 'Example.Test')
