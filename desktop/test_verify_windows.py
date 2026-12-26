"""Archive regression tests. Only use in-memory package fixtures."""
import hashlib
import io
import unittest
import zipfile
from xml.etree import ElementTree as ET
from verify_windows import BLOCK, encoded, verify_blocks


def package(data, change=None, names=('app/test.txt',)):
    fp=io.BytesIO()
    node=ET.Element(BLOCK+'BlockMap', HashMethod='http://www.w3.org/2001/04/xmlenc#sha256')
    file=ET.SubElement(node, BLOCK+'File', Name=names[0], Size=str(len(data)))
    for off in range(0,len(data),65536):
        ET.SubElement(file, BLOCK+'Block', Hash=encoded(hashlib.sha256(data[off:off+65536]).digest()))
    ET.SubElement(file,'{urn:test}FileHash',Hash=encoded(hashlib.sha256(data).digest()))
    if change:
        change(node,file)
    with zipfile.ZipFile(fp,'w') as z:
        z.writestr('AppxBlockMap.xml',ET.tostring(node))
        z.writestr('[Content_Types].xml',b'<Types/>')
        for name in names:
            info = zipfile.ZipInfo('fixture')
            info.filename = name
            z.writestr(info,data)
    fp.seek(0)
    with zipfile.ZipFile(fp) as z:
        return verify_blocks(z)


class BlockTests(unittest.TestCase):
    def test_boundaries(self):
        for size,count in [(0,0),(1,1),(65535,1),(65536,1),(65537,2),(131072,2)]:
            data=b'a'*size
            self.assertEqual(package(data),({'app/test.txt':hashlib.sha256(data).hexdigest()},count))

    def test_reject_invalid_maps(self):
        for change in [lambda r,f:r.set('HashMethod','unknown'),
                       lambda r,f:f.set('Size','5'),
                       lambda r,f:f.set('Name','unknown'),
                       lambda r,f:f[0].set('Hash','incorrect'),
                       lambda r,f:f[-1].set('Hash','incorrect'),
                       lambda r,f:f.remove(f[0]),
                       lambda r,f:f.append(f[0]),
                       lambda r,f:r.append(f)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                package(b'example',change)

    def test_reject_path_or_inventory_mismatch(self):
        for names in [('app/test','app/TEST'),('app/test','extra'),('../test',),
                      ('/absolute',),('app//test',),('C:/test',),('app\\test',)]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                package(b'example',names=names)


if __name__=='__main__':
    unittest.main()
