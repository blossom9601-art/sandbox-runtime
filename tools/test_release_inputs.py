"""Negative tests exercise the release boundary without using real credentials."""
import json
import tempfile
from pathlib import Path
import tarfile
import unittest
from release_inputs import Inputs, EXAMPLE, MANIFEST, PROFILES, digest, safe_name


class ReleaseBoundary(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base/'checkout'
        self.root.mkdir()
        self.product = 'sandbox-runtime'
        self.inputs = {
            'format':'release-inputs/v1', 'profile': PROFILES[self.product],
            'files':{}, 'dependencies':{}, 'generated':{},
        }
        for item in ['LICENSE','NOTICE','README.md','tools/release_inputs.py','src/index.js','package-lock.json']:
            self.add(item)
        self.add('package.json', json.dumps({'name':'@blossom9601-art/'+self.product,'license':'Apache-2.0'}))
        self.add('node_modules/yaml/LICENSE',group='dependencies')
        self.add(EXAMPLE,group='generated')
        self.save()

    def add(self, name, text='fixture', group='files'):
        path = self.root/name
        path.parent.mkdir(exist_ok=True,parents=True)
        path.write_bytes(text.encode())
        self.inputs[group][name] = digest(path.read_bytes())

    def save(self):
        (self.root/MANIFEST).write_bytes(json.dumps(self.inputs).encode())

    def test_archive_is_reproducible_and_only_explicit_files_leave_the_tree(self):
        for extra in ['.env','settings.private.json','src/unknown.js','src/debug.js.map','unreviewed.exe']:
            (self.root/extra).write_text('not a release input')
        policy = Inputs(self.root,self.product)
        first=self.base/'sample.tar.gz'
        self.assertEqual(policy.archive(first),policy.archive(self.base/'second.tar.gz'))
        with tarfile.open(first) as package:
            self.assertEqual(set(package.getnames()),{self.product+'/'+f for f in [MANIFEST,*self.inputs['files']]})
            self.assertTrue(all(m.isfile() and m.mtime==0 for m in package))
        with self.assertRaises(FileExistsError):
            policy.archive(first)
        with self.assertRaises(ValueError):
            policy.archive(self.root/'out.tar.gz')

    def test_wrong_profile_case_collision_and_duplicate_metadata_are_rejected(self):
        with self.assertRaises(ValueError):
            Inputs(self.root,'stackliner')
        self.inputs['files']['src/Index.js']=digest(b'case')
        self.save()
        with self.assertRaises(ValueError):
            Inputs(self.root,self.product)
        (self.root/MANIFEST).write_text('{"profile":true,"profile":false}')
        with self.assertRaises(ValueError):
            Inputs(self.root,self.product)

    def test_path_and_type_restrictions(self):
        for name in ['/abs.js','C:/abs.js','../../x.js','./node.js','odd\\one.js','bad:alt.js',
                     'nul.js','.ENV','.git/config','private/app.js','src/x.zip','sub/aux.txt',
                     'src/app.js.map','src/signing.pfx','src/a.pdb','node_modules/x/a.js','src//test.js']:
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe_name(name)
        for group in ['generated','dependencies']:
            with self.assertRaises(ValueError):
                safe_name('src/app.js', group)

    def test_unsigned_changes_and_unreviewed_dependencies_fail(self):
        policy=Inputs(self.root,self.product).verify(desktop=True)
        for name in ['src/index.js','node_modules/yaml/LICENSE',EXAMPLE]:
            path=self.root/name
            prev=path.read_bytes()
            path.write_bytes(b'different')
            with self.assertRaises(ValueError):
                policy.verify(desktop=True)
            path.write_bytes(prev)

    def test_symbolic_link_parent_does_not_escape_the_root(self):
        child=self.root/'src'
        path=self.base/'outside'
        child.rename(path)
        try:
            child.symlink_to(path,target_is_directory=True)
        except OSError:
            self.skipTest('Link creation unavailable for this account')
        with self.assertRaises(ValueError):
            Inputs(self.root,self.product).verify()


if __name__ == '__main__':
    unittest.main()
