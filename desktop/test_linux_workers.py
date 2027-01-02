"""Packaging regression checks. No compiler, network or privileged runtime needed."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock, main
import build

class LinuxWorkerTests(TestCase):
    def setUp(self):
        t=TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.src=self.root/'src'
        self.native=self.src/'native'
        self.tools=self.src/'tools'
        self.tools.mkdir(parents=True)
        for f in ('prepare-isolated-linux.py','wasi-command-broker.py'):
            (self.tools/f).write_bytes(b'test')
        for folder, _ in build.LINUX_WORKERS.values():
            project=self.native/folder
            (project/'src').mkdir(parents=True)
            for p in ('Cargo.lock','Cargo.toml','src/main.rs'):
                (project/p).write_bytes(b'test')
        (self.native/'sandshim-worker/THIRD_PARTY_LICENSES.md').write_bytes(b'example')
        (self.native/'sandbox-wasm-worker/rust-toolchain.toml').write_bytes(b'test')
        self.shared=self.native/'sandbox-wasm-worker/src/containment.rs'
        self.shared.write_bytes(b'v1')
    def cache(self):
        cache=self.root/'cache'
        for key in build.LINUX_WORKERS:
            folder=cache/'linux-rust'/build.linux_source_id(self.native,key)
            (folder/'release').mkdir(parents=True)
            exe=folder/'release'/key
            exe.write_bytes(key.encode())
            (folder/'receipt').write_text(build.digest(exe))
        return cache
    def include(self,cache):
        with mock.patch.object(build,'sb',self.src), mock.patch.object(build,'run',side_effect=AssertionError('unexpected build')), mock.patch.object(build.cargo_notices,'render') as notices:
            app=self.root/'app'
            with mock.patch.object(build,'include_checkpoint') as guest:
                build.include_runtime(app,cache,False)
                guest.assert_called_once_with(app,cache,False)
            notices.assert_called_once_with(self.native/'sandbox-wasm-worker',app/'legal/wasm-workers','linux')
            return app
    def test_cli_and_supervisor_distribution(self):
        app=self.include(self.cache())
        self.assertEqual((app/'tools/wasi-command-broker.py').read_bytes(), b'test')
        for rel in ('native/sandbox-wasm-worker/bin/sandbox-wasm-worker',
                    'native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker',
                    'libexec/sandbox-wasm-worker','libexec/sandshim-worker'):
            self.assertEqual((app/rel).read_bytes(),Path(rel).name.encode())
    def test_shared_containment_changes_both_wasm_cache_keys(self):
        def ids():return {k:build.linux_source_id(self.native,k) for k in build.LINUX_WORKERS}
        before=ids()
        self.shared.write_bytes(b'v2')
        self.assertEqual({k for k,v in ids().items() if v!=before[k]}, {'sandbox-wasm-worker','sandbox-wasm-p3-worker'})
    def test_mount_literals_are_not_a_build_path(self):
        data=b'devsysetctmpvar/home/root/inaccessible/dir/sandbox-wasi/root'
        build.check_linux_paths(data)
        for value in (b'/home/builder/src/main.rs',b'/home/root/project/Cargo.toml',
                      b'C:\\Users\\builder',b'/.cargo/registry/src'):
            with self.assertRaisesRegex(ValueError,'Local build path'):
                build.check_linux_paths(data+b'\0'+value)
    def test_offline_notices_run_after_both_inputs(self):
        for windows in (True,False):
            events=[]
            def note(name):
                return lambda *a: events.append(name)
            with mock.patch.object(build,'include_workers',note('workers')), \
                 mock.patch.object(build,'include_checkpoint',note('guest')), \
                 mock.patch.object(build.cargo_notices,'render',note('offline')):
                build.include_runtime(self.root,self.root,windows)
            self.assertEqual(events,['workers','guest','offline'])
    def test_linker_cache_and_digest(self):
        key='sandshim-worker'
        tool=self.root/'linker'
        tool.write_bytes(b'dedicated test linker')
        tool.chmod(0o755)
        std=build.linux_source_id(self.native,key)
        wasi=build.linux_source_id(self.native,'sandbox-wasm-worker')
        with mock.patch.dict(build.os.environ, SANDBOX_SHIM_LINKER=str(tool),
                             SANDBOX_SHIM_LINKER_SHA256=build.digest(tool)):
            self.assertNotEqual(std,build.linux_source_id(self.native,key))
            self.assertEqual(wasi,build.linux_source_id(self.native,'sandbox-wasm-worker'))
            tool.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'[Ll]inker'):
                build.linux_source_id(self.native,key)

    def test_wrong_p3_hash_rejected(self):
        cache=self.cache()
        exe,=cache.rglob('sandbox-wasm-p3-worker')
        exe.write_bytes(b'changed')
        with self.assertRaisesRegex((ValueError, RuntimeError),'Linux worker mismatch'):
            self.include(cache)
if __name__=='__main__':main()
