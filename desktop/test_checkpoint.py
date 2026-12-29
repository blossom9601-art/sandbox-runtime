"""No service is installed by these tests."""
import runpy
from pathlib import Path
from unittest import TestCase, main, mock
import os, tempfile
import build

base=Path(__file__).resolve().parent
stage=runpy.run_path(str(base/'stage-desktop-job.py'))
template=(base/'desktop-job.service.in').read_text(encoding='utf8')

class CheckpointChecks(TestCase):
    def test_unit_boundaries(self):
        records=stage['units']('/opt/sandbox-check','ce-operators',template)
        grant=records['sandbox-ce-desktop-jobs.socket']
        self.assertIn('SocketGroup=ce-operators\n',grant)
        self.assertIn('SocketUser=root\n',grant)
        self.assertIn('SocketMode=0660\n',grant)
        self.assertIn('Accept=yes\n',grant)
        worker=records['sandbox-ce-desktop-jobs@.service']
        for setting in ['PrivateNetwork=yes','NoNewPrivileges=yes','PrivateMounts=yes','ProtectSystem=strict',
                        'DynamicUser=yes','RootDirectory=/opt/sandbox-check/sandbox-wasi/root',
                        'ExecStart=/env -i /worker serve-job-isolated']:
            self.assertIn(setting+'\n',worker)
    def test_socket_follows_current_boot_namespace_snapshot(self):
        records=stage['units']('/opt/sandbox-check','ce-operators',template)
        lines=set(records['sandbox-ce-desktop-jobs.socket'].splitlines())
        self.assertTrue({
            'DefaultDependencies=no', 'WantedBy=multi-user.target',
            'Before=shutdown.target', 'Conflicts=shutdown.target',
            'Requires=sysinit.target sandbox-ce-desktop-jobs-host.service',
            'After=sysinit.target sandbox-ce-desktop-jobs-host.service',
        } <= lines)
        self.assertFalse({'Before=sockets.target','WantedBy=sockets.target'} & lines)
        host=records['sandbox-ce-desktop-jobs-host.service'].splitlines()
        self.assertIn('Before=sandbox-ce-desktop-jobs.socket',host)
        self.assertIn('Type=oneshot',host)
        self.assertIn('RemainAfterExit=yes',host)
    def test_unit_injection_and_broad_groups(self):
        for dest,group in [('/tmp/../root','x'),('rel','group'),('/opt/has space','x'),
                           ('/opt/base','root'),('/opt/base','users'),('/opt/base','nogroup'),
                           ('/opt/base','group\nOther=1'),('/opt/base','%i')]:
            with self.assertRaises(ValueError):
                stage['units'](dest,group,template)
    def test_no_worker_downgrade(self):
        with self.assertRaises(ValueError):
            stage['units']('/opt/lab','sandboxdesk',template.replace('serve-job-isolated','serve-job'))
    def test_checked_component_required(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            blob=root/'linux-checkpoint/wasm32-wasip2/release/sandbox_p3_http_template.wasm'
            blob.parent.mkdir(parents=True)
            blob.write_bytes(bytes.fromhex('0061736d01000000')+b'test')
            with mock.patch.object(build,'run'):
                with self.assertRaisesRegex(ValueError,'WASI component'):
                    build.include_checkpoint(root/'app',root)
            self.assertFalse((root/'app').exists())
    def test_refuse_host_path_in_guest(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            blob=root/'guest-target/wasm32-wasip2/release/sandbox_p3_http_template.wasm'
            blob.parent.mkdir(parents=True)
            blob.write_bytes(bytes.fromhex('0061736d0d000100')+b'C:\\Users\\builder\\cargo')
            with mock.patch.object(build,'run'):
                with self.assertRaisesRegex(ValueError,'Local build path'):
                    build.include_checkpoint(root/'app',root,True)
            self.assertFalse((root/'app').exists())
if __name__=='__main__':main()
