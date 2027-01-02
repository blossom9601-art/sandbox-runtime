"""Broker input tests run without an administrator, namespace or installed service."""
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import struct
import unittest
import uuid

@unittest.skipUnless(hasattr(socket,'SO_PEERCRED'), 'Linux broker')
class CommandAdmission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f=Path(__file__).resolve().parents[1]/'tools/wasi-command-broker.py'
        spec=importlib.util.spec_from_file_location('broker',f)
        cls.broker=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.broker)

    def receive(self,changes=None,sizes=None):
        content=b'\x00asm\x0d\x00\x01\x00'
        plan={'invocationId':str(uuid.uuid4()),'args':['19','23'],'stdinBase64':'','timeoutMs':1000,
              'memoryBytes':67108864,'fuel':500000,'maxOutputBytes':1024,
              'digest':'sha256:'+hashlib.sha256(content).hexdigest()}
        plan.update(changes or {})
        payload=json.dumps(plan).encode()
        a,b=socket.socketpair()
        with a,b:
            a.sendall(struct.pack('>II',*(sizes or (len(payload),len(content))))+payload+content)
            a.shutdown(socket.SHUT_WR)
            return self.broker.request(b)

    def test_no_operator_control_of_paths(self):
        p,body=self.receive()
        self.assertEqual(p['artifact']['path'],'/usr/component.wasm')
        self.assertEqual(p['artifact']['digest'],'sha256:'+hashlib.sha256(body).hexdigest())
        for k in ['uid','path','env','worker','artifact','command','mounts','profile']:
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.receive({k:'untrusted'})

    def test_digest_size_and_limits(self):
        for changes in ({'digest':'sha256:'+'0'*64},{'args':['a\0b']},{'timeoutMs':True},
                        {'stdinBase64':'#'},{'invocationId':'bad'},{'fuel':0},{'memoryBytes':-1},
                        {'maxOutputBytes':1048577}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.receive(changes)
        for sizes in [(0,8),(5,7),(99,33554433),(2097153,8),(1000,8)]:
            with self.subTest(sizes=sizes), self.assertRaises(ValueError):
                self.receive(sizes=sizes)

    def test_managed_configuration_does_not_accept_paths_or_other_arguments(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        with TemporaryDirectory() as folder:
            cfg=Path(folder)/'wasi-command.json'
            data={'operator':'desk','worker':'wasi','sha256':'e'*64}
            with patch.object(self.broker,'trusted',lambda p:p),patch.object(self.broker.pwd,'getpwnam',lambda user:user):
                cfg.write_text(json.dumps(data))
                self.assertEqual(self.broker.read_config(cfg),('desk','wasi','e'*64))
                for change in [{'worker':' '},{'operator':0},{'sha256':'untrusted'},
                               {'directory':'/tmp'},{'exe':'/bin/false'},{'args':['--test']}]:
                    with self.subTest(change=change),self.assertRaises(ValueError):
                        cfg.write_text(json.dumps({**data,**change}))
                        self.broker.read_config(cfg)
                cfg.write_text(' '*1025)
                with self.assertRaises(ValueError):self.broker.read_config(cfg)

    def test_command_root_sees_only_pre_unshare_parent(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from types import SimpleNamespace
        f=Path(__file__).resolve().parents[1]/'tools/prepare-isolated-linux.py'
        spec=importlib.util.spec_from_file_location('roots',f)
        helper=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        with TemporaryDirectory() as tmp:
            root=Path(tmp)/'sandbox-wasi/root'
            root.mkdir(parents=True)
            original=Path.stat
            def read(p,*args,**kwargs):
                mapping={'/proc/self/ns/mnt':11,'/proc/self/ns/net':12,
                         '/proc/1/ns/mnt':21,'/proc/1/ns/net':22}
                if str(p) in mapping:
                    return SimpleNamespace(st_ino=mapping[str(p)])
                return original(p,*args,**kwargs)
            with patch.object(helper,'protected',lambda p:p),patch.object(Path,'stat',read):
                helper.record_namespaces(root,command=True)
                self.assertEqual((root/'host-namespaces').read_text(),'11 12\n')
                helper.record_namespaces(root)
                self.assertEqual((root/'host-namespaces').read_text(),'21 22\n')

    def test_pre_254_only_moves_the_broker_inside_its_delegated_service(self):
        import os
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        with TemporaryDirectory() as tmp,patch.dict(os.environ,INVOCATION_ID='a'*32),\
             patch.object(os,'getppid',return_value=1), patch.object(os,'geteuid',return_value=0),\
             patch.object(self.broker,'trusted',side_effect=lambda item:item):
            group=Path(tmp)
            (group/'cgroup.controllers').write_text('cpu memory pids')
            procs=group/'cgroup.procs'
            procs.write_text(str(os.getpid())+'\n')
            with patch.object(os,'getxattr',return_value=b'0'),self.assertRaises(ValueError):
                self.broker.enter_leaf(group)
            self.assertFalse((group/'broker').exists())
            with patch.object(os,'getxattr',return_value=b'1'):
                procs.write_text('1\n'+str(os.getpid())+'\n')
                with self.assertRaises(ValueError):
                    self.broker.enter_leaf(group)
                self.assertFalse((group/'broker').exists())
                procs.write_text(str(os.getpid())+'\n')
                self.broker.enter_leaf(group)
                self.assertEqual((group/'broker/cgroup.procs').read_text(),str(os.getpid()))
                self.assertEqual(procs.read_text(),str(os.getpid())+'\n')

    def test_missing_or_extra_namespace_evidence_denied(self):
        for text in ('','12','12 34 56','0 42','bad 23'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.broker.namespace_evidence(text)
        self.assertEqual(self.broker.namespace_evidence('12 34\n'),[12,34])

    def test_private_worker_root_does_not_weaken_the_host_mount_or_grant_ptrace(self):
        text=(Path(__file__).parent/'sandbox-wasi-command.service.in').read_text()
        lines=text.splitlines()
        self.assertNotIn('User=root',lines)
        self.assertNotIn('CAP_SYS_PTRACE',text)
        self.assertIn('NoNewPrivileges=yes',lines)
        self.assertIn('PrivateNetwork=yes',lines)
        self.assertIn('TemporaryFileSystem=/run/sandbox-ce-command-jobs:rw,nosuid,nodev,mode=0700,size=160M',lines)
        self.assertNotIn('AmbientCapabilities=',text)

    def test_delegation_never_changes_the_hierarchy_of_a_different_service(self):
        from unittest.mock import patch
        for value in ['0::/','0::/system.slice/other.service/broker','0::/system.slice/sandbox-wasi-command.service']:
            with self.subTest(value=value),patch.object(Path,'read_text',return_value=value),patch.object(Path,'write_text') as write:
                with self.assertRaises(ValueError):self.broker.delegated_group()
                write.assert_not_called()

if __name__=='__main__':
    unittest.main()
