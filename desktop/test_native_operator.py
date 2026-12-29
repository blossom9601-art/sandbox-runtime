"""Desktop transport authorization checks use no daemon or account changes."""
import importlib.util
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

@unittest.skipUnless(hasattr(socket,'SO_PEERCRED'),'Linux peer credentials')
class OperatorPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=Path(__file__).with_name('native-operator.py')
        spec=importlib.util.spec_from_file_location('native_operator',path)
        cls.module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        self.config={'operator':'desktop','allowLogs':False,'allowStop':False}

    def test_allowlist(self):
        for verb,cmd in [('doctor',['doctor']),('workloads',['ps']),('images',['image','list']),
                         ('networks',['network','list']),('volumes',['volume','list'])]:
            self.assertEqual(self.module.arguments({'action':verb,'name':''},self.config),cmd)
        for verb,cmd in [('inspectContainer','inspect'),('stop','stop'),('containerLogs','logs')]:
            data={'action':verb,'name':'stable-1'}
            if verb!='inspectContainer':
                with self.assertRaises(ValueError):self.module.arguments(data,self.config)
            self.assertEqual(self.module.arguments(data,dict(self.config,allowLogs=True,allowStop=True)),[cmd,'stable-1'])

    def test_no_direct_arguments(self):
        for data in [{'action':'ps'},{'action':'executeCli','name':'ps'},
                     {'action':'workloads','home':'/tmp'},{'action':'doctor','name':'extra'},
                     {'action':'stop','argv':['example']},{'action':'inspectContainer','name':'--json'},
                     {'action':'inspectContainer','name':'n\n'},{'action':'inspectContainer','name':'../target'},
                     {'action':'inspectContainer','name':'a'*64}]:
            with self.subTest(data=data),self.assertRaises(ValueError):self.module.arguments(data,self.config)
        result=self.module.output('workloads',{'containers':[{'name':'owned','internal':'not for UI','labels':{'x':2}}]})
        self.assertEqual(result,{'containers':[{'name':'owned'}]})

    def test_config_does_not_accept_grants_by_coercion_or_script_paths(self):
        user=SimpleNamespace(pw_uid=1001,pw_gid=1001)
        with tempfile.TemporaryDirectory() as tmp,patch.object(self.module,'safe',lambda p:p),patch.object(self.module.pwd,'getpwnam',lambda name:user):
            path=Path(tmp)/'config'
            path.write_text(json.dumps(self.config))
            path.chmod(0o600)
            self.assertEqual(self.module.permissions(path),(user,self.config))
            for change in [{'allowStop':'false'},{'allowLogs':1},{'operator':'1'},{'path':'/tmp/other'}]:
                path.write_text(json.dumps({**self.config,**change}))
                with self.assertRaises(ValueError):self.module.permissions(path)
            path.write_text(json.dumps(self.config))
            user.pw_uid=0
            with self.assertRaises(ValueError):self.module.permissions(path)
            user.pw_uid=1001
            path.chmod(0o644)
            with self.assertRaises(ValueError):self.module.permissions(path)

    def test_request_limit_and_framing(self):
        for data in [b'{}\n{}\n',b'x'*1024,b'{}']:
            a,b=socket.socketpair()
            with a,b,self.assertRaises(ValueError):
                a.sendall(data)
                a.shutdown(socket.SHUT_WR)
                self.module.read(b)
if __name__=='__main__':
    unittest.main()
