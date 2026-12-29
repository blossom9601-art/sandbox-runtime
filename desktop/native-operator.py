"""Private desktop transport for an explicitly designated local operator.

The native RPC endpoint and its credentials stay private to the daemon and
this limited service. Never forward arbitrary arguments or a caller's environment.
"""
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import time

BASE=Path('/run/sandbox-desktop')
STATE=Path('/var/lib/sandbox-ce-native')
ROOT=Path(__file__).absolute().parents[1]
APP=ROOT.parents[1] if ROOT.parts[-2:]==('resources','sandbox') else ROOT
CONFIG=Path('/etc/sandbox-workspace/native-operator.json')
LIMIT=2*1024*1024
READS={'doctor':['doctor'],'workloads':['ps'],'images':['image','list'],
       'networks':['network','list'],'volumes':['volume','list']}
FIELDS=('id','name','state','image','revision','backend','network','pid','createdAt',
        'runtime','exitCode','status','updatedAt','startedAt','stoppedAt','health')

def require(value):
    if not value:
        raise ValueError('Operator request denied')

def safe(path,directory=False):
    require(path.resolve(strict=True)==path)
    for x in (path,*path.parents):
        s=x.lstat()
        require(s.st_uid==0 and not (s.st_mode&0o022))
        require(stat.S_ISDIR(s.st_mode) if directory or x!=path else stat.S_ISREG(s.st_mode))
    return path

def permissions(file):
    meta=safe(file).stat()
    require(meta.st_mode&0o077==0 and meta.st_size<=512)
    conf=json.loads(file.read_bytes())
    require(type(conf) is dict and set(conf)=={'operator','allowLogs','allowStop'})
    require(type(conf['allowLogs']) is bool and type(conf['allowStop']) is bool)
    require(re.fullmatch('[a-z_][a-z0-9_-]{0,30}',conf['operator']))
    user=pwd.getpwnam(conf['operator'])
    require(min(user.pw_uid,user.pw_gid)>0)
    return user,conf

def arguments(data,config):
    require(type(data) is dict and set(data) in ({'action'},{'action','name'}))
    action=data['action']
    name=data.get('name','')
    if action in READS:
        require(name=='')
        return READS[action].copy()
    require(type(name) is str and re.fullmatch('[a-z0-9][a-z0-9.-]{0,62}',name))
    if action=='inspectContainer':
        return ['inspect',name]
    if action=='containerLogs' and config['allowLogs'] is True:
        return ['logs',name]
    if action=='stop' and config['allowStop'] is True:
        return ['stop',name]
    raise ValueError('Unsupported operation')

def limited(record):
    require(type(record) is dict)
    return {k:v for k,v in record.items() if k in FIELDS and
            (v is None or isinstance(v,(int,str,bool)))}

def output(action,result):
    if action=='doctor':
        status=result['nativeRuntime']
        return {'nativeRuntime':{k:status[k] for k in ('name','installed','available','version','backend')
                                 if isinstance(status.get(k),(str,bool))}}
    if action=='inspectContainer':
        return {'container':limited(result['container'])}
    if action=='workloads':
        return {'containers':[limited(c) for c in result['containers']]}
    if action=='stop':
        return {'accepted':True}
    return result

def service(data,config,node,cli):
    argv=arguments(data,config)
    proc=subprocess.run([node,cli,*argv,'--json'],cwd=ROOT,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=24,check=True,
        env={'PATH':'/usr/bin:/bin','HOME':str(STATE),'LANG':'C.UTF-8',
             'SANDBOX_HOME':str(STATE/'home'),'SANDBOX_NATIVE_ROOT':str(STATE/'runtime')})
    require(len(proc.stdout)<=LIMIT)
    result=output(data['action'],json.loads(proc.stdout))
    body=json.dumps(dict(ok=True,data=result,exitCode=0,error=None),separators=(',',':')).encode()
    require(len(body)<=LIMIT)
    return body

def read(conn):
    limit=time.monotonic()+3
    buf=bytearray()
    while len(buf)<1024:
        conn.settimeout(max(.01,limit-time.monotonic()))
        packet=conn.recv(1024-len(buf))
        require(packet and time.monotonic()<limit)
        buf.extend(packet)
        if b'\n' in buf:
            require(buf.count(b'\n')==1 and buf.endswith(b'\n'))
            return json.loads(buf)
    raise ValueError('Request too large')

def run():
    require(os.getuid()==os.geteuid()==0 and sys.flags.isolated and len(sys.argv)==1)
    require(stat.S_IMODE(safe(STATE,True).stat().st_mode)==0o700)
    require(stat.S_IMODE(safe(BASE,True).stat().st_mode)==0o700 and not any(BASE.iterdir()))
    operator,approved=permissions(CONFIG)
    node=safe(APP/'runtime/node/node')
    cli=safe(ROOT/'bin/sandbox.js')
    os.umask(0o077)
    with socket.socket(socket.AF_UNIX) as server:
        endpoint=BASE/'owner.sock'
        server.bind(str(endpoint))
        os.chown(endpoint,0,operator.pw_gid)
        endpoint.chmod(0o660)
        server.listen(8)
        BASE.chmod(0o711)
        while True:
            with server.accept()[0] as conn:
                try:
                    _,uid,_=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    require(uid==operator.pw_uid)
                    current,config=permissions(CONFIG)
                    require(current.pw_uid==uid and current.pw_gid==operator.pw_gid and config==approved)
                    reply=service(read(conn),config,node,cli)
                except Exception:
                    reply=b'{"ok":false,"error":"OPERATION_REJECTED","exitCode":3}'
                try:
                    conn.settimeout(4)
                    conn.sendall(reply)
                except OSError:
                    pass
if __name__=='__main__':
    run()
