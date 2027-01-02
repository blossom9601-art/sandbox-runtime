"""Private Linux WASI 0.3 command supervisor. Run with python3 -I, never setuid.
All requests carry bytes. No client path, executable, uid, cgroup or environment
is accepted. Run one instance for one local operator; admission is serialized.
"""
import base64, ctypes, hashlib, json, os, pwd, re, shutil, signal, socket, stat
import struct, subprocess, sys, tempfile, time
from pathlib import Path

BASE = Path('/run/sandbox-ce-command')
CG = Path('/sys/fs/cgroup')
WORKER = Path(__file__).absolute().parents[1]/'native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker'
ENV = {'PATH':'/usr/sbin:/usr/bin:/bin', 'LANG':'C'}
def need(ok):
    if not ok:
        raise ValueError('Command isolation prerequisite failed')

def trusted(path):
    need(path.resolve(strict=True)==path)
    for p in [path, *path.parents]:
        st=p.lstat()
        need(st.st_uid==0 and not st.st_mode & 0o022)
    return path

def receive(conn, size):
    end=time.monotonic()+12
    data=bytearray()
    while len(data)<size:
        conn.settimeout(max(.01,end-time.monotonic()))
        part=conn.recv(min(65536,size-len(data)))
        need(part and time.monotonic()<end)
        data.extend(part)
    return data

def request(conn):
    a,b=struct.unpack('>II',receive(conn,8))
    need(1<=a<=2*1024**2 and 8<=b<=32*1024**2)
    req=json.loads(receive(conn,a))
    need(type(req) is dict and set(req)=={'invocationId','args','stdinBase64','timeoutMs','memoryBytes','fuel','maxOutputBytes','digest'})
    need(re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',req['invocationId']))
    need(type(req['args']) is list and len(req['args'])<=128 and
         all(type(s) is str and '\0' not in s for s in req['args']) and
         sum(len(s.encode()) for s in req['args'])<=32768)
    need(len(base64.b64decode(req['stdinBase64'],validate=True))<=1048576)
    for name,lo,hi in (('memoryBytes',16777216,268435456),('fuel',1000,100000000),
                       ('maxOutputBytes',1,1048576),('timeoutMs',1,30000)):
        need(type(req[name]) is int and lo<=req[name]<=hi)
    blob=receive(conn,b)
    digest='sha256:'+hashlib.sha256(blob).hexdigest()
    need(blob[:4]==b'\0asm' and digest==req.pop('digest'))
    req.update(schema='sandbox.wasm.cli-command/v1',runtimeProfile='wasi-0.3.0-command',
               artifact={'path':'/usr/component.wasm','digest':digest})
    return req,blob

def mount(*args):
    subprocess.run(['/usr/bin/mount','-n',*args],env=ENV,check=True,timeout=5,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def namespace_evidence(text):
    # Require both startup namespace IDs on hosts including Python 3.9.
    items=text.split()
    need(len(items)==2 and all(re.fullmatch('[1-9][0-9]{0,19}',n) for n in items))
    return [int(n) for n in items]

def supervise(root,cg,user):
    # PID 1 in a new PID namespace. Mount proc from here so host processes
    # do not appear. Only the worker joins the constrained leaf.
    need(os.getpid()==1 and root.parent.name=='sandbox-wasi' and root.name=='root')
    mount('--bind',root,root)
    mount('-t','proc','-o','ro,nosuid,nodev,noexec','proc',root/'proc')
    mount('--bind',CG,root/'sys/fs/cgroup')
    mount('-o','remount,bind,ro,nosuid,nodev,noexec',root/'sys/fs/cgroup')
    mount('-o','remount,bind,ro,nosuid,nodev',root)
    need(os.statvfs(root).f_flag & os.ST_RDONLY)
    original=namespace_evidence((root/'host-namespaces').read_text())
    for ns,ino in zip(('mnt','net'),original):
        need(Path('/proc/self/ns',ns).stat().st_ino!=ino)
    child=os.fork()
    if child:
        _,status=os.waitpid(child,0)
        return 112 if os.waitstatus_to_exitcode(status)==112 else (0 if status==0 else 2)
    try:
        (cg/'cgroup.procs').write_text('0')
        need((cg/'pids.max').read_text().strip()=='32' and
             (cg/'memory.max').read_text().strip()=='536870912')
        libc=ctypes.CDLL(None,use_errno=True)
        for cap in range(int(Path('/proc/sys/kernel/cap_last_cap').read_text())+1):
            need(libc.prctl(24,cap,0,0,0)==0)  # PR_CAPBSET_DROP
        need(libc.prctl(38,1,0,0,0)==0)  # PR_SET_NO_NEW_PRIVS
        os.chdir(root)
        os.chroot('.')
        os.chdir('/')
        os.setgroups([])
        os.setresgid(user.pw_gid,user.pw_gid,user.pw_gid)
        os.setresuid(user.pw_uid,user.pw_uid,user.pw_uid)
        status=Path('/proc/self/status').read_text()
        for field in ('CapBnd','CapEff','CapAmb','CapPrm'):
            need(int(re.search(r'^'+field+r':\s+(\w+)',status,re.M)[1],16)==0)
        need(os.getuid()>0 and os.geteuid()==os.getuid() and os.getppid()==1)
        need((cg/'memory.max').read_text().strip()=='536870912' and (cg/'pids.max').read_text().strip()=='32')
        need(Path('/proc/self/cgroup').read_text().strip()=='0::/'+str(cg.relative_to(CG)))
        need(Path('/proc/1/cgroup').read_text()!=Path('/proc/self/cgroup').read_text())
        os.execve('/worker',['/worker','run','--plan','/usr/plan.json'],{})
    except Exception as exc:
        # Never send worker setup details or a guest path to the client.
        print('Worker isolation failed: '+type(exc).__name__+
              ' errno='+str(getattr(exc,'errno',None))+' step='+str(exc.__traceback__.tb_lineno),file=sys.stderr,flush=True)
    finally:
        os._exit(112)

def enter_leaf(group):
    # systemd 251-253 can delegate a unit but cannot place its main process
    # in a leaf. Refuse to move any process other than this exact broker.
    need(os.getppid()==1 and os.geteuid()==0 and
         re.fullmatch('[a-f0-9]{32}',os.environ.get('INVOCATION_ID','')))
    need(os.getxattr(group,'user.delegate')==b'1')
    own=str(os.getpid())
    need((group/'cgroup.procs').read_text().split()==[own])
    need({'memory','pids'}<=set((group/'cgroup.controllers').read_text().split()))
    broker=group/'broker'
    broker.mkdir(mode=0o755)
    (trusted(broker)/'cgroup.procs').write_text(own)

def delegated_group():
    # Only create worker siblings inside the explicitly delegated unit.
    name='system.slice/sandbox-wasi-command.service'
    cgroup=Path('/proc/self/cgroup')
    membership=cgroup.read_text().strip()
    base='0::/'+name
    need(membership in (base,base+'/broker'))
    if membership==base:
        need(os.getppid()==1 and os.geteuid()==0)
        enter_leaf(trusted(CG/name))
    need(cgroup.read_text().strip()==base+'/broker')
    group=trusted(CG/name)
    need(not (group/'cgroup.procs').read_text().strip())
    names={'memory','pids'}
    need(names<=set((group/'cgroup.controllers').read_text().split()))
    if not names<=set((group/'cgroup.subtree_control').read_text().split()):
        (group/'cgroup.subtree_control').write_text('+memory +pids')
    return group

def read_config(file):
    meta=trusted(file).lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_size<=1024)
    obj=json.loads(file.read_bytes())
    need(isinstance(obj,dict) and set(obj)=={'operator','worker','sha256'})
    need(all(isinstance(v,str) and v and v.strip()==v for v in obj.values()))
    need(re.fullmatch('[0-9a-f]{64}',obj['sha256']))
    return pwd.getpwnam(obj['operator']),pwd.getpwnam(obj['worker']),obj['sha256']

def invoke(plan,blob,worker,template,group=CG):
    with tempfile.TemporaryDirectory(dir=template.parents[2]) as tmp:
        root=Path(tmp)/'sandbox-wasi/root'
        shutil.copytree(template,root,copy_function=os.link)
        (root/'sys/fs/cgroup').mkdir(parents=True)
        (root/'sys/fs').chmod(0o755)
        (root/'sys/fs/cgroup').chmod(0o755)
        for f,data in [('component.wasm',blob),('plan.json',json.dumps(plan).encode())]:
            file=root/'usr'/f
            file.write_bytes(data)
            file.chmod(0o444)
        cg=group/('sandbox-command-'+plan['invocationId'])
        cg.mkdir()
        cg.chmod(0o755)
        try:
            for filename,limit in [('memory.max','536870912'),('memory.swap.max','0'),('pids.max','32')]:
                (cg/filename).write_text(limit)
            need((cg/'cgroup.kill').is_file())
            cmd=['/usr/bin/unshare','--fork','--pid','--kill-child=KILL','--net','--ipc',
                 '--mount','--propagation','private','/usr/bin/python3','-I',str(Path(__file__).absolute()),
                 'child',str(root),str(cg),worker.pw_name]
            p=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                             env=ENV,timeout=plan['timeoutMs']/1000+48)
            if p.returncode==2:
                return b'{"error":"WASM_WORKER_REJECTED"}'
            need(p.returncode==0 and len(p.stdout)<=4194304)
            result=json.loads(p.stdout)
            check=result['containment']
            need(check['applied'] is True and check['status']=='enforced' and not check['unavailableControls'])
            need(result['invocationId']==plan['invocationId'] and result['inspection']['digest']==plan['artifact']['digest'])
            return p.stdout
        finally:
            if (cg/'cgroup.kill').is_file():
                (cg/'cgroup.kill').write_text('1')
            for retry in range(40):
                try:
                    cg.rmdir()
                    break
                except OSError:
                    if retry==39: raise
                    time.sleep(.025)

def serve(operator,worker,pin,managed=False):
    group=delegated_group() if managed else CG
    need(worker.pw_uid!=operator.pw_uid and min(worker.pw_uid,operator.pw_uid,worker.pw_gid,operator.pw_gid)>0)
    need(worker.pw_shell in ('/bin/false','/usr/sbin/nologin','/sbin/nologin'))
    need({'pids','memory'}<=set((group/'cgroup.subtree_control').read_text().split()))
    helper=trusted(Path(__file__).with_name('prepare-isolated-linux.py'))
    need(hashlib.sha256(trusted(WORKER).read_bytes()).hexdigest()==pin)
    trusted(BASE.parent)
    if managed:
        need(trusted(BASE).is_dir() and stat.S_IMODE(BASE.stat().st_mode)==0o700 and not any(BASE.iterdir()))
    else:
        BASE.mkdir(mode=0o700)
    BASE.chmod(0o711)
    try:
        private=trusted(Path('/run/sandbox-ce-command-jobs')) if managed else BASE
        if managed:
            need(private.is_mount() and stat.S_IMODE(private.stat().st_mode)==0o700)
            need(not any(private.iterdir()))
        need(not os.statvfs(private).f_flag & os.ST_NOEXEC)
        with tempfile.TemporaryDirectory(dir=private) as tmp, socket.socket(socket.AF_UNIX) as sock:
            subprocess.run(['/usr/bin/python3','-I',str(helper),'command-template',tmp,str(WORKER),pin],
                           check=True,env=ENV,stdout=subprocess.DEVNULL,timeout=20)
            root=Path(tmp)/'sandbox-wasi/root'
            expected=[str(Path('/proc/self/ns',ns).stat().st_ino) for ns in ('mnt','net')]
            need(trusted(root/'host-namespaces').read_text().split()==expected)
            endpoint=BASE/'run.sock'
            sock.bind(str(endpoint))
            os.chown(endpoint,0,operator.pw_gid)
            endpoint.chmod(0o660)
            sock.listen(4)
            while True:
                with sock.accept()[0] as conn:
                    try:
                        peer=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                        need(peer[1]==operator.pw_uid)
                        plan,blob=request(conn)
                        result=invoke(plan,blob,worker,root,group)
                    except Exception:
                        result=b'{"error":"WASM_ISOLATION_REQUIRED"}'
                    try:
                        conn.settimeout(4)
                        conn.sendall(result)
                    except OSError:
                        pass
    finally:
        if managed:
            (BASE/'run.sock').unlink(missing_ok=True)
        else:
            shutil.rmtree(BASE)

if __name__=='__main__':
    need(os.geteuid()==0 and sys.flags.isolated and sys.platform=='linux')
    trusted(Path(__file__).absolute())
    if len(sys.argv)==5 and sys.argv[1]=='child':
        sys.exit(supervise(Path(sys.argv[2]),Path(sys.argv[3]),pwd.getpwnam(sys.argv[4])))
    os.umask(0o077)
    signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
    if sys.argv[1:]==['serve-systemd']:
        serve(*read_config(Path('/etc/sandbox-workspace/wasi-command.json')),managed=True)
    else:
        need(len(sys.argv)==5 and sys.argv[1]=='serve')
        serve(pwd.getpwnam(sys.argv[2]),pwd.getpwnam(sys.argv[3]),sys.argv[4])
