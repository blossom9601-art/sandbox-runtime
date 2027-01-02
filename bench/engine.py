"""Offline lab only. Create, sample and retire only dedicated trials.

No import, pull, shell, log capture, published port, device or host mount.
Both Docker and Podman use their Docker compatibility HTTP endpoints.
"""
import argparse,concurrent.futures,hashlib,http.client,json,math,os,platform,re,socket
import stat,statistics,struct,sys,time,uuid
from pathlib import Path

VERSION="sandbox.benchmark/v1"
DIGEST=re.compile("sha256:[a-f0-9]{64}")
OWNER="io.sandbox.runtime.benchmark"
def check(ok,code):
    if not ok:raise ValueError(code)
def ms(t):
    return round((time.monotonic_ns()-t)/1e6,4)
def aggregate(samples):
    results={}
    for key in sorted({k for s in samples for k in s['values']}):
        v=sorted(s['values'][key] for s in samples if s.get('ok') and s['values'].get(key) is not None)
        if not v:continue
        results[key]={"count":len(v),"mean":statistics.mean(v),"median":statistics.median(v),
            "p95":v[math.ceil(.95*len(v))-1],"p99":v[math.ceil(.99*len(v))-1]}
    return {"samples":len(samples),"failed":sum(not s['ok'] for s in samples),
        "failureRate":sum(not s['ok'] for s in samples)/len(samples) if samples else None,"stats":results}

class Socket:
    def __init__(self,kind,path):
        self.path=Path(path)
        self.uid=os.geteuid()
        self.kind=kind
        st=self.path.lstat()
        check(self.path.is_absolute() and self.path.resolve(strict=True)==self.path and
            stat.S_ISSOCK(st.st_mode) and st.st_uid==self.uid and not st.st_mode&0o007 and
            (not st.st_mode&0o070 or (self.uid==0 and kind=='docker' and st.st_gid==0)), "UNSAFE_SOCKET")
        self.ino=(st.st_dev,st.st_ino)
    def call(self,method,path,body=None,accept=(200,)):
        st=self.path.lstat()
        check((st.st_dev,st.st_ino)==self.ino,"SOCKET_CHANGED")
        con=http.client.HTTPConnection('localhost',timeout=60)
        try:
            con.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            con.sock.settimeout(60)
            con.sock.connect(str(self.path))
            u=struct.unpack('3i',con.sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
            check(u==self.uid,"WRONG_PEER")
            con.request(method,path,None if body is None else json.dumps(body).encode(),
                        {'Content-Type':'application/json','Connection':'close'})
            r=con.getresponse()
            check(r.status in accept,"HTTP_"+str(r.status))
            data=r.read(1048577)
            check(len(data)<=1048576,"RESPONSE_SIZE")
            return json.loads(data) if data else None
        finally:con.close()
    def sandbox(self,action,body=None):
        version='sandbox.private-workload/v1'
        msg=self.call("POST","/v1/private",dict(schema=version,action=action,body=body or {}))
        check(msg['schema']==version,'CONTRACT')
        return msg['result']

def procgroup(pid):
    check(type(pid) is int and pid>1,"NO_PID")
    proc=Path('/proc',str(pid))
    meta=dict(x.split(':',1) for x in (proc/'status').read_text().splitlines() if ':' in x)
    check(meta['NoNewPrivs'].strip()=='1' and int(meta['CapEff'],16)==0 and
          meta['Seccomp'].strip()=='2' and meta['NSpid'].split()[-1]=='1','SECURITY_NOT_VERIFIED')
    for field,mapping in [('Uid','uid_map'),('Gid','gid_map')]:
        ids=[list(map(int,line.split())) for line in (proc/mapping).read_text().splitlines()]
        hostid=next((b+10001-a for a,b,n in ids if a<=10001<a+n),None)
        check(hostid and set(map(int,meta[field].split()))=={hostid},'EXECUTION_ID')
    line=next(x[3:] for x in (proc/'cgroup').read_text().splitlines() if x.startswith('0::/'))
    root=Path('/sys/fs/cgroup')
    base=root/line.lstrip('/')
    check(base.resolve(strict=True)==base and base!=root and root in base.parents,'CGROUP_PATH')
    for group in (base,base.parent):
        if group==root:break
        cpu=(group/'cpu.max').read_text().strip().split()
        if cpu[0]!='max' and int(cpu[0])==int(cpu[1]) and (group/'memory.max').read_text().strip()=='268435456' and (group/'pids.max').read_text().strip()=='64':
            return proc,group
    raise ValueError('LIMITS_NOT_VERIFIED')

def sample(group):
    s=dict(line.split() for line in (group/'cpu.stat').read_text().splitlines())
    io=group/'io.stat'
    items=[p for row in io.read_text().splitlines() for p in row.split()[1:]] if io.exists() else []
    def count(k):
        field=[int(i.split('=')[1]) for i in items if i.startswith(k+'=')]
        return sum(field) if field else None
    return {'cpuUsec':int(s['usage_usec']),'memoryBytes':int((group/'memory.current').read_text()),
            'readBytes':count('rbytes'),'writeBytes':count('wbytes')}

def idle(record,pid,duration):
    proc,cg=procgroup(pid)
    a=sample(cg)
    t=time.monotonic_ns()
    time.sleep(duration)
    b=sample(cg)
    record['idleMs']=ms(t)
    check(procgroup(pid)==(proc,cg),'PROCESS_CHANGED')
    record['idleMemoryBytes']=b.pop('memoryBytes')
    for k,n in b.items():
        record[k]=n-a[k] if n is not None and a[k] is not None and n>=a[k] else None
    return proc,cg

def reclaim(v,watch):
    if watch is None:return
    t=time.monotonic_ns()
    proc,cg=watch
    while ms(t)<5000:
        if not proc.exists() and (not cg.exists() or 'populated 0' in (cg/'cgroup.events').read_text()):
            v['postStopReclaimMs']=ms(t)
            return
        time.sleep(.04)
    raise ValueError('RECLAIM_UNCONFIRMED')

class Compatibility:
    def __init__(self,ep,a):
        self.ep,self.options=ep,a
        rec=ep.call("GET","/version")
        podman=any('podman' in item.get('Name','').lower() for item in rec.get('Components',[])) or 'podman' in rec.get('Platform',{}).get('Name','').lower() or 'Libpod' in rec
        check(podman==(ep.kind=='podman'),'ENGINE_MISMATCH')
        self.version=rec['Version']
        def version(k):
            value=rec.get(k)
            check(isinstance(value,str) and re.fullmatch(r'1\.[0-9]+',value),'API_VERSION')
            return int(value[2:])
        high=min(52,version('ApiVersion'))
        check(high>=40 and (not rec.get('MinAPIVersion') or high>=version('MinAPIVersion')),'API_VERSION')
        self.url='/v1.'+str(high)
        image=ep.call('GET',self.url+'/images/'+a.config+'/json')
        check(image['Id']==a.config and not (image.get('Config') or {}).get('Volumes'),'IMAGE_CHECK')
    def run(self,row):
        ep=self.ep
        tag=uuid.uuid4().hex
        name='isolated-bench-'+tag
        path=self.url+'/containers/'
        body={'Image':self.options.config,'User':'10001:10001','Labels':{OWNER:tag},'NetworkDisabled':True,
              'HostConfig':{'NetworkMode':'none','Memory':268435456,'CpuPeriod':100000,'CpuQuota':100000,
                            'PidsLimit':64,'CapDrop':['ALL'],'SecurityOpt':['no-new-privileges:true'],
                            'ReadonlyRootfs':True,'RestartPolicy':{'Name':'no'}}}
        v=row['values']
        t=time.monotonic_ns()
        row['phase']='create'
        ref=ep.call('POST',path+'create?name='+name,body,(201,))['Id']
        v['createMs']=ms(t)
        check(re.fullmatch('[0-9a-f]{64}',ref),'ID_INVALID')
        url=path+ref
        def verify():
            info=ep.call('GET',url+'/json')
            check(info['Id']==ref and info['Config']['Labels'].get(OWNER)==tag and
                  info['Image'].removeprefix('sha256:')==self.options.config[7:],'UNRELATED')
            return info
        watch=None
        try:
            row['phase']='start'
            u=time.monotonic_ns()
            ep.call('POST',url+'/start',None,(204,))
            v['startMs']=ms(u)
            v['runMs']=ms(t)
            row['phase']='observe'
            info=verify()
            check(info['State']['Running'] and info['HostConfig']['NetworkMode']=='none' and
                  info['HostConfig']['ReadonlyRootfs'],'INSPECT_FAILED')
            watch=idle(v,info['State']['Pid'],self.options.idle)
        finally:
            stage=row['phase'];row['phase']='cleanup'
            if verify()['State']['Running']:
                u=time.monotonic_ns()
                ep.call('POST',url+'/stop?t=2',None,(204,304))
                v['stopMs']=ms(u)
            check(not verify()['State']['Running'],'STILL_RUNNING')
            u=time.monotonic_ns()
            ep.call('DELETE',url,None,(204,))
            v['removeMs']=ms(u)
            reclaim(v,watch)
            row['phase']=stage

class Native:
    def __init__(self,ep,a):
        self.ep,self.options=ep,a
        info=ep.sandbox('capabilities')
        check(info['rootless'] and info['daemonUid']==ep.uid and ep.uid>0,'UNPRIVILEGED_REQUIRED')
        self.version=info['runtimeVersion']
        check(DIGEST.fullmatch(a.manifest or '') and re.fullmatch('[a-z0-9][a-z0-9./:_-]{1,213}',a.ref or ''),
            'PINNED_IMAGE_REQUIRED')
    def run(self,row):
        req=self.ep.sandbox
        a=self.options
        intent={'version':'sandbox.nulltechnology.io/v1alpha1','workload':{'name':'bench-'+uuid.uuid4().hex,'namespace':a.project},
                'source':{'type':'oci','reference':a.ref,'digest':a.manifest},'intent':{'runtimeMode':'rootless-required'},
                'identity':{'runAs':'10001:10001'},'lifecycle':{'leaseHours':1},
                'resources':{'cpu':{'request':1,'limit':1},'memory':{'request':'128Mi','limit':'256Mi'},'pids':{'limit':64}},'audit':{}}
        v=row['values']
        row['phase']='plan'
        u=time.monotonic_ns()
        digest=req('plan',{'intent':intent})['planDigest']
        v['planMs']=ms(u)
        request=str(uuid.uuid4())
        row['phase']='run'
        body={'requestId':request,'intent':intent,'planDigest':digest}
        t=time.monotonic_ns()
        try:
            created=req('run',body)
        except Exception:
            # Read-only recovery of identity, never replay an ambiguous run.
            created=req('status',{'requestId':request})
            row['responseLost']=True
        v['runMs']=ms(t)
        check(created['requestId']==request and created['imageDigest']==a.manifest and
              created['planDigest']==digest,'UNRELATED')
        target={k:created[k]for k in ('containerId','runtimeGeneration')}
        watch=None
        try:
            row['phase']='observe'
            info=req('inspect',target)
            check(info['ready'] and info['effectiveMode']=='rootless' and info['user']=='10001:10001','INSPECT_FAILED')
            watch=idle(v,info['process']['pid'],a.idle)
            check(not row.get('responseLost'),'START_RESPONSE_LOST')
        finally:
            stage=row['phase'];row['phase']='cleanup'
            t=time.monotonic_ns()
            req('stop',target)
            v['stopMs']=ms(t)
            t=time.monotonic_ns()
            check(req('status',{'requestId':request})['state']=='stopped','STILL_RUNNING')
            v['statusMs']=ms(t)
            reclaim(v,watch)
            row['phase']=stage

def attempt(pair):
    engine,idx=pair
    row={'index':idx,'ok':False,'values':{},'phase':'initial'}
    start=time.monotonic_ns()
    try:
        engine.run(row)
        row.update(ok=True,phase='retired')
    except Exception as exc:
        row['reason']=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z0-9_]{2,50}',str(exc)) else type(exc).__name__
    row['elapsedMs']=ms(start)
    return row

def benchmark(a):
    check(1<=a.runs<=200 and .1<=a.idle<=600 and 1<=a.parallel<=min(a.runs,8),'BOUNDS')
    check(sys.platform=='linux' and os.geteuid()==os.getuid() and a.disposable and
          {p.name for p in Path('/sys/class/net').iterdir()}=={'lo'},'OFFLINE_DISPOSABLE_NODE_REQUIRED')
    check(DIGEST.fullmatch(a.config or ''),'CONFIG_REQUIRED')
    ep=Socket(a.engine,a.socket)
    client=Native(ep,a) if a.engine=='sandbox' else Compatibility(ep,a)
    check(re.fullmatch(r'[0-9A-Za-z.+:_~-]{1,96}',client.version),'VERSION')
    samples=[]
    t=time.monotonic_ns()
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.parallel) as pool:
        for i in range(1,a.runs+1,a.parallel):
            batch=list(pool.map(attempt,[(client,j) for j in range(i,min(a.runs+1,i+a.parallel))]))
            samples+=batch
            if not all(row['ok'] for row in batch): break
    duration=ms(t)
    ok=sum(r['ok'] for r in samples)
    return {'schema':VERSION,'kind':'native','engine':a.engine,'version':client.version,
       'kernel':platform.release(),'arch':platform.machine(),'cpus':len(os.sched_getaffinity(0)),
       'unprivilegedOwner':ep.uid!=0,'config':a.config,'configEvidence':'layout-owner' if a.engine=='sandbox' else 'image-inspect',
       'manifest':a.manifest if a.engine=='sandbox' else None,'parallel':a.parallel,
       'cache':'image-preloaded; filesystem caches uncontrolled','durationMs':duration,
       'acceptedPerSecondIncludingIdle':ok*1000/duration if duration else None,'requested':a.runs,
       'limits':{'cpu':1,'memoryBytes':268435456,'pids':64,'network':'none','user':'10001:10001'},
       'first':samples[0],'repeat':aggregate(samples[1:])if a.parallel==1 else None,
       'all':aggregate(samples),'raw':samples,'unmeasured':['networkThroughput','recovery',
          'imageLoading','receiptCreation','coldCaches','serviceReliability']}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--engine',choices=['docker','podman','sandbox'],required=True)
    p.add_argument('--socket',required=True)
    p.add_argument('--config',help='verified OCI image config digest',required=True)
    p.add_argument('--manifest')
    p.add_argument('--ref')
    p.add_argument('--project',default='local')
    p.add_argument('--runs',type=int,default=3)
    p.add_argument('--parallel',type=int,default=1)
    p.add_argument('--idle',type=float,default=1)
    p.add_argument('--disposable',action='store_true',help='confirm this is a separate offline lab engine')
    try:
        result=benchmark(p.parse_args())
    except Exception as exc:
        code=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z0-9_]{2,50}',str(exc)) else type(exc).__name__
        print(json.dumps(dict(schema=VERSION,error=code)))
        return 1
    print(json.dumps(result,separators=(',',':'),allow_nan=False))
    return int(bool(result['all']['failed']))
if __name__=='__main__':
    sys.exit(main())
