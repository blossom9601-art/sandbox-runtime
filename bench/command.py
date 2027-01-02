"""Measure isolated Linux WASI 0.3 command completions, separately from OCI.

Use an administrator-installed command broker and a dedicated unprivileged user.
No raw stdout, stderr, paths or arguments in the benchmark report.
"""
import argparse,base64,concurrent.futures,hashlib,json,os,platform,re,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from engine import check,ms,aggregate,VERSION,DIGEST

def trusted(path,admin=False):
    p=Path(path)
    check(p.is_absolute()and p.resolve(strict=True)==p and p.is_file(),'INVALID_PATH')
    for x in [p,*p.parents]:
        check(x.stat().st_uid in ({0}if admin else {0,os.geteuid()})and not x.stat().st_mode&0o022,'UNTRUSTED_PATH')
    return p

def bench(opt):
    check(sys.platform=='linux' and os.getuid()==os.geteuid()!=0 and opt.disposable and
          {p.name for p in Path('/sys/class/net').iterdir()}=={'lo'},'OFFLINE_DISPOSABLE_NODE_REQUIRED')
    check(1<=opt.runs<=200 and 1<=opt.parallel<=min(8,opt.runs)and
          len(opt.arg)<=16 and all(re.fullmatch('[a-zA-Z0-9_.-]{1,48}',s)for s in opt.arg),'BOUNDS')
    node=trusted(opt.node,True)
    cli=trusted(opt.runtime/'bin/sandbox.js',True)
    module=trusted(opt.component)
    check(module.stat().st_size<=64*1024*1024 and DIGEST.fullmatch(opt.digest)and
          DIGEST.fullmatch(opt.output_digest) and opt.digest=='sha256:'+hashlib.sha256(module.read_bytes()).hexdigest(),'PIN_REQUIRED')
    args=[str(node),str(cli),'wasm','run',str(module),'--wasi','0.3','--json','--expected-digest',opt.digest,'--',*opt.arg]
    env={'HOME':str(Path.home()),'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
    def trial(index):
        item={'index':index,'ok':False,'values':{}}
        start=time.monotonic_ns()
        try:
            reply=subprocess.run(args,cwd=cli.parents[1],env=env,stdin=subprocess.DEVNULL,
               stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=65)
            elapsed=ms(start)
            check(reply.returncode==0 and 0<len(reply.stdout)<=2**20,'COMMAND_REJECTED')
            obj=json.loads(reply.stdout)
            check(obj['outcome']=='succeeded' and obj['exitCode']==0 and obj['inspection']['digest']==opt.digest and
              obj['schema']=='sandbox.wasm.cli-command-result/v1','RECEIPT_MISMATCH')
            c=obj['containment']
            check(c['applied'] and c['status']=='enforced' and c['unavailableControls']==[],'ISOLATION_NOT_VERIFIED')
            check('sha256:'+hashlib.sha256(base64.b64decode(obj['stdoutBase64'],validate=True)).hexdigest()==opt.output_digest,'OUTPUT_MISMATCH')
            item.update(ok=True,values={'commandMs':elapsed})
        except Exception as exc:
            item['reason']=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Z0-9_]{2,50}',str(exc)) else type(exc).__name__
        item['elapsedMs']=ms(start)
        return item
    rows=[]
    start=time.monotonic_ns()
    # First observation is sequential, even for a parallel workload.
    first=trial(1)
    rows.append(first)
    if first['ok']:
        with concurrent.futures.ThreadPoolExecutor(max_workers=opt.parallel)as pool:
            for i in range(2,opt.runs+1,opt.parallel):
                batch=list(pool.map(trial,range(i,min(i+opt.parallel,opt.runs+1))))
                rows.extend(batch)
                if not all(s['ok']for s in batch):break
    duration=ms(start)
    return {'schema':VERSION,'kind':'wasm','profile':'wasi-0.3-command','component':opt.digest,
          'engine':'sandbox','kernel':platform.release(),'arch':platform.machine(),'cpus':len(os.sched_getaffinity(0)),
          'cache':'component staged; filesystem caches uncontrolled','requested':opt.runs,'parallel':opt.parallel,
          'durationMs':duration,'successfulPerSecond':sum(r['ok']for r in rows)*1000/duration if duration else None,
          'first':first,'all':aggregate(rows),'repeat':aggregate(rows[1:]),'raw':rows,
          'includes':['cli','component staging','broker','worker','output validation in CLI'],
          'unmeasured':['imageLoading','workerOnly','receiptCreation','coldCaches','serviceReliability']}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ['node','runtime','component']:
        ap.add_argument('--'+key,type=Path,required=True)
    ap.add_argument('--digest',required=True)
    ap.add_argument('--output-digest',required=True)
    ap.add_argument('--runs',type=int,default=3)
    ap.add_argument('--parallel',type=int,default=1)
    ap.add_argument('--arg',action='append',default=[],help='only non-sensitive public fixture arguments')
    ap.add_argument('--disposable',action='store_true')
    try:
        result=bench(ap.parse_args())
    except Exception as exc:
        reason=str(exc)if isinstance(exc,ValueError)and re.fullmatch('[A-Z0-9_]{2,50}',str(exc))else type(exc).__name__
        print(json.dumps({'schema':VERSION,'kind':'wasm','error':reason}))
        return 1
    print(json.dumps(result,allow_nan=False,separators=(',',':')))
    return int(result['all']['failed']>0)

if __name__=='__main__':
    sys.exit(main())
