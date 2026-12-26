"""Build from the reviewed Community worker sources. Never edit a signed PE in place."""
import argparse, hashlib, json, os, subprocess, shutil, sys, time
from pathlib import Path

WORKERS={'p2':('', 'sandbox-wasm-worker.exe', 'sandbox.wasm.worker-version/v1','47.0.2'),
         'p3':('p3', 'sandbox-wasm-p3-worker.exe', 'sandbox.wasm.p3-worker-version/v1','48.0.2')}
def digest(f):
    with f.open('rb') as stream: return hashlib.file_digest(stream,'sha256').hexdigest()
def check(ok,detail):
    if not ok: raise ValueError(detail)
def source_id(root,profile):
    folder=root/WORKERS[profile][0]
    files=[folder/'Cargo.toml',folder/'Cargo.lock',root/'rust-toolchain.toml',*(folder/'src').rglob('*.rs')]
    if profile=='p3':files.append(root/'src/containment.rs')
    check(all(f.is_file() and not f.is_symlink() for f in files),'missing or linked source')
    pairs=sorted((f.relative_to(root).as_posix(),f.read_bytes().replace(b'\r\n',b'\n')) for f in files)
    h=hashlib.sha256(b'windows-msvc-release-brepro-v1\0')
    for key,source in pairs:
        h.update(key.encode()+b'\0'+hashlib.sha256(source).digest())
    return h.hexdigest()
def count_paths(raw):
    text=raw.replace(b'\0',b'').lower().replace(b'\\',b'/')
    return sum(text.count(x) for x in (b':/users/',b':/documents and settings/',b'/appdata/local/',b'/.cargo/registry/',b'/home/'))
def validate(exe,profile):
    _,name,schema,engine=WORKERS[profile]
    check(exe.name==name and exe.is_file() and not exe.is_symlink(),'missing worker')
    raw=exe.read_bytes()
    check(raw.startswith(b'MZ') and count_paths(raw)==0,'build path or invalid executable')
    pe=int.from_bytes(raw[60:64],'little')
    check(raw[pe:pe+6]==b'PE\0\0\x64\x86','not x64')
    version=json.loads(subprocess.check_output([str(exe),'version'],timeout=15))
    check(version['schema']==schema and version['engineVersion']==engine,'worker schema or engine mismatch')
    return dict(sha256=digest(exe),size=len(raw),schema=schema,engineVersion=engine,localPathHits=0)
def build(src,out,profile):
    root=src.resolve()/'native/sandbox-wasm-worker'
    sub,name,*_=WORKERS[profile]
    project=root/sub
    identity=source_id(root,profile)
    out=out.resolve()
    check(not out.is_relative_to(root),'need separate working directory')
    out.mkdir(exist_ok=True,parents=True)
    target=out/'target'/profile
    begin=time.monotonic()
    env=os.environ.copy()
    check(shutil.disk_usage(out).free>12*1024**3,'low disk')
    check(subprocess.check_output(['rustc','--version'],cwd=project,text=True).startswith('rustc 1.96.1 '),'unexpected Rust toolchain')
    flags=['-Clink-arg=/PDBALTPATH:%_PDB%','-Clink-arg=/Brepro']
    for path,alias in [(Path.home(),'/build/user'),(root,'/build/worker'),(Path(env.get('CARGO_HOME',Path.home()/'.cargo')),'/build/cargo'),(target,'/build/target')]:
        for prefix in dict.fromkeys([str(path),path.as_posix(),'\\\\?\\'+str(path)]):
            flags.append('--remap-path-prefix='+prefix+'='+alias)
    env.pop('RUSTFLAGS',None)
    env['CARGO_ENCODED_RUSTFLAGS']='\x1f'.join(flags)
    env['CARGO_INCREMENTAL']='0'
    with (out/(profile+'.log')).open('w',encoding='utf8') as log:
        subprocess.run(['cargo','build','--locked','--release','-j','2','--target-dir',str(target)],cwd=project,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
    exe=target/'release'/name
    check(source_id(root,profile)==identity,'source changed while building')
    evidence=validate(exe,profile)
    evidence.update(profile=profile,source=identity,seconds=round(time.monotonic()-begin,2))
    dest=out/'verified'/identity/name
    dest.parent.mkdir(parents=True,exist_ok=True)
    if not dest.exists():shutil.copyfile(exe,dest)
    check(digest(dest)==evidence['sha256'],'unverified destination')
    (out/(profile+'.json')).write_text(json.dumps(evidence,indent=2)+'\n',encoding='utf8')
    print(profile,evidence['size'],evidence['seconds'],evidence['localPathHits'],flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('src',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('profiles',nargs='+',choices=list(WORKERS))
    opt=parser.parse_args()
    for prof in opt.profiles:build(opt.src,opt.out,prof)
