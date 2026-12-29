"""Provision a private, immutable worker root. Run offline on the intended Linux host."""
import hashlib, os, re, shutil, sys
from pathlib import Path

def protected(path):
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise ValueError('Use the canonical absolute path')
    for item in [path, *path.parents]:
        st=item.stat()
        if st.st_uid or st.st_mode & 0o022:
            raise ValueError('Owner-only write access required')
    return path

def runtime_libraries():
    # Fixed ABI paths only. Never run ldd or inspect search paths from the worker.
    loader='lib64/ld-linux-x86-64.so.2'
    result=[(loader,protected(Path('/',loader).resolve(strict=True)))]
    names=('libgcc_s.so.1','libc.so.6','libm.so.6','libpthread.so.0')
    for abi in ('lib/x86_64-linux-gnu','lib64'):
        sources=[Path('/',abi,name) for name in names]
        if all(path.is_file() for path in sources):
            return result+[(abi+'/'+path.name,protected(path.resolve(strict=True))) for path in sources]
    raise ValueError('Missing complete x86-64 glibc runtime in a supported system location')

def provision(directory,worker,sha,*,command=False):
    if os.getuid()!=0 or os.uname().machine!='x86_64':
        raise ValueError('Linux x86-64 administrator required')
    base=protected(Path(directory))
    worker=protected(Path(worker))
    if not worker.is_file() or not re.fullmatch('[0-9a-f]{64}',sha) or hashlib.sha256(worker.read_bytes()).hexdigest()!=sha:
        raise ValueError('Worker digest mismatch')
    files=[('worker',worker),('env',protected(Path('/usr/bin/env').resolve(strict=True))),*runtime_libraries()]
    if not all(src.is_file() for _,src in files):
        raise ValueError('Invalid runtime dependency')
    os.umask(0o022)
    outer=base/'sandbox-wasi'
    outer.mkdir()
    root=outer/'root'
    root.mkdir()
    for name in ['lib64','usr','proc','dev','sys','run','etc','tmp','var/tmp','root','home']:
        (root/name).mkdir(parents=True)
    for name,src in files:
        dest=root/name
        dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src,dest)
        dest.chmod(0o555)
    if hashlib.sha256((root/'worker').read_bytes()).hexdigest()!=sha:
        raise ValueError('Copy verification failed')
    record_namespaces(root,command=command)

def record_namespaces(root,*,command=False):
    # A restricted command broker already resides in a private systemd
    # namespace. Compare against its immediate pre-unshare context. No
    # ptrace capability, client-supplied IDs or fallback to a log is needed.
    # Offline socket workers continue to compare against the host PID 1.
    ns=Path('/proc/self/ns' if command else '/proc/1/ns')
    root=protected(root)
    if root.name!='root' or root.parent.name!='sandbox-wasi':
        raise ValueError('Wrong isolation root')
    tmp=root/'host-namespaces.new'
    with tmp.open('x') as f:
        f.write(' '.join(str((ns/name).stat().st_ino) for name in ['mnt','net'])+'\n')
    tmp.chmod(0o444)
    tmp.replace(root/'host-namespaces')

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='refresh-after-boot':
        record_namespaces(Path(sys.argv[2]))
    elif len(sys.argv)==5 and sys.argv[1]=='command-template':
        provision(*sys.argv[2:],command=True)
    elif len(sys.argv)==4:
        provision(*sys.argv[1:])
    else:
        raise SystemExit("Expected directory, worker and SHA-256")
