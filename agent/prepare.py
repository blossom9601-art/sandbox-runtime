"""Build a local Linux amd64 VM appliance from administrator-selected, verified OS components.
No external downloads. Run unprivileged. Do not redistribute the resulting OS image without
reviewing its packages, corresponding source obligations and notices.
"""
import argparse,hashlib,os,stat,sys,sysconfig,subprocess,shutil,struct,gzip,json,re
from pathlib import Path

def must(test,error='unsafe input'):
    if not test:raise ValueError(error)
def digest(path):
    with path.open('rb')as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def trusted(file):
    f=Path(file).resolve(strict=True)
    must(f.is_file()and f.stat().st_uid in (0,os.getuid())and not f.stat().st_mode&0o022)
    return f
def attested(path):
    f=trusted(path)
    return {'path':str(f),'sha256':digest(f)}
def build(args):
    must(sys.platform=='linux'and os.uname().machine=='x86_64'and os.getuid()>0 and sys.version_info>=(3,11),'use an unprivileged x86-64 Linux image builder')
    out=Path(args.output).absolute()
    must(not out.exists()and out.parent.resolve()==out.parent)
    programs={k:trusted(getattr(args,k)) for k in ('kernel','qemu','bios','init','guard')}
    for k in programs:
        must(digest(programs[k])==getattr(args,k+'_sha256'),'check approved '+k+' SHA-256')
    for n in ('qemu','guard'):
        must(os.access(programs[n],os.X_OK)and not programs[n].stat().st_mode&0o6000)
    must(programs['qemu'].stat().st_uid==0)
    engines={}
    if args.python:
        must(sys.prefix==sys.base_prefix,'Use the distribution Python without a venv')
        py=trusted(sys.executable)
        must(py.parent==Path('/usr/bin')and py.stat().st_uid==0)
        engines['python']=py
    if args.node:
        js=trusted(args.node)
        must(digest(js)==args.node_sha256,'check Node SHA-256')
        engines['javascript']=js
    if args.shell:
        sh=trusted('/bin/dash')
        must(sh.stat().st_uid==0)
        engines['shell']=sh
    must(engines,'select an interpreter')
    out.mkdir(mode=0o700)
    files={};dirs=set()
    def add(name,data,mode=0o444,device=None):
        must(name and '..'not in name.split('/') and re.fullmatch(r'[A-Za-z0-9+_./-]+',name)and not name.startswith('/'))
        if name in files:
            must(files[name]==(data,mode,device),'conflicting image member')
            return
        for parent in Path(name).parents:
            if str(parent)!='.':dirs.add(str(parent))
        files[name]=(data,mode,device)
    def binary(name,source):
        source=trusted(source)
        add('image/'+name,source,0o555)
        # Only the pinned interpreter binaries and known distro modules are inspected.
        deps=subprocess.check_output(['/usr/bin/ldd',source],env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=12,text=True)
        must('not found'not in deps,'install the interpreter system libraries before building')
        for f in re.findall(r'(?:^|\s)(/[a-zA-Z0-9/_.+-]+)\s+\(',deps):
            lib=trusted(f)
            must(lib.stat().st_uid==0 and f.startswith(('/lib/','/lib64/','/usr/lib/')),'non-system library')
            add('image'+f,lib,0o555)
    dirs.update(('proc','cg','dev','image/proc','image/input','image/dev','image/work'))
    add('dev/console',b'',0o600,(5,1));add('dev/null',b'',0o666,(1,3))
    add('init',programs['init'],0o555)
    if args.python:
        binary('usr/bin/python3',engines['python'])
        pyroot=Path(sysconfig.get_path('stdlib')).resolve()
        must(pyroot.parent==Path('/usr/lib') and re.fullmatch(r'python3\.\d+',pyroot.name))
        for p in sorted(pyroot.rglob('*')):
            if not p.is_file()or p.is_symlink()or p.suffix not in ('.py','.so'):continue
            parts=p.relative_to(pyroot).parts
            if set(parts)&{'site-packages','dist-packages','test','tests','ensurepip','venv','idlelib','turtledemo','tkinter'}:continue
            if parts[-1] in ('sitecustomize.py','usercustomize.py'):continue
            must(trusted(p).stat().st_uid==0 and p.resolve()==p)
            if p.suffix=='.so':binary(str(p)[1:],p)
            else:add('image'+str(p),p)
    if args.node:binary('usr/bin/node',engines['javascript'])
    if args.shell:binary('bin/sh',engines['shell'])
    for path in dirs:
        must(path not in files)
        files[path]=(b'',stat.S_IFDIR|0o555,None)
    def member(dst,i,name,contents,mode,device):
        length=contents.stat().st_size if isinstance(contents,Path)else len(contents)
        meta=[i,(stat.S_IFCHR if device else 0 if stat.S_ISDIR(mode)else stat.S_IFREG)|mode,0,0,2 if stat.S_ISDIR(mode)else 1,0,length,0,0,*(device or (0,0)),len(name.encode())+1,0]
        info=('070701'+''.join('%08x'%num for num in meta)+name+'\0').encode()
        dst.write(info+b'\0'*(-len(info)%4))
        if isinstance(contents,Path):
            with contents.open('rb')as f:shutil.copyfileobj(f,dst)
        else:dst.write(contents)
        dst.write(b'\0'*(-length%4))
    image=out/'guest.cpio.gz'
    with image.open('xb')as raw,gzip.GzipFile(filename='',mode='wb',compresslevel=1,fileobj=raw,mtime=0)as data:
        for i,path in enumerate(sorted(files),1):member(data,i,path,*files[path])
        member(data,len(files)+1,'TRAILER!!!',b'',0,None)
    for k in ('kernel','bios'):
        shutil.copyfile(programs[k],out/k)
        must(digest(out/k)==getattr(args,k+'_sha256'))
    info={'schema':'sandbox.agent.appliance/v1','backend':'qemu-kvm-x86_64','interpreters':list(engines),
        'supervisorDigest':digest(programs['init']),'image':attested(image),'kernel':attested(out/'kernel'),'bios':attested(out/'bios'),
        'qemu':attested(programs['qemu']),'guard':attested(programs['guard']),'interpreterDigests':{k:digest(p)for k,p in engines.items()}}
    firmware=Path(args.firmware).resolve(strict=True)
    must(firmware.is_dir() and all(p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in (firmware,*firmware.parents)))
    info['firmwareDirectory']=str(firmware)
    info['roms']=[attested(firmware/n)for n in ('linuxboot_dma.bin','linuxboot.bin')]
    if args.system_lib:
        libs=[Path(x).resolve(strict=True)for x in args.system_lib]
        for d in libs:
            must(d.is_dir() and all(p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in (d,*d.parents)))
        info['systemLibraries']=list(map(str,libs))
    members={k:digest(v[0])for k,v in files.items() if isinstance(v[0],Path)}
    (out/'materials.json').write_text(json.dumps(members,sort_keys=True,indent=2)+'\n')
    (out/'appliance.json').write_text(json.dumps(info,indent=2)+'\n')
    for p in out.iterdir():p.chmod(0o400)
    print(json.dumps({'schema':info['schema'],'sha256':digest(out/'appliance.json'),'members':len(members),'interpreters':list(engines)}))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('kernel','bios','qemu','init','guard','node'):
        parser.add_argument('--'+name,required=name!='node')
        parser.add_argument('--'+name+'-sha256',required=name!='node')
    parser.add_argument('--firmware',required=True)
    parser.add_argument('--system-lib',action='append',default=[])
    parser.add_argument('--python',action='store_true')
    parser.add_argument('--shell',action='store_true')
    parser.add_argument('--output',required=True)
    os.umask(0o077)
    build(parser.parse_args())
