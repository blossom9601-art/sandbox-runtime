"""Produce relocatable, non-activating Linux CLI packages from an approved desktop stage.

Inputs are a DEB and the separately trusted file map from desktop/build.py.
No control scripts run and no package manager installs dependencies. Build as
an ordinary user on an isolated Linux builder. Python 3.11+, dpkg, GNU readelf, rpmbuild.
"""
import argparse
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

def need(ok,reason):
    if not ok:
        raise ValueError(reason)

def digest(f):
    with f.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()

def path_ok(name):
    return (isinstance(name,str) and len(name)<=384 and
            re.fullmatch('[a-zA-Z0-9_@.+/-]+',name) and
            not any(p in ('','.','..') for p in name.split('/')))

def trusted_map(src,expected):
    need(src.is_file() and not src.is_symlink() and src.stat().st_size<=4*1024*1024,'file map')
    buf=src.read_bytes()
    need(hashlib.sha256(buf).hexdigest()==expected,'unapproved map')
    def pairs(elements):
        result=dict(elements)
        need(len(elements)==len(result),'duplicate file')
        return result
    data=json.loads(buf,object_pairs_hook=pairs)
    need(isinstance(data,dict) and 0<len(data)<=20000,'entry count')
    for path,h in data.items():
        need(path_ok(path) and re.fullmatch('[a-f0-9]{64}',h),'file map entry')
    return data

@dataclass(frozen=True)
class Package:
    name:str
    version:str
    release:str
    title:str
    license:str
    requires_rpm:str=''
    requires_deb:str=''

def assemble(root,meta,out,formats,epoch=1704067200):
    """root contains exactly the sha-verified files to install under /opt/NAME."""
    need(os.geteuid()!=0 and sys.platform=='linux','use an ordinary Linux build account')
    need(re.fullmatch('[a-z][a-z0-9-]{2,62}',meta.name) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',meta.version) and
         re.fullmatch('[0-9][0-9a-z.]{0,40}',meta.release),'package name and version')
    for value in [meta.title,meta.license,meta.requires_rpm,meta.requires_deb]:
        need(re.fullmatch('[A-Za-z0-9 .+,/:>=()_-]*',value),'static metadata')
    need(root.is_dir() and root.resolve()==root and root.name==meta.name and
         root.parent.name=='opt' and not root.is_relative_to(out),'staging directory')
    need(not out.exists() and set(formats)<=set(['deb','rpm','tar']) and formats,'new output, known formats only')
    out.mkdir(mode=0o700)
    package=root.parent.parent
    need(set(package.iterdir())=={root.parent} and set(root.parent.iterdir())=={root},'unexpected stage')
    files={}
    for p in sorted(root.rglob('*')):
        rel=p.relative_to(root).as_posix()
        need(path_ok(rel) and not p.is_symlink() and (p.is_dir() or p.is_file()),'stage member')
        files[rel]={'sha256':None if p.is_dir() else digest(p),'mode':p.stat().st_mode&0o7777}
    need(files and all(v['mode'] in (0o644,0o755) for v in files.values()),'unexpected permission')
    for p in [package,root.parent,root]:
        p.chmod(0o755)
    for p in package.rglob('*'):
        os.utime(p,(epoch,epoch),follow_symlinks=False)
    info={'name':meta.name,'version':meta.version,'release':meta.release,'files':files,'outputs':{},
          'dependencies':{'rpm':meta.requires_rpm,'deb':meta.requires_deb}}
    def emit(p):
        need(p.is_file() and p.parent==out and not p.is_symlink(),'package path')
        info['outputs'][p.name]={'sha256':digest(p),'size':p.stat().st_size}
    if 'tar'in formats:
        archive=out/(meta.name+'-'+meta.version+'-'+meta.release+'-x86_64.tar.gz')
        def freeze(f):
            f.uid=f.gid=0
            f.uname=f.gname='root'
            f.mtime=epoch
            return f
        with archive.open('xb') as handle,gzip.GzipFile(filename='',mode='wb',fileobj=handle,compresslevel=6,mtime=epoch)as gz,tarfile.open(mode='w|',fileobj=gz,format=tarfile.PAX_FORMAT)as tar:
            tar.add(root,arcname=meta.name,filter=freeze)
        emit(archive)
    env={**os.environ,'SOURCE_DATE_EPOCH':str(epoch),'TZ':'UTC','LC_ALL':'C'}
    if 'rpm'in formats:
        need(re.fullmatch('[a-zA-Z0-9/_+.-]+',str(root)),'use a simple temporary build path')
        temp=package.parent/'rpm'
        temp.mkdir()
        spec=temp/(meta.name+'.spec')
        requires=('Requires: '+meta.requires_rpm+'\n') if meta.requires_rpm else ''
        spec.write_text(f"""Name: {meta.name}
Version: {meta.version}
Release: {meta.release}
Summary: {meta.title}
License: {meta.license}
BuildArch: x86_64
Prefix: /opt
AutoReqProv: no
{requires}%description
{meta.title}. No automatic service activation or account enrollment.

%install
mkdir -p "%{{buildroot}}/opt"
cp -a "{root}" "%{{buildroot}}/opt/{meta.name}"

%files
%defattr(-,root,root,-)
/opt/{meta.name}
""",encoding='ascii')
        subprocess.run(['rpmbuild','--define','_topdir '+str(temp),
            '--define','_buildhost localhost','--define','_binary_payload w6.gzdio',
            '--define','_build_id_links none','--define','__os_install_post %{nil}',
            '--define','use_source_date_epoch_as_buildtime 1','--define','clamp_mtime_to_source_date_epoch 1',
            '-bb',str(spec)],check=True,env=env,stdout=subprocess.DEVNULL)
        rpm,=list(temp.glob('RPMS/x86_64/*.rpm'))
        dest=out/rpm.name
        shutil.copyfile(rpm,dest)
        emit(dest)
    if 'deb'in formats:
        controls=package/'DEBIAN'
        controls.mkdir()
        controls.chmod(0o755)
        deps=('Depends: '+meta.requires_deb+'\n') if meta.requires_deb else ''
        (controls/'control').write_text(f"""Package: {meta.name}
Version: {meta.version}-{meta.release}
Architecture: amd64
Maintainer: Sandbox Workspace
{deps}Description: {meta.title}
""",encoding='ascii')
        (controls/'control').chmod(0o644)
        dest=out/f'{meta.name}_{meta.version}-{meta.release}_amd64.deb'
        subprocess.run(['dpkg-deb','--root-owner-group','-Zgzip','-z6','--build',package,dest],env=env,check=True,stdout=subprocess.DEVNULL)
        emit(dest)
    (out/'inventory.json').write_text(json.dumps(info,indent=2,sort_keys=True)+'\n',encoding='ascii')
    return info

def cli_services(root,product):
    """Rebase the three verified example units. Never install or enable a service."""
    need(product in ('sandbox','stackliner'),'unexpected CLI product')
    old='/opt/'+product+'-community-desktop'
    new='/opt/'+product+'-community-cli'
    changes={}
    for name,expected in [('sandbox-wasi-command',1),('sandbox-ce-native',5),('sandbox-ce-operator',1)]:
        path=root/'desktop'/(name+'.service')
        need(path.resolve()==path and path.is_file() and path.stat().st_size<=32768,'unexpected unit')
        text=path.read_text(encoding='utf8')
        need(text.count(old)==expected and text.count('/opt/')==expected and new not in text,'unexpected service target')
        changes[path]=text.replace(old,new)
    for path,updated in changes.items():
        path.write_text(updated,encoding='utf8',newline='\n')

def stage(deb,approved,files,product,root):
    need(deb.resolve()==deb and deb.is_file() and digest(deb)==approved,'unapproved package')
    need(product in ('sandbox','stackliner'),'product')
    root.mkdir(parents=True)
    prefix='opt/'+product+'-community-desktop/'
    seen=set()
    total=0
    executables={'node','sandshim-worker','sandbox-wasm-worker','sandbox-wasm-p3-worker','desktop-job'}
    with subprocess.Popen(['dpkg-deb','--fsys-tarfile',deb],stdout=subprocess.PIPE)as proc:
        with tarfile.open(mode='r|',fileobj=proc.stdout)as source:
            for item in source:
                path=item.name.removeprefix('./')
                if not path.startswith(prefix) or item.isdir():continue
                rel=path[len(prefix):]
                need(item.isreg()and rel in files and rel not in seen and path_ok(rel),'invalid payload entry')
                total+=item.size
                need(total<=1024**3,'payload too large')
                seen.add(rel)
                p=root/rel
                p.parent.mkdir(parents=True,exist_ok=True)
                with source.extractfile(item) as src,p.open('xb') as dest:
                    shutil.copyfileobj(src,dest)
                need(digest(p)==files[rel],'payload digest')
                p.chmod(0o755 if p.name in executables else 0o644)
        proc.stdout.read()
        need(proc.wait()==0,'deb extraction')
    need(seen==set(files) and {'LICENSE','NOTICE','runtime/node/node','runtime/node/LICENSE','bin/'+product+'.js'}<=seen,'missing file')
    for p in root.rglob('*'):
        if p.is_dir():p.chmod(0o755)
    cli_services(root,product)
    version=json.loads((root/'package.json').read_text())['version']
    for cmd in [product,product+'-tui']+(['sandbox-rootless','sandshim-daemon','sandbox-log-filter'] if product=='sandbox' else ['stackliner-cell']):
        need('bin/'+cmd+'.js' in seen,'missing command')
        launcher=root/cmd
        with launcher.open('x')as f:
            f.write('#!/bin/sh\nset -eu\nhere=$(CDPATH= cd -P -- "$(dirname -- "$0")" && pwd)\n')
            f.write('exec "$here/runtime/node/node" "$here/bin/'+cmd+'.js" "$@"\n')
        launcher.chmod(0o755)
    return version

def cli_package(root,product,version):
    """Use the same ABI gate as the desktop build, even when repacking an older DEB."""
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'desktop'))
    try:
        from linux_abi import minimum
    finally:
        sys.path.pop(0)
    need(product in ('sandbox','stackliner') and root.name==product+'-community-cli','product identity')
    glibc=minimum(root,os.environ.get('SANDBOX_TARGET_GLIBC'))
    return Package(root.name,version,'1',product.title()+' Community CLI','Apache-2.0 AND LicenseRef-Bundled-Notices',
        'glibc >= '+glibc+', crun, libgcc, libstdc++, coreutils, /bin/sh, python3',
        'libc6 (>= '+glibc+'), crun, libgcc-s1, libstdc++6, coreutils, dash, python3')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('product',choices=['sandbox','stackliner'])
    p.add_argument('--deb',type=Path,required=True)
    p.add_argument('--sha256',required=True)
    p.add_argument('--files',type=Path,required=True)
    p.add_argument('--map-sha256',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--formats',nargs='+',choices=['tar','rpm','deb'],default=['tar'])
    args=p.parse_args()
    need(sys.platform=='linux' and os.getuid()!=0,'non-root Linux only')
    files=trusted_map(args.files,args.map_sha256)
    with tempfile.TemporaryDirectory(prefix='cli-') as temp:
        name=args.product+'-community-cli'
        root=Path(temp).resolve()/'stage/opt'/name
        version=stage(args.deb.absolute(),args.sha256,files,args.product,root)
        meta=cli_package(root,args.product,version)
        result=assemble(root,meta,args.output.absolute(),args.formats)
        print(json.dumps(result['outputs']))
if __name__=='__main__':
    main()
