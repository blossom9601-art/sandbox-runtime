# Modified 2027-01-01 for the reviewed Community source build.
"""Build a desktop from clean, reviewed source trees. No installed app is an input."""
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, zipfile, urllib.request
from pathlib import Path
from iconbuild import export
from console_assets import prepare
from msix import xml, load_identities
import windows_workers, cargo_notices
here=Path(__file__).resolve().parent
sb=here.parent
node_version='24.18.0'
OFFLINE=False
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def check(condition,message):
    if not condition:raise ValueError(message)
def run(*args,**kw):subprocess.run([str(x) for x in args],check=True,**kw)
def cp(f,to):
    check(f.is_file() and not f.is_symlink(),str(f))
    to.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(f,to)
def download(folder,name,url,sha):
    file=folder/name
    if not file.exists():
        check(not OFFLINE,'Missing offline input '+name)
        tmp=file.with_suffix('.download')
        with urllib.request.urlopen(url,timeout=120) as src, tmp.open('xb') as dst:shutil.copyfileobj(src,dst)
        check(digest(tmp)==sha,'Unexpected archive '+name)
        tmp.rename(file)
    check(not file.is_symlink() and digest(file)==sha,'Unverified cache '+name)
    return file
def copy_sources(src,app,inventory):
    for name in inventory.groups['files']:
        path=Path(name)
        if path.parts[0] in ('src','bin','api','windows') and path.suffix in {'.js','.json','.html','.css','.ts','.ps1','.txt'}:
            cp(src/path,app/path)
    for path in ('package.json','LICENSE','NOTICE','COMMUNITY.md','THIRD_PARTY_NOTICES.md','TRADEMARK.md'):
        cp(src/path,app/path)
    cp(src/'desktop/NOTICE.md',app/'legal/desktop.md')
    cp(src/'desktop/product.png',app/'desktop/icon.png')
    cp(src/'desktop/linux.py',app/'desktop/launch.py')
def runtime_files(app,windows,cache):
    dest=app/'runtime/node'
    dest.mkdir(parents=True)
    url='https://nodejs.org/dist/v'+node_version+'/node-v'+node_version+'-'
    if windows:
        node=download(cache,'node.zip',url+'win-x64.zip','0ae68406b42d7725661da979b1403ec9926da205c6770827f33aac9d8f26e821')
        with zipfile.ZipFile(node) as z:
            for name in ('LICENSE','node.exe'):
                (dest/name).write_bytes(z.read('node-v'+node_version+'-win-x64/'+name))
    else:
        node=download(cache,'node.tar.xz',url+'linux-x64.tar.xz','55aa7153f9d88f28d765fcdad5ae6945b5c0f98a36881703817e4c450fa76742')
        with tarfile.open(node) as z:
            for name in ('LICENSE','bin/node'):
                with z.extractfile('node-v'+node_version+'-linux-x64/'+name) as f,(dest/Path(name).name).open('wb') as sink:
                    shutil.copyfileobj(f,sink)
# Keep the command-line worker paths in sync with src/wasm/{worker,runtime-profiles}.js.
# The libexec copy remains available to existing isolated-root provisioning tools.
LINUX_WORKERS = {
    'sandshim-worker': ('sandshim-worker', ('libexec/sandshim-worker',)),
    'sandbox-wasm-worker': ('sandbox-wasm-worker', (
        'native/sandbox-wasm-worker/bin/sandbox-wasm-worker', 'libexec/sandbox-wasm-worker')),
    'sandbox-wasm-p3-worker': ('sandbox-wasm-worker/p3', (
        'native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker',)),
}

def shim_linker():
    """Only the native OCI worker can opt into a dedicated, verified linker."""
    name=os.environ.get('SANDBOX_SHIM_LINKER')
    expected=os.environ.get('SANDBOX_SHIM_LINKER_SHA256')
    if name is None and expected is None:
        return None
    check(name and expected and all(c not in name for c in '\x1f\r\n'),
          'Set both linker variables with a reviewed path and SHA-256')
    path=Path(name)
    check(path.is_absolute() and path.resolve()==path and path.is_file() and
          not path.is_symlink() and os.access(path,os.X_OK) and digest(path)==expected,
          'Unverified native linker')
    return path

def linux_source_id(native, key):
    project=native/LINUX_WORKERS[key][0]
    files=[project/'Cargo.toml',project/'Cargo.lock',*(project/'src').rglob('*.rs')]
    if key != 'sandshim-worker':
        files.append(native/'sandbox-wasm-worker/rust-toolchain.toml')
    if key=='sandbox-wasm-p3-worker':
        files.append(native/'sandbox-wasm-worker/src/containment.rs')
    stamp=hashlib.sha256(b'linux-x86_64-gnu/worker-v3\0')
    if key=='sandshim-worker' and (linker:=shim_linker()):
        stamp.update(b'linker\0'+digest(linker).encode()+b'\0')
    for f in sorted(files):
        check(f.is_file() and not f.is_symlink(),'missing or linked Linux worker source')
        stamp.update(f.relative_to(native).as_posix().encode()+b'\0')
        stamp.update(hashlib.sha256(f.read_bytes().replace(b'\r\n',b'\n')).digest())
    return stamp.hexdigest()

def check_linux_paths(binary):
    # rustc can coalesce the four independent mount literals in containment.rs.
    # Exclude that exact constant pool run only, never an actual /home prefix.
    literals=b'devsysetctmpvar/home/root/inaccessible/dir/sandbox-wasi/root'
    scanned=binary.replace(literals,b'<linux-mount-literals>')
    check(windows_workers.count_paths(scanned)==0,'Local build path in Linux worker')

def include_workers(app,cache,windows):
    root=sb/'native/sandbox-wasm-worker'
    if windows:
        w=cache/'win-rust'
        for key,(sub,name,*_) in windows_workers.WORKERS.items():
            identity=windows_workers.source_id(root,key)
            exe=w/'verified'/identity/name
            if not exe.exists():windows_workers.build(sb,w,key)
            result=windows_workers.validate(exe,key)
            meta=json.loads((w/(key+'.json')).read_text('utf8'))
            check(meta['source']==identity and meta['sha256']==digest(exe) and not result['localPathHits'],'Worker mismatch')
            cp(exe,app/'native/sandbox-wasm-worker'/sub/'bin'/name)
    else:
        workers=cache/'linux-rust'
        for key,(rel,destinations) in LINUX_WORKERS.items():
            project=sb/'native'/rel
            target=workers/linux_source_id(sb/'native',key)
            exe=target/'release'/key
            if not exe.exists():
                check(sys.platform=='linux','Build Linux workers natively first')
                env=guest_env(sb,target)
                linker=shim_linker() if key=='sandshim-worker' else None
                if linker:
                    env['CARGO_ENCODED_RUSTFLAGS']+='\x1f-Clinker='+str(linker)
                run('cargo','build','--release','--locked','-j','2','--target-dir',target,
                    cwd=project,env=env)
                if linker:
                    check(shim_linker()==linker,'Native linker changed during build')
                (target/'receipt').write_text(digest(exe))
            check(not exe.is_symlink() and (target/'receipt').read_text().strip()==digest(exe),'Linux worker mismatch')
            check_linux_paths(exe.read_bytes())
            for dest in destinations:
                cp(exe,app/dest)
        cp(sb/'tools/prepare-isolated-linux.py',app/'tools/prepare-isolated-linux.py')
        cp(sb/'tools/wasi-command-broker.py',app/'tools/wasi-command-broker.py')
        cp(sb/'native/sandshim-worker/THIRD_PARTY_LICENSES.md',app/'legal/sandshim.md')
def include_runtime(app,cache,windows):
    # The locked inventory runs offline and includes the checkpoint guest.
    # First resolve and compile all inputs, including on a fresh build host.
    include_workers(app,cache,windows)
    include_checkpoint(app,cache,windows)
    platform='windows' if windows else 'linux'
    cargo_notices.render(sb/'native/sandbox-wasm-worker',app/'legal/wasm-workers',platform)

def guest_env(guest, target):
    # Rust panic paths include registry locations even in a stripped Wasm release.
    env=os.environ.copy()
    flags=[]
    for folder,alias in [(Path.home(),'/build/user'), (guest,'/build/guest'),
                         (Path(env.get('CARGO_HOME',Path.home()/'.cargo')),'/build/cargo'),
                         (target,'/build/target')]:
        folder=folder.resolve()
        paths=[str(folder),folder.as_posix()]
        if os.name=='nt': paths.append('\\\\?\\'+str(folder))
        for prefix in dict.fromkeys(paths):
            check('\x1f' not in prefix and '=' not in prefix,'Unsupported build path')
            flags.append('--remap-path-prefix='+prefix+'='+alias)
    env.pop('RUSTFLAGS',None)
    env['CARGO_ENCODED_RUSTFLAGS']='\x1f'.join(flags)
    env['CARGO_INCREMENTAL']='0'
    return env

def include_checkpoint(app,cache,windows=False):
    # Source build only. A precompiled guest from an installed runtime is never an input.
    guest=here/'checkpoint'
    target=cache/('guest-target' if windows else 'linux-checkpoint')
    run('cargo','build','--release','--locked','--target','wasm32-wasip2',
        '-j','2','--target-dir',target,cwd=guest,env=guest_env(guest,target))
    component=target/'wasm32-wasip2/release/sandbox_p3_http_template.wasm'
    check(component.is_file() and not component.is_symlink() and
          8<component.stat().st_size<=32*1024*1024 and
          component.read_bytes()[:8]==bytes.fromhex('0061736d0d000100'),'Expected a WASI component')
    check(windows_workers.count_paths(component.read_bytes())==0,'Local build path in checkpoint guest')
    cp(component,app/'examples/checkpoint.wasm')
    cp(guest/'checkpoint.wasi.yaml',app/'examples/checkpoint.wasi.yaml')
    cp(guest/'WASMTIME-LICENSE.txt',app/'legal/checkpoint/WASMTIME-LICENSE.txt')
    cp(guest/'NOTICE.md',app/'legal/checkpoint/NOTICE.md')
    if windows:
        worker=app/'native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker.exe'
        pins={name:digest(f) for name,f in (
            ('worker',worker), ('component',component), ('manifest',guest/'checkpoint.wasi.yaml'))}
        (app/'examples/checkpoint.json').write_text(json.dumps(pins,sort_keys=True)+'\n',encoding='ascii',newline='\n')
        return
    cp(here/'desktop-job',app/'bin/desktop-job')
    cp(here/'stage-desktop-job.py',app/'tools/stage-desktop-job.py')
    cp(here/'desktop-job.service.in',app/'tools/desktop-job.service.in')

def examples(app,inventory):
    for name in ('create-native-image-layout.mjs','verify-native-activation.mjs'):
        cp(sb/'tools'/name,app/'tools'/name)
    (app/'examples').mkdir(exist_ok=True)
    run('rustc','--edition','2021','--target','wasm32-wasip2','-C','opt-level=s','-C','strip=symbols',
        '--remap-path-prefix',str(here)+'=/src',here/'hello.rs','-o',app/'examples/hello.wasm',cwd=sb/'native/sandbox-wasm-worker')
    for ext in ('json','wasm'):
        path=Path('examples/plugins/container-audit/container-audit.'+ext)
        cp(sb/path,app/path)
    for name in inventory.groups['dependencies']:
        cp(sb/name,app/name)
    check((app/'node_modules/yaml/LICENSE').is_file(),'Run npm ci first')
def windows_compiler(explicit=None):
    """Use the deterministic Roslyn toolchain, never a compiler in the checkout."""
    if explicit:
        compiler=Path(explicit)
        check(compiler.is_absolute(),'--csc needs the absolute path to Roslyn csc.exe')
    else:
        finder=Path(os.environ['ProgramFiles(x86)'])/'Microsoft Visual Studio/Installer/vswhere.exe'
        check(finder.is_file(),'Install the Visual Studio C# build tools or use --csc')
        found=subprocess.check_output([str(finder),'-latest','-products','*','-requires',
            'Microsoft.Component.MSBuild','-find','MSBuild/Current/Bin/Roslyn/csc.exe','-utf8'],
            encoding='utf-8-sig',timeout=20).splitlines()
        check(len(found)==1,'Select one Roslyn compiler with --csc')
        compiler=Path(found[0])
    check(compiler.name.lower()=='csc.exe' and compiler.is_file() and not compiler.is_symlink(),
          'Select a Roslyn csc.exe')
    return compiler

def windows_host(src,app,product,cache,compiler):
    nupkg=download(cache,'webview.nupkg','https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4078.44/microsoft.web.webview2.1.0.4078.44.nupkg','dc4d1d9168df26b830398303e50210b6e1729f6ce5a7ac69d2c766852f489962')
    with zipfile.ZipFile(nupkg) as z:
        for n in ['lib/net462/Microsoft.Web.WebView2.Core.dll','lib/net462/Microsoft.Web.WebView2.WinForms.dll','runtimes/win-x64/native/WebView2Loader.dll','LICENSE.txt','NOTICE.txt']:
            out=app/Path(n).name if n.endswith('dll') else app/'legal/webview2'/n
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(z.read(n))
    host=src/'desktop/windows'
    def csc(name,kind,refs,files):
        framework=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319'
        references=[framework/'mscorlib.dll']+[framework/r if isinstance(r,str) else r for r in refs]
        check(all(f.is_file() for f in references),'Required .NET Framework reference missing')
        run(compiler,'/nologo','/noconfig','/nostdlib+','/optimize+','/deterministic+','/codepage:65001',
            '/debug-','/platform:x64','/target:'+kind,'/out:'+str(app/(name+'.exe')),
            *['/reference:'+str(r) for r in references],*[host/(file+'.cs') for file in files])
    refs=['System.dll','System.Core.dll']
    csc(product+'.Windows','winexe',refs+['System.Drawing.dll','System.Web.Extensions.dll','System.Windows.Forms.dll',
        app/'Microsoft.Web.WebView2.Core.dll',app/'Microsoft.Web.WebView2.WinForms.dll'],
        [product+'.Windows']+(['Sandbox.WebConsole'] if product=='Sandbox' else []))
    if product=='Sandbox':
        csc('Sandbox.SecretBridge','exe',['System.dll','System.Security.dll'],['Sandbox.SecretBridge'])
    else:
        config=(host/'Stackliner.Windows.config').read_text(encoding='utf-8-sig')
        # The standalone package must not mix its CLI with a different installed runtime.
        key='SandboxInstallRoot'
        lines=[line for line in config.splitlines() if line.partition('=')[0].strip().lower()!=key.lower()]
        lines.append(key+r'=resources\sandbox')
        (app/'Stackliner.Windows.config').write_text('\n'.join(lines)+'\n',encoding='utf8',newline='\n')
        csc('Stackliner.Agent','winexe',refs+['System.Security.dll'],['Stackliner.Agent'])
        csc('Stackliner.Cli','exe',refs,['Stackliner.Cli'])
def stage_tree(inventory, dest):
    """Materialize only verified bytes, never the rest of a checkout."""
    dest.mkdir()
    for rel in inventory.hashes:
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(inventory.read(rel))
        if rel == 'desktop/desktop-job':
            path.chmod(0o755)
    (dest / 'RELEASE_INPUTS.json').write_bytes(inventory.manifest)


def select_sources(runtime, core=None):
    if core:
        pin = core.read('desktop/runtime-source.sha256').decode('ascii').strip()
        check(hashlib.sha256(runtime.manifest).hexdigest() == pin,
              'Stackliner requires a different reviewed Runtime source manifest')


def build(args):
    """Create independent Runtime and optional Community desktop payloads."""
    global sb, here, OFFLINE
    from copy import copy
    from tempfile import TemporaryDirectory
    sys.path.insert(0, str(sb/'tools'))
    try:
        from release_inputs import Inputs
    finally:
        sys.path.pop(0)
    args = copy(args)
    runtime = Inputs(sb, 'sandbox-runtime').verify(desktop=True)
    core = Inputs(args.stackliner, 'stackliner').verify() if args.stackliner else None
    select_sources(runtime, core)
    roots = [item.root.resolve() for item in (runtime,core) if item]
    for external in (args.out, args.cache, args.identity):
        if external is not None:
            check(all(not external.resolve().is_relative_to(root) for root in roots),
                  'Keep output, cache and Partner Center metadata outside source roots')
    check(not args.out.exists(), 'Use a new output directory')
    args.out.parent.mkdir(parents=True,exist_ok=True)
    original = sb, here, OFFLINE
    cargo_setting = os.environ.get('CARGO_NET_OFFLINE')
    try:
        OFFLINE = args.offline
        if OFFLINE:
            os.environ['CARGO_NET_OFFLINE'] = 'true'
        with TemporaryDirectory(prefix='ce-',dir=args.out.parent) as tmp:
            sb = Path(tmp).resolve()/'runtime'
            here = sb/'desktop'
            stage_tree(runtime, sb)
            if core:
                args.stackliner = sb.parent/'core'
                stage_tree(core, args.stackliner)
            build_snapshot(args, runtime, core)
            review = {'profile': 'workspace-internal' if args.workspace_assets else
                      ('stackliner-community' if core else 'runtime-oss'),
                      'offline': OFFLINE, 'products': {
                          inv.product: hashlib.sha256(inv.manifest).hexdigest()
                          for inv in (runtime,core) if inv}}
            (args.out/'source-inputs.json').write_text(json.dumps(review,sort_keys=True,indent=2)+'\n',
                                                        encoding='utf8',newline='\n')
    finally:
        sb, here, OFFLINE = original
        if cargo_setting is None:
            os.environ.pop('CARGO_NET_OFFLINE', None)
        else:
            os.environ['CARGO_NET_OFFLINE'] = cargo_setting


def build_snapshot(args, runtime, core):
    windows=args.target=='windows'
    check(windows or args.identity is None,'Partner Center profiles only apply to Windows builds')
    if args.identity is not None:
        check(not args.workspace_assets,'Store packages must use the public artwork')
        for root in (sb, args.stackliner):
            if root is not None:
                check(not args.identity.resolve().is_relative_to(root.resolve()),'Keep Partner Center metadata outside both source trees')
    products=['Sandbox','Stackliner'] if args.stackliner else ['Sandbox']
    identities=load_identities(args.identity,products)
    compiler=windows_compiler(args.csc) if windows else None
    cache=args.cache.resolve()
    cache.mkdir(parents=True,exist_ok=True)
    out=args.out.resolve()
    check(not out.is_relative_to(sb) and (not args.stackliner or not out.is_relative_to(args.stackliner.resolve())),'Use separate output')
    out.mkdir(parents=True,exist_ok=False)
    icons=download(cache,'icons.tgz','https://registry.npmjs.org/@flaticon/flaticon-uicons/-/flaticon-uicons-3.3.1.tgz','2c7b6e3725241d3f00ad6345e6eed66b5b3625ff201fbb5bd14acbc057acc05f')
    targets=[(sb,'Sandbox')]+([(args.stackliner.resolve(),'Stackliner')] if args.stackliner else [])
    for src,prod in targets:
        payload=out/prod/'payload'
        app=payload/'app'
        copy_sources(src,app,runtime if prod=='Sandbox' else core)
        export(icons,app/'src/console/assets/icons')
        prepare(app,prod,{name:root for root,name in targets},getattr(args,'workspace_assets',None))
        runtime_files(app,windows,cache)
        if prod=='Sandbox':
            examples(app,runtime)
            include_runtime(app,cache,windows)
            companion=app
        else:
            companion_path=app/'resources/sandbox'
            for file in sorted(companion.rglob('*')):
                if not file.is_file() or file.name in ('sandbox-wasi-command.service','sandbox-ce-operator.service','sandbox-ce-native.service') or file.suffix=='.dll' or file.name=='Sandbox.Windows.exe' or 'runtime'==file.relative_to(companion).parts[0]:continue
                cp(file,companion_path/file.relative_to(companion))
        if windows:
            windows_host(src,app,prod,cache,compiler)
            from store_assets import build as store_assets
            partner=identities[prod]
            ident,version=xml(payload,prod,partner,0 if partner else 1)
            store_assets(src/'desktop/product.png', payload, here/'windows/StoreAssets.cs',
                         compiler, args.makeappx, ident)
            from archive import archive
            archive(app,out,prod)
            run(args.makeappx,'pack','/d',payload,'/p',out/(ident+'_'+version+'_x64.msix'))
        else:
            cp(here/'deb.py',out/'deb.py')
            cp(here/'linux_abi.py',out/'linux_abi.py')
            app_root='/opt/'+prod.lower()+'-community-desktop'
            if prod=='Stackliner':app_root+='/resources/sandbox'
            unit=(here/'sandbox-wasi-command.service.in').read_text(encoding='utf8')
            check(unit.count('@ROOT@')==1,'Invalid broker service unit')
            (app/'desktop/sandbox-wasi-command.service').write_text(
                unit.replace('@ROOT@',app_root),encoding='utf8',newline='\n')
            # Both Linux packages supply the same optional local runtime. Do not
            # start it or enrol any operator from the package installation.
            embedded=app/'resources/sandbox' if prod=='Stackliner' else app
            for script in ('native-operator.py','native-service.mjs'):
                cp(here/script,embedded/'desktop'/script)
            for service in ('sandbox-ce-native','sandbox-ce-operator'):
                text=(here/(service+'.service.in')).read_text(encoding='utf8')
                host='/opt/'+prod.lower()+'-community-desktop/runtime/node/node'
                text=text.replace('@ROOT@',app_root).replace('@NODE@',host)
                (app/'desktop'/(service+'.service')).write_text(text,encoding='utf8',newline='\n')
        files={p.relative_to(app).as_posix():digest(p) for p in sorted(app.rglob('*')) if p.is_file()}
        (out/prod/'files.json').write_text(json.dumps(files,sort_keys=True,indent=2)+'\n',encoding='utf8',newline='\n')
        if windows:
            from verify_windows import verify
            receipt=verify(out,prod)
            (out/prod/'verification.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8',newline='\n')
        print(prod,len(files),'verified inputs')
    if not windows and sys.platform=='linux':run(sys.executable,out/'deb.py',out)
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('target',choices=['windows','linux'])
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--stackliner',type=Path)
    parser.add_argument('--workspace-assets',type=Path,help='Optional licensed Workspace artwork for an internal build only')
    parser.add_argument('--csc',type=Path,help='Absolute path to the Roslyn compiler from Visual Studio Build Tools')
    parser.add_argument('--makeappx',default='makeappx.exe')
    parser.add_argument('--identity',type=Path)
    parser.add_argument('--offline',action='store_true',help='Require local verified inputs and offline Cargo')
    build(parser.parse_args())
