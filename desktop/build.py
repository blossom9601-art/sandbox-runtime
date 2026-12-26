"""Build a desktop from clean, reviewed source trees. No installed app is an input."""
import argparse, hashlib, json, os, shutil, subprocess, sys, tarfile, zipfile, urllib.request
from pathlib import Path
from iconbuild import export
from msix import xml
import windows_workers, cargo_notices
here=Path(__file__).resolve().parent
sb=here.parent
node_version='24.18.0'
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
        tmp=file.with_suffix('.download')
        with urllib.request.urlopen(url,timeout=120) as src, tmp.open('xb') as dst:shutil.copyfileobj(src,dst)
        check(digest(tmp)==sha,'Unexpected archive '+name)
        tmp.rename(file)
    check(not file.is_symlink() and digest(file)==sha,'Unverified cache '+name)
    return file
def copy_sources(src,app):
    for path in ('src','bin','api','windows'):
        if not (src/path).exists():continue
        for file in sorted((src/path).rglob('*')):
            if file.is_dir():continue
            if file.suffix not in {'.js','.json','.html','.css','.ts','.ps1','.txt'}:continue
            cp(file,app/file.relative_to(src))
    for path in ('package.json','LICENSE','NOTICE','COMMUNITY.md'):
        cp(src/path,app/path)
    cp(src/'desktop/NOTICE.md',app/'legal/desktop.md')
    cp(src/'desktop/product.png',app/'desktop/icon.png')
    cp(src/'desktop/product.png',app/'src/console/assets/sandbox-mark.png')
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
        cargo_notices.render(root,app/'legal/wasm-workers')
    else:
        workers=cache/'linux-rust'
        for key in ['sandshim-worker','sandbox-wasm-worker']:
            project=sb/'native'/key
            fingerprint=hashlib.sha256()
            for f in sorted([project/'Cargo.toml',project/'Cargo.lock',*(project/'src').rglob('*.rs')]):
                fingerprint.update(f.relative_to(project).as_posix().encode()+b'\0'+f.read_bytes().replace(b'\r\n',b'\n'))
            target=workers/fingerprint.hexdigest()
            exe=target/'release'/key
            if not exe.exists():
                check(sys.platform=='linux','Build Linux workers natively first')
                run('cargo','build','--release','--locked','-j','2','--target-dir',target,cwd=project)
                (target/'receipt').write_text(digest(exe))
            check((target/'receipt').read_text().strip()==digest(exe),'Linux worker mismatch')
            cp(exe,app/'libexec'/key)
        cp(sb/'tools/prepare-isolated-linux.py',app/'tools/prepare-isolated-linux.py')
        cp(sb/'native/sandshim-worker/THIRD_PARTY_LICENSES.md',app/'legal/sandshim.md')
def examples(app):
    for name in ('create-native-image-layout.mjs','verify-native-activation.mjs'):
        cp(sb/'tools'/name,app/'tools'/name)
    (app/'examples').mkdir(exist_ok=True)
    run('rustc','--edition','2021','--target','wasm32-wasip2','-C','opt-level=s','-C','strip=symbols',
        '--remap-path-prefix',str(here)+'=/src',here/'hello.rs','-o',app/'examples/hello.wasm',cwd=sb/'native/sandbox-wasm-worker')
    for ext in ('json','wasm'):
        path=Path('examples/plugins/container-audit/container-audit.'+ext)
        cp(sb/path,app/path)
    for p in sorted((sb/'node_modules/yaml').rglob('*')):
        if p.is_file() and (p.suffix in {'.js','.json','.mjs'} or p.name=='LICENSE'):
            cp(p,app/p.relative_to(sb))
    check((app/'node_modules/yaml/LICENSE').is_file(),'Run npm ci first')
def windows_host(src,app,product,cache):
    nupkg=download(cache,'webview.nupkg','https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.4078.44/microsoft.web.webview2.1.0.4078.44.nupkg','dc4d1d9168df26b830398303e50210b6e1729f6ce5a7ac69d2c766852f489962')
    with zipfile.ZipFile(nupkg) as z:
        for n in ['lib/net462/Microsoft.Web.WebView2.Core.dll','lib/net462/Microsoft.Web.WebView2.WinForms.dll','runtimes/win-x64/native/WebView2Loader.dll','LICENSE.txt','NOTICE.txt']:
            out=app/Path(n).name if n.endswith('dll') else app/'legal/webview2'/n
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_bytes(z.read(n))
    host=src/'desktop/windows'
    def csc(name,kind,refs,files):
        compiler=Path(os.environ['WINDIR'])/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        run(compiler,'/nologo','/optimize+','/platform:x64','/target:'+kind,'/out:'+str(app/(name+'.exe')),
            *['/reference:'+str(r) for r in refs],*[host/(file+'.cs') for file in files])
    refs=['System.dll','System.Core.dll']
    csc(product+'.Windows','winexe',refs+['System.Drawing.dll','System.Web.Extensions.dll','System.Windows.Forms.dll',
        app/'Microsoft.Web.WebView2.Core.dll',app/'Microsoft.Web.WebView2.WinForms.dll'],
        [product+'.Windows']+(['Sandbox.WebConsole'] if product=='Sandbox' else []))
    if product=='Sandbox':
        csc('Sandbox.SecretBridge','exe',['System.dll','System.Security.dll'],['Sandbox.SecretBridge'])
    else:
        cp(host/'Stackliner.Windows.config',app/'Stackliner.Windows.config')
        csc('Stackliner.Agent','winexe',refs+['System.Security.dll'],['Stackliner.Agent'])
        csc('Stackliner.Cli','exe',refs,['Stackliner.Cli'])
def build(args):
    windows=args.target=='windows'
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
        copy_sources(src,app)
        export(icons,app/'src/console/assets/icons')
        runtime_files(app,windows,cache)
        if prod=='Sandbox':
            examples(app)
            include_workers(app,cache,windows)
            companion=app
        else:
            companion_path=app/'resources/sandbox'
            for file in sorted(companion.rglob('*')):
                if not file.is_file() or file.suffix=='.dll' or file.name=='Sandbox.Windows.exe' or 'runtime'==file.relative_to(companion).parts[0]:continue
                cp(file,companion_path/file.relative_to(companion))
        if windows:
            windows_host(src,app,prod,cache)
            for n in ('StoreLogo','Square44x44Logo','Square150x150Logo'):
                cp(src/'desktop/product.png',payload/'Assets'/(n+'.png'))
            partner=json.loads(args.identity.read_text(encoding='utf8'))[prod] if args.identity else None
            ident,version=xml(payload,prod,partner,0 if partner else 1)
            from archive import archive
            archive(app,out,prod)
            run(args.makeappx,'pack','/d',payload,'/p',out/(ident+'_'+version+'_x64.msix'))
        else:
            cp(here/'deb.py',out/'deb.py')
        files={p.relative_to(app).as_posix():digest(p) for p in sorted(app.rglob('*')) if p.is_file()}
        (out/prod/'files.json').write_text(json.dumps(files,sort_keys=True,indent=2)+'\n',encoding='utf8',newline='\n')
        print(prod,len(files),'verified inputs')
    if not windows and sys.platform=='linux':run(sys.executable,out/'deb.py',out)
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('target',choices=['windows','linux'])
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--stackliner',type=Path)
    parser.add_argument('--makeappx',default='makeappx.exe')
    parser.add_argument('--identity',type=Path)
    build(parser.parse_args())
