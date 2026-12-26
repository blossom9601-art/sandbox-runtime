"""Inventory the target-specific locked Cargo normal/build graph. Read only verified archives."""
import hashlib, json, os, re, subprocess, sys, tarfile, tomllib
from pathlib import Path

TARGETS = {
    'windows': ('x86_64-pc-windows-msvc', 'Windows x64'),
    'linux': ('x86_64-unknown-linux-gnu', 'Linux amd64'),
}

def inventory(worker_src, platform='windows'):
    target_triple, _ = TARGETS[platform]
    workers = [('p2', worker_src), ('p3', worker_src/'p3')]
    if platform == 'linux':
        workers.append(('sandshim', worker_src.parent/'sandshim-worker'))
    workers.append(('checkpoint', worker_src.parents[1]/'desktop/checkpoint'))
    result={}
    for target,folder in workers:
        triple='wasm32-wasip2' if target=='checkpoint' else target_triple
        lock=tomllib.loads((folder/'Cargo.lock').read_text(encoding='utf-8'))
        pinned={(r['name'],r['version']):r['checksum'] for r in lock['package'] if r.get('source')=='registry+https://github.com/rust-lang/crates.io-index'}
        tree=subprocess.check_output(['cargo','tree','--locked','--offline','--target',triple,'--edges','normal,build','--prefix','none','--format','{p}|{l}'],cwd=folder,encoding='utf8',timeout=90)
        for line in tree.splitlines()[1:]:
            parsed=re.fullmatch(r'([a-zA-Z0-9_-]+) v([0-9A-Za-z\.\-+]+)(?: \(proc-macro\))?\|(.+?)(?: \(\*\))?',line)
            if not parsed:raise RuntimeError('unrecognized Cargo source or local path')
            name,version,license_id=parsed.groups()
            sha=pinned[name,version]
            row=result.setdefault((name,version),dict(name=name,version=version,license=license_id,checksum=sha,workers=[],notices={}))
            if row['checksum']!=sha or row['license']!=license_id:raise ValueError('divergent lockfiles')
            if target not in row['workers']:row['workers'].append(target)
    return [result[k] for k in sorted(result)]
def archive_notices(rows):
    cache=Path(os.environ.get('CARGO_HOME',Path.home()/'.cargo'))/'registry/cache'
    texts={}
    for row in rows:
        prefix=row['name']+'-'+row['version']
        paths=[p for p in cache.glob('index.crates.io-*/'+prefix+'.crate') if not p.is_symlink() and p.is_file()]
        path=next((f for f in paths if hashlib.sha256(f.read_bytes()).hexdigest()==row['checksum']),None)
        if not path: raise ValueError('locked dependency unavailable '+prefix)
        with tarfile.open(path,'r:gz') as crate:
            if row['license']=='Apache-2.0 WITH LLVM-exception':
                info=json.loads(crate.extractfile(prefix+'/.cargo_vcs_info.json').read())
                pkg=tomllib.loads(crate.extractfile(prefix+'/Cargo.toml').read().decode('utf8'))['package']
                url=pkg.get('repository','').removesuffix('.git')
                known={'cranelift-assembler-x64':'cranelift/assembler-x64','cranelift-assembler-x64-meta':'cranelift/assembler-x64/meta','wasmtime-internal-core':'crates/core'}
                matched=re.fullmatch(r'https://github\.com/bytecodealliance/wasmtime(?:/.*)?',url) or (not url and row['name'] in known and known[row['name']]==info['path_in_vcs'])
                if matched and not info['git'].get('dirty'):
                    row['wasmtimeRevision']=info['git']['sha1']
            for doc in crate:
                if not doc.isfile() or not doc.name.startswith(prefix+'/'):continue
                rel=doc.name[len(prefix)+1:]
                if not re.fullmatch(r'(?:licenses/)?(?:licen[cs]e|notice|copying|copyright|unlicense)(?:[._-][a-z0-9_+.-]+)?',rel,re.I):continue
                if doc.size>512*1024: raise ValueError('oversize notice '+prefix)
                body=crate.extractfile(doc).read()
                text=body.decode('utf-8-sig')
                if '\x00' in text:raise ValueError('binary notice '+prefix)
                content=hashlib.sha256(body).hexdigest()
                row['notices'][rel]=content
                texts[content]=body
    same_revision={r['wasmtimeRevision']:r for r in rows if r['name'] in ('cranelift-codegen-shared','wasmtime') and 'wasmtimeRevision' in r}
    for row in rows:
        if row['notices']:continue
        origin=same_revision.get(row.get('wasmtimeRevision'))
        if not origin or origin['license']!=row['license']: continue
        code=origin['notices']['LICENSE']
        if b'LLVM' not in texts[code] or b'Apache License' not in texts[code]:continue
        row['notices']['LICENSE']=code
        row['licenseSource']=origin['name']+' '+origin['version']+' at identical upstream revision'
    return texts

def render(root,dest,platform='windows'):
    rows=inventory(root,platform)
    expected={'p2','p3','sandshim','checkpoint'} if platform=='linux' else {'p2','p3','checkpoint'}
    if {key for row in rows for key in row['workers']} != expected:
        raise ValueError('incomplete Cargo worker inventory')
    docs=archive_notices(rows)
    missing=[r['name'] for r in rows if not r['notices']]
    if missing:raise ValueError('unresolved notices: '+str(sorted(set(missing))))
    dest.mkdir(parents=True,exist_ok=True)
    (dest/'dependencies.json').write_text(json.dumps(rows,sort_keys=True,indent=2)+'\n',encoding='utf-8',newline='\n')
    lines=['Community Edition | '+TARGETS[platform][1]+(' native and Wasm workers' if platform=='linux' else ' Wasm workers'),'Includes normal and build dependencies. A listed crate may only be used at build time.','Each source archive is identified by its Cargo.lock checksum in dependencies.json. License documents appear once per unique file below.','']
    for row in rows:
        lines.append(row['name']+' '+row['version']+' | '+row['license']+' | '+', '.join(row['workers']))
        if 'licenseSource' in row:lines.append('  License text from '+row['licenseSource'])
        for name,code in sorted(row['notices'].items()):lines.append('  '+name+'  '+code)
    with (dest/'THIRD_PARTY_NOTICES.txt').open('wb') as f:
        f.write(('\n'.join(lines)+'\n').encode('utf8'))
        for code,body in sorted(docs.items()):
            f.write(('\n\n--- '+code+' ---\n\n').encode('ascii'))
            f.write(body)
    return {platform+'Packages':len(rows),'sharedUpstreamTexts':sum('licenseSource' in r for r in rows),'uniqueDocuments':len(docs),'unresolved':len(missing)}
if __name__=='__main__':
    print(json.dumps(render(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3] if len(sys.argv)>3 else 'windows')))
