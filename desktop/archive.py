from pathlib import Path
import hashlib,zipfile,json,shutil,sys
def archive(app,out,name):
    file=out/(name+'-x64.zip')
    with zipfile.ZipFile(file,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=4) as z:
        for src in sorted(app.rglob('*')):
            if src.is_file():
                if src.is_symlink():raise ValueError(src)
                info=zipfile.ZipInfo(src.relative_to(app).as_posix(),(2025,1,1,0,0,0))
                info.external_attr=0o644<<16
                z.writestr(info,src.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=4)
    with file.open('rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    (out/(file.name+'.sha256')).write_text(sha+'  '+file.name+'\n',encoding='ascii')
    shutil.copyfile(Path(__file__).with_name('Install-Desktop.ps1'),out/'Install-Desktop.ps1')
    print(file.name,sha)
if __name__=='__main__':
    out=Path(sys.argv[1]).resolve()
    for n in ['Sandbox','Stackliner']:
        src=out/n/'payload/app'
        if src.exists():archive(src,out,n)
