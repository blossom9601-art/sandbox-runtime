"""Complete a Linux stage under an ordinary build account."""
import os, subprocess, shutil, sys, json, hashlib
from pathlib import Path
out=Path(sys.argv[1]).resolve()
for prod,title in [('Sandbox','Sandbox Runtime'),('Stackliner','Stackliner')]:
    app=out/prod/'payload/app'
    if not app.exists():continue
    name=prod.lower()+'-community-desktop'
    tree=out/prod/'debian'
    root=tree/'opt'/name
    root.mkdir(exist_ok=False,parents=True)
    for rel,sha in json.loads((out/prod/'files.json').read_text()).items():
        src=app/rel
        if not src.resolve().is_relative_to(app) or src.is_symlink() or src.is_dir() or hashlib.sha256(src.read_bytes()).hexdigest()!=sha:raise ValueError(rel)
        dst=root/rel
        dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(src,dst)
        dst.chmod(0o755 if dst.name in ('node','sandshim-worker','sandbox-wasm-worker','sandbox-wasm-p3-worker','launch.py','desktop-job') else 0o644)
    (tree/'DEBIAN').mkdir()
    (tree/'DEBIAN/control').write_text(f"""Package: {name}
Version: 1.0.0-1
Architecture: amd64
Maintainer: Sandbox Workspace Community
Depends: python3, python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1, crun, libc6 (>= 2.38), libgcc-s1
Description: {title} Community desktop
""")
    desktop=tree/'usr/share/applications'
    desktop.mkdir(parents=True)
    (desktop/(name+'.desktop')).write_text(f"""[Desktop Entry]
Name={title} Community
Exec=/usr/bin/python3 -I /opt/{name}/desktop/launch.py
Icon=/opt/{name}/desktop/icon.png
Type=Application
Categories=Development;System;
Terminal=false
""")
    # Never inherit a private build account's umask into the installed package.
    # Only the newly constructed tree is normalized. The build workspace stays private.
    tree.chmod(0o755)
    for entry in tree.rglob('*'):
        if entry.is_symlink():
            raise ValueError('Unexpected symlink in packaging tree')
        if entry.is_dir():
            entry.chmod(0o755)
    (tree/'DEBIAN/control').chmod(0o644)
    (desktop/(name+'.desktop')).chmod(0o644)
    subprocess.run(['dpkg-deb','-Zxz','-z2','--threads-max=2','--root-owner-group','--build',tree,out/(name+'_1.0.0-1_amd64.deb')],check=True,env={**os.environ,'SOURCE_DATE_EPOCH':'1735689600'})
