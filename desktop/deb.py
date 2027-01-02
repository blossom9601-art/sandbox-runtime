"""Complete a Linux stage under an ordinary build account."""
import os, subprocess, shutil, sys, json, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from linux_abi import minimum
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
    glibc=minimum(root,os.environ.get('SANDBOX_TARGET_GLIBC'))
    (tree/'DEBIAN').mkdir()
    (tree/'DEBIAN/control').write_text(f"""Package: {name}
Version: 1.0.1-1
Architecture: amd64
Maintainer: Sandbox Workspace Community
Depends: python3, python3-gi, gir1.2-gtk-3.0, gir1.2-webkit2-4.1, crun, libc6 (>= {glibc}), libgcc-s1, libstdc++6
Description: {title} Community desktop
""")
    desktop=tree/'usr/share/applications'
    desktop.mkdir(parents=True)
    (desktop/(name+'.desktop')).write_text(f"""[Desktop Entry]
Name={title} Community
Exec=/opt/{name}/desktop/launch.py
Icon=/opt/{name}/desktop/icon.png
Type=Application
Categories=Development;System;
Terminal=false
""")
    # Ubuntu 24.04 confines unprivileged user namespaces by default. Attach
    # the WebKit allowance to the package-owned shebang entry point only.
    # Never apply it to python3, the Node runtime or bubblewrap system-wide.
    policy=tree/'etc/apparmor.d'/name
    policy.parent.mkdir(parents=True)
    policy.write_text(f"""abi <abi/4.0>,
include <tunables/global>
profile {name} /opt/{name}/desktop/launch.py flags=(unconfined) {{
  userns,
  include if exists <local/{name}>
}}
""", encoding='ascii')
    policy.chmod(0o644)
    config=tree/'DEBIAN/conffiles'
    config.write_text('/etc/apparmor.d/'+name+'\n',encoding='ascii')
    config.chmod(0o644)
    for event,action,op in [('postinst','configure','-r'),('prerm','remove','-R')]:
        script=tree/'DEBIAN'/event
        script.write_text(f"""#!/bin/sh
set -eu
profile=/etc/apparmor.d/{name}
disabled=/etc/apparmor.d/disable/{name}
if [ "$1" = {action} ] && [ -f "$profile" ] && [ ! -L "$profile" ] &&
   [ ! -e "$disabled" ] && [ ! -L "$disabled" ] &&
   [ -x /usr/sbin/apparmor_parser ] && [ -x /usr/bin/aa-enabled ] &&
   /usr/bin/aa-enabled -q; then
    if [ "{op}" = "-r" ]; then
        /usr/sbin/apparmor_parser -r -T "$profile"
    elif grep -q '^{name} (' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
        /usr/sbin/apparmor_parser -R "$profile"
    fi
fi
""",encoding='ascii')
        script.chmod(0o755)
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
    subprocess.run(['dpkg-deb','-Zxz','-z2','--threads-max=2','--root-owner-group','--build',tree,out/(name+'_1.0.1-1_amd64.deb')],check=True,env={**os.environ,'SOURCE_DATE_EPOCH':'1735689600'})
