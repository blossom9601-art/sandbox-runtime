"""Generate an offline socket/service pair. Never install units or modify groups."""
from pathlib import Path
import os, re, shutil, stat, subprocess, sys, tempfile

def require(condition, message):
    if not condition:
        raise ValueError(message)

def protected(path, directory=False):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'Canonical absolute path required')
    for check in (path, *path.parents):
        record=check.lstat()
        valid=stat.S_ISDIR(record.st_mode) if directory or check!=path else stat.S_ISREG(record.st_mode)
        require(valid and not record.st_uid and not (record.st_mode & 0o022), 'Untrusted source or parent directory')
    return path

def units(base, group, template):
    require('..' not in Path(base).parts and re.fullmatch(r'/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*',str(base)),
            'Simple absolute installation path required')
    require(re.fullmatch(r'[a-z_][a-z0-9_-]{0,30}',group) and group not in ('root','users','nogroup'),
            'Provide a dedicated operator group')
    require(template.count('@ISOLATION_ROOT@')==1 and
            'ExecStart=/env -i /worker serve-job-isolated\n' in template, 'Unrecognized worker template')
    service='sandbox-ce-desktop-jobs'
    root=str(base)+'/sandbox-wasi/root'
    return {
        service+'@.service':template.replace('@ISOLATION_ROOT@',root),
        service+'-host.service':f"""[Unit]
Description=Record current namespace identities for desktop jobs
Before={service}.socket

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {base}/refresh.py refresh-after-boot {root}
RemainAfterExit=yes
UMask=0022
NoNewPrivileges=yes
""",
        service+'.socket':f"""[Unit]
Description=Sandbox Community isolated desktop jobs
# The host snapshot runs after basic.target. Do not add the usual implicit
# Before=sockets.target edge: that target itself precedes basic.target.
DefaultDependencies=no
Requires=sysinit.target {service}-host.service
After=sysinit.target {service}-host.service
Before=shutdown.target
Conflicts=shutdown.target

[Socket]
ListenStream=/run/{service}.sock
SocketMode=0660
SocketUser=root
SocketGroup={group}
Accept=yes
RemoveOnStop=yes
MaxConnections=4
Backlog=4

[Install]
WantedBy=multi-user.target
"""}

def stage(target,group,expected):
    require(os.getuid()==0 and re.fullmatch('[a-f0-9]{64}',expected),'An administrator and the reviewed worker digest are required')
    target=Path(target)
    require(not os.path.lexists(target),'Choose a new target')
    parent=protected(target.parent,True)
    tools=protected(Path(__file__).absolute()).parent
    helper=protected(tools/'prepare-isolated-linux.py')
    worker=protected(tools.parent/'native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker')
    template=protected(tools/'desktop-job.service.in').read_text(encoding='utf8')
    files=units(target,group,template)
    with tempfile.TemporaryDirectory(dir=parent,prefix='desktop-jobs-') as tmp:
        build=Path(tmp)/'stage'
        build.mkdir(mode=0o700)
        subprocess.run(['/usr/bin/python3','-I',str(helper),str(build),str(worker),expected],
                       check=True,env={'PATH':'/usr/bin:/bin'},timeout=30)
        shutil.copyfile(helper,build/'refresh.py')
        (build/'units').mkdir()
        for name,content in files.items():
            (build/'units'/name).write_text(content,encoding='utf8',newline='\n')
        require(not os.path.lexists(target),'Destination already exists')
        build.rename(target)

if __name__=='__main__':
    if len(sys.argv)!=4:
        raise SystemExit('Expected a new absolute directory, a dedicated operator group and a reviewed P3 SHA-256')
    stage(*sys.argv[1:])
