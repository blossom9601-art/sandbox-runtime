// Invoked via the user service. No command string, shell or privileges.
import { writeFileSync, realpathSync } from 'node:fs';
const [scope,tool,...args] = process.argv.slice(2);
if (!process.getuid() || !scope.startsWith('/sys/fs/cgroup/') ||
    realpathSync(scope)!==scope || !/\/swa-[a-f0-9]{20}\/main$/.test(scope) ||
    tool!=='/usr/bin/crun' ||
    realpathSync(tool)!==tool || typeof process.execve!=='function') process.exit(78);
writeFileSync(scope+'/cgroup.procs',String(process.pid));
process.execve(tool,[tool,...args],{PATH:'/usr/sbin:/usr/bin:/bin',LANG:'C.UTF-8',HOME:process.env.HOME ?? "/",
  XDG_RUNTIME_DIR:process.env.XDG_RUNTIME_DIR ?? ("/run/user/"+process.getuid())});
