// SPDX-License-Identifier: Apache-2.0
// Unprivileged exec wrapper. No setuid bit, capabilities, daemon or control socket.
// The only additional inherited file is an already unlinked, private initramfs.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <unistd.h>
int main(int argc,char **argv){
    if(argc<5 || !getuid() || getuid()!=geteuid() || getgid()!=getegid() ||
       argv[2][0]!='/' || strcmp(argv[3],"-no-user-config") || strcmp(argv[4],"-nodefaults")) return 120;
    char *end;
    errno=0;
    long parent=strtol(argv[1],&end,10);
    if(errno || *end || parent<1 || parent>INT_MAX) return 121;
    struct stat st;
    if(fstat(3,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=0 || st.st_uid!=getuid() ||
       (st.st_mode & 077) || st.st_size<=0 || st.st_size>2048LL*1024*1024) return 122;
    struct rlimit no_core={0,0};
    if(setrlimit(RLIMIT_CORE,&no_core) || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) ||
       prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=(pid_t)parent) return 123;
    // Refuse files with capabilities or a transition that could clear PDEATHSIG.
    if(stat(argv[2],&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||(st.st_mode&06022))return 124;
    if(getxattr(argv[2],"security.capability",NULL,0)>=0 ||
       (errno!=ENODATA && errno!=EOPNOTSUPP))return 124;
    if(close_range(4,~0U,0))return 125;
    execv(argv[2],argv+2);
    return 126;
}
