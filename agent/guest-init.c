// SPDX-License-Identifier: Apache-2.0
// PID 1 of the throw-away Linux guest. Never a host executor.
#define _GNU_SOURCE
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/capability.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <stddef.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <grp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#if !defined(__x86_64__)
#error Only Linux amd64 is currently supported.
#endif
static char id[34];
static void done(const char *reason) __attribute__((noreturn));
static void done(const char *reason) {
    if (reason) dprintf(1,"\nSBA1 %s ERR %s %d\n",id,reason,errno);
    reboot(RB_POWER_OFF); _exit(99);
}
#define REQUIRE(v,name) do { if (!(v)) done(#name); } while(0)
static void property(const char *file,const char *data) {
    int f=open(file,O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    REQUIRE(f>=0,CGROUP_OPEN);
    REQUIRE(write(f,data,strlen(data))==(ssize_t)strlen(data),CGROUP_WRITE);
    close(f);
}
static long long statnum(const char *file,const char *field) {
    FILE *f=fopen(file,"r");
    if(!f) return -1;
    char line[200]; long long n=-1;
    while(fgets(line,sizeof line,f)){
        if(field && strncmp(line,field,strlen(field)))continue;
        if(sscanf(line+(field?strlen(field):0),"%lld",&n)==1) break;
    }
    fclose(f);return n;
}
static int64_t ticks(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))done("CLOCK");
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
#define DENY(x) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_##x,0,1),BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
static int confine(void) {
    struct sock_filter filter[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,0x40000000,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        DENY(socket),DENY(socketpair),DENY(connect),DENY(accept),DENY(accept4),DENY(bind),
        DENY(listen),DENY(ptrace),DENY(bpf),DENY(perf_event_open),DENY(userfaultfd),
        DENY(mount),DENY(umount2),DENY(fsopen),DENY(fsmount),DENY(move_mount),DENY(pivot_root),
        DENY(open_tree),DENY(setns),DENY(unshare),DENY(chroot),DENY(swapoff),DENY(swapon),
        DENY(reboot),DENY(kexec_load),DENY(kexec_file_load),DENY(init_module),DENY(delete_module),
        DENY(finit_module),DENY(keyctl),DENY(add_key),DENY(request_key),DENY(iopl),DENY(ioperm),
        DENY(process_vm_readv),DENY(process_vm_writev),DENY(io_uring_setup),DENY(io_uring_register),
        DENY(io_uring_enter),DENY(open_by_handle_at),DENY(name_to_handle_at),DENY(mknod),DENY(mknodat),
        DENY(pidfd_getfd),DENY(fanotify_init),DENY(syslog),DENY(memfd_create),DENY(seccomp),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_clone3,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,__NR_clone,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x7e020000,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program={sizeof(filter)/sizeof(filter[0]),filter};
    return prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&program,0,0);
}
static int lower(int which,unsigned long n) {
    struct rlimit value={n,n};
    return setrlimit(which,&value);
}
static void child(int code,int control,int stream,int seconds,int procs,unsigned int bytes) {
    char *const python[]={"/usr/bin/python3","-ISB","/input/program",NULL};
    char *const js[]={"/usr/bin/node","--no-addons","--disable-proto=throw","--max-old-space-size=72","/input/program",NULL};
    char *const shell[]={"/bin/sh","/input/program",NULL};
    char *const env[]={"HOME=/work","PATH=/usr/bin:/bin","LANG=C.UTF-8","TMPDIR=/work","LC_ALL=C.UTF-8",NULL};
    char *const *argv=code==1?python:code==2?js:shell;
    const char *bin=argv[0];
    int nullfd=open("/dev/null",O_RDONLY|O_CLOEXEC);
    if(setsid()<0||nullfd<0||dup2(nullfd,0)<0||dup2(stream,1)<0||dup2(stream,2)<0)_exit(120);
    close(nullfd);close(stream);
    int group=open("/cg/job/cgroup.procs",O_WRONLY|O_CLOEXEC);
    if(group<0||write(group,"0",1)!=1||close(group))_exit(121);
    if(chroot("/image")||chdir("/work")||lower(RLIMIT_CORE,0)||lower(RLIMIT_CPU,seconds)||
       lower(RLIMIT_FSIZE,bytes)||lower(RLIMIT_NOFILE,128)||lower(RLIMIT_NPROC,procs)||lower(RLIMIT_MEMLOCK,0))_exit(122);
    for(int i=0;i<=CAP_LAST_CAP;i++)if(prctl(PR_CAPBSET_DROP,i,0,0,0))_exit(123);
    umask(0077);
    if(setgroups(0,NULL)||setresgid(10001,10001,10001)||setresuid(10001,10001,10001)||
       prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||prctl(PR_SET_DUMPABLE,0,0,0,0)||confine())_exit(124);
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct caps[2]={{0}};
    if(getuid()!=10001||getgid()!=10001||geteuid()!=10001||getegid()!=10001||
       prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1||prctl(PR_GET_SECCOMP,0,0,0,0)!=2||
       syscall(SYS_capget,&h,caps)||caps[0].effective||caps[1].effective||caps[0].permitted||caps[1].permitted)_exit(125);
    if(write(control,"C",1)!=1)_exit(126);
    execve(bin,argv,env);
    ssize_t ignored=write(control,"E",1);(void)ignored;
    _exit(127);
}
int main(void) {
    if(getpid()!=1 || getuid()!=0)return 125;
    char magic[20]={0},buf[320];
    int code,ms,memory,procs,tmp,limit,cpu;
    FILE *f=fopen("/request","r");
    REQUIRE(f && fscanf(f,"%19s %32[0-9a-f] %d %d %d %d %d %d %d",magic,id,&code,&ms,&memory,&procs,&tmp,&limit,&cpu)==9,CONFIG);
    fclose(f);
    REQUIRE(!strcmp(magic,"agent-v1") && strlen(id)==32 && code>=1 && code<=3 &&
        ms>=100 && ms<=120000 && memory>=48 && memory<=1024 && procs>=1 && procs<=128 &&
        tmp>=1 && tmp<=64 && limit>=1 && limit<=65536 && cpu>=50 && cpu<=1000,BOUNDS);
    REQUIRE(!mount("proc","/proc","proc",MS_NOEXEC|MS_NOSUID|MS_NODEV,NULL),PROC);
    REQUIRE(!mount("cgroup2","/cg","cgroup2",MS_NOEXEC|MS_NOSUID|MS_NODEV,NULL),CGROUP);
    property("/cg/cgroup.subtree_control","+memory +pids +cpu");
    REQUIRE(!mkdir("/cg/job",0700),CGROUP_DIR);
    snprintf(buf,sizeof buf,"%d",procs);property("/cg/job/pids.max",buf);
    snprintf(buf,sizeof buf,"%d",memory*1048576);property("/cg/job/memory.max",buf);
    snprintf(buf,sizeof buf,"%d 100000",cpu*100);property("/cg/job/cpu.max",buf);
    property("/cg/job/memory.oom.group","1");
    REQUIRE(statnum("/cg/job/memory.max",NULL)==memory*1048576 && statnum("/cg/job/pids.max",NULL)==procs &&
       statnum("/cg/job/cpu.max",NULL)==cpu*100,CGROUP_READBACK);
    REQUIRE(!mount("/image","/image",NULL,MS_BIND,NULL),IMAGE);
    REQUIRE(!mount(NULL,"/image",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV,NULL),READ_ONLY);
    REQUIRE(!mount("proc","/image/proc","proc",MS_RDONLY|MS_NOSUID|MS_NOEXEC|MS_NODEV,"hidepid=2,subset=pid"),GUEST_PROC);
    snprintf(buf,sizeof buf,"size=%dm,nr_inodes=256,mode=0700,uid=10001,gid=10001",tmp);
    REQUIRE(!mount("tmpfs","/image/work","tmpfs",MS_NOSUID|MS_NODEV|MS_NOEXEC,buf),WORK);
    REQUIRE(!mount("tmpfs","/image/dev","tmpfs",MS_NOSUID|MS_NOEXEC,"size=64k,nr_inodes=8,mode=0755"),DEV);
    umask(0);
    REQUIRE(!mknod("/image/dev/null",S_IFCHR|0666,makedev(1,3))&&!mknod("/image/dev/urandom",S_IFCHR|0444,makedev(1,9)),DEVICE);
    REQUIRE(!mount(NULL,"/image/dev",NULL,MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NOEXEC,"size=64k"),READ_ONLY_DEV);
    int channels[2],signalpipe[2];
    REQUIRE(!pipe2(channels,O_CLOEXEC) && !pipe2(signalpipe,O_CLOEXEC),PIPE);
    int64_t begin=ticks();
    pid_t p=fork();REQUIRE(p>=0,FORK);
    if(!p){close(channels[0]);close(signalpipe[0]);child(code,signalpipe[1],channels[1],(ms+999)/1000+1,procs,tmp*1048576);_exit(127);}
    close(channels[1]);close(signalpipe[1]);
    unsigned char output[65537],result[4]={0};
    int rc=0,reason=0,total=0,alive=1;
    fcntl(channels[0],F_SETFL,O_NONBLOCK);
    struct pollfd pf={channels[0],POLLIN,0};
    while(1){
        if(ticks()-begin>ms){reason=1;break;}
        ssize_t n=read(channels[0],output+total,(size_t)(limit+1-total));
        if(n>0){total+=(int)n;if(total>limit){reason=2;total=limit;break;}}
        if(alive && waitpid(p,&rc,WNOHANG)==p)alive=0;
        if(!alive && n<=0)break;
        if(n<=0)poll(&pf,1,10);
    }
    property("/cg/job/cgroup.kill","1");
    if(alive){kill(p,SIGKILL);REQUIRE(waitpid(p,&rc,0)==p,WAIT);}
    while(waitpid(-1,NULL,0)>0){}
    long long elapsed=ticks()-begin;
    ssize_t r=read(signalpipe[0],result,sizeof(result));
    if(r!=1||result[0]!='C') {errno=WIFEXITED(rc)?WEXITSTATUS(rc):0;done("SETUP");}
    long long usage=statnum("/cg/job/cpu.stat","usage_usec ");
    long long peak=statnum("/cg/job/memory.peak",NULL);
    long long oom=statnum("/cg/job/memory.events","oom_kill ");
    REQUIRE(usage>=0 && peak>=0 && oom>=0 && statnum("/cg/job/pids.current",NULL)==0,TEARDOWN);
    if(oom>0)reason=3;
    printf("\nSBA1 %s OK %d %d %lld %lld %lld %d %d %d %d %d %d ",id,
        WIFEXITED(rc)?WEXITSTATUS(rc):128+WTERMSIG(rc),reason,usage,peak,elapsed,code,ms,memory,procs,tmp,cpu);
    for(int i=0;i<total;i++)printf("%02x",output[i]);
    printf("\n");fflush(stdout);
    done(NULL);
}
