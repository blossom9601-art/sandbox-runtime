// Modified 2027-01-01 for the reviewed Community source build.
// Optional Linux profile for small, offline command-line jobs. Unknown calls fail with EPERM.
export function batchSeccomp() {
  return {
    defaultAction: "SCMP_ACT_ERRNO",
    syscalls: [{
      action: "SCMP_ACT_ALLOW",
      names: [
        "read write close fstat newfstatat lseek mmap mprotect munmap brk rt_sigaction rt_sigprocmask rt_sigreturn ioctl pread64 access",
        "clock_gettime clock_nanosleep nanosleep getpid geteuid getgid getuid getegid getppid uname arch_prctl set_tid_address set_robust_list",
        "prlimit64 getrandom exit_group exit execve futex readlink readlinkat openat dup dup2 dup3 fcntl getcwd rseq gettid sigaltstack madvise",
        "wait4 vfork fork pipe pipe2 setpgid getpgrp statx stat lstat getgroups getpgid restart_syscall getdents64 getdents",
        "rt_sigsuspend rt_sigpending open writev readv poll ppoll select pselect6 gettimeofday fadvise64"
      ].join(" ").split(" "),
    }, {
      action: "SCMP_ACT_ALLOW", names: ["clone"],
      args: [{ index: 0, value: 0x7e020000, valueTwo: 0, op: "SCMP_CMP_MASKED_EQ" }],
    }],
  };
}

// Allow file mutation on the private root. Keep the default deny policy.
export function containerSeccomp() {
  const profile = batchSeccomp();
  profile.syscalls[0].names.push(...[
    "fsync fdatasync ftruncate truncate fallocate pwrite64 pwritev flock",
    "rename renameat renameat2 unlink unlinkat mkdir mkdirat rmdir chdir fchdir",
    "chmod fchmod fchmodat umask utimensat link linkat symlink symlinkat",
    "faccessat faccessat2 statfs fstatfs copy_file_range sendfile msync"
  ].join(" ").split(" "));
  return profile;
}

// A reaping PID 1 needs to wait for SIGCHLD. Do not permit changing the
// subreaper flag or sending arbitrary signals to other sessions.
export function interactiveSeccomp() {
  const profile = containerSeccomp();
  profile.syscalls[0].names.push("rt_sigtimedwait");
  profile.syscalls.push({
    action: "SCMP_ACT_ALLOW", names: ["prctl"],
    args: [{ index: 0, op: "SCMP_CMP_EQ", value: 37 }], // PR_GET_CHILD_SUBREAPER
  });
  return profile;
}

// Receive requests only on the runtime's pre-bound AF_UNIX stream. No socket,
// socketpair, connect, bind, io_uring, namespace creation or broad prctl grant.
export function activatedServiceSeccomp() {
  const profile = interactiveSeccomp();
  profile.syscalls[0].names.push(...[
    "epoll_create1 epoll_pwait epoll_wait epoll_ctl eventfd2",
    "sched_getaffinity sched_getscheduler sched_getparam sched_yield",
    "getpeername getsockname getsockopt accept4 listen shutdown recvfrom sendto"
  ].join(" ").split(" "));
  // clone3's structure cannot be filtered by classic BPF. Signal that it
  // is absent so libc uses clone, still guarded by the namespace mask.
  profile.syscalls.push({ action: "SCMP_ACT_ERRNO", names: ["clone3"], errnoRet: 38 });
  for (const value of [15,16]) { // PR_SET_NAME, PR_GET_NAME
    profile.syscalls.push({ action: "SCMP_ACT_ALLOW", names: ["prctl"],
      args: [{ index: 0, op: "SCMP_CMP_EQ", value }] });
  }
  return profile;
}
