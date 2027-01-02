"""GNU/Linux x86-64 release metadata. Never load or execute an ELF under review."""
import os
import re
import subprocess

# Reviewed system libraries on the minimum supported build target. A new
# dependency or a different ABI must have a corresponding packaging review.
LIBRARIES=frozenset(('libc.so.6','libgcc_s.so.1','libstdc++.so.6','libm.so.6',
                     'libdl.so.2','libpthread.so.0','librt.so.1','ld-linux-x86-64.so.2'))
OTHER_LIMITS={'GCC':(4,2,0),'GLIBCXX':(3,4,29),'CXXABI':(1,3,13)}
BASE=(2,34)

def check(ok,message):
    if not ok:
        raise ValueError(message)

def requirement(report):
    for pattern in (r'Class:\s+ELF64\b',r'Data:.*little endian',r'Machine:.*X86-64\b',
                    r'\[Requesting program interpreter: /lib64/ld-linux-x86-64\.so\.2\]'):
        check(re.search(pattern,report),'Unsupported Linux target or ELF interpreter')
    libs=re.findall(r'\(NEEDED\)\s+Shared library: \[([^]]+)\]',report)
    check('libc.so.6' in libs and set(libs)<=LIBRARIES and len(libs)==report.count('(NEEDED)'),
          'Unexpected ELF shared library')
    check(not re.search(r'\((?:RPATH|RUNPATH|AUDIT|DEPAUDIT|FILTER|AUXILIARY)\)',report),
          'ELF must use the system library search path')
    glibc=[]
    for tag in re.findall(r'\bName:\s+(\S+)',report):
        if tag=='GLIBC_ABI_DT_RELR':
            glibc.append((2,36))
            continue
        match=re.fullmatch(r'(GLIBC|GLIBCXX|CXXABI|GCC)_([0-9]+(?:\.[0-9]+){1,2})',tag)
        check(match,'Unknown ELF symbol version')
        kind=match[1]
        version=tuple(map(int,match[2].split('.')))
        if kind=='GLIBC':
            check(version[0]==2,'Unreviewed libc ABI')
            glibc.append(version)
        else:
            check(version<=OTHER_LIMITS[kind],'Unreviewed compiler runtime ABI')
    check(glibc,'Missing ELF version requirements')
    return max(glibc)

def inspect_elf(path):
    # ldd can use the file's own interpreter. Only inspect metadata here.
    result=subprocess.run(['readelf','-W','-h','-l','-d','-V',str(path)],
        env={**os.environ,'LC_ALL':'C'},check=True,capture_output=True,timeout=30)
    check(not result.stderr.strip(),'ELF metadata needs review')
    return requirement(result.stdout.decode('ascii','strict'))

def minimum(root,ceiling=None):
    if ceiling is not None:
        check(re.fullmatch(r'2\.[1-9][0-9]',ceiling) and tuple(map(int,ceiling.split('.')))>=BASE,
              'Invalid target glibc version')
    versions=[BASE]
    for f in sorted(root.rglob('*')):
        check(not f.is_symlink() and (f.is_file() or f.is_dir()),'Unreviewed package member')
        if not f.is_file():
            continue
        with f.open('rb') as handle:
            if handle.read(4)!=b'\x7fELF':
                continue
        version=inspect_elf(f)
        if ceiling is not None:
            check(version<=tuple(map(int,ceiling.split('.'))),
                  str(f.relative_to(root))+' exceeds target glibc '+ceiling)
        versions.append(version)
    return '.'.join(map(str,max(versions)))
