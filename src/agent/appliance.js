// SPDX-License-Identifier: Apache-2.0
// The request cannot select a command, a disk, a device, a firmware path or a transport.
import { spawn } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { constants, accessSync, lstatSync, realpathSync, readFileSync, openSync, closeSync,
  writeFileSync, mkdtempSync, unlinkSync, rmdirSync, mkdirSync } from 'node:fs';
import { join, dirname, isAbsolute } from 'node:path';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
export class Denied extends Error {
  constructor(code) { super(code); this.code = code; }
}
export function requireThat(value, code) { if (!value) throw new Denied(code); }
const languages = { python: 1, javascript: 2, shell: 3 };
const clean = value => typeof value === 'string' && isAbsolute(value) &&
  !/[\x00-\x1f,:]/.test(value) && realpathSync(value) === value;
function owner(path, file, rootOnly = false) {
  requireThat(clean(path), 'UNSAFE_PATH');
  const st = lstatSync(path);
  requireThat((file ? st.isFile() && st.nlink === 1 : st.isDirectory()) &&
    (st.uid === 0 || (!rootOnly && st.uid === process.getuid())) && !(st.mode & 0o022), 'UNSAFE_OWNER');
  for (let p = dirname(path); p !== '/'; p = dirname(p)) {
    const parent = lstatSync(p);
    requireThat((parent.uid === 0 || (!rootOnly && parent.uid === process.getuid())) &&
      (!(parent.mode & 0o022) || (parent.uid === 0 && (parent.mode & 0o1000))), 'UNSAFE_ANCESTOR');
  }
  return st;
}
export function privateDirectory(path) {
  requireThat(process.platform === 'linux' && process.getuid() !== 0 &&
    process.getuid() === process.geteuid(), 'UNPRIVILEGED_LINUX_REQUIRED');
  requireThat(typeof path === 'string' && isAbsolute(path), 'STATE_REQUIRED');
  try { mkdirSync(path, { mode: 0o700 }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
  const st = owner(path, false);
  requireThat(st.uid === process.getuid() && !(st.mode & 0o077), 'STATE_NOT_PRIVATE');
  return path;
}
function measured(spec, max, rootOnly = false) {
  requireThat(spec && /^[a-f0-9]{64}$/.test(spec.sha256), 'APPLIANCE_PIN_REQUIRED');
  const st = owner(spec.path, true, rootOnly);
  requireThat(st.size > 0 && st.size <= max, 'APPLIANCE_SIZE');
  const fd = openSync(spec.path, constants.O_NOFOLLOW | constants.O_RDONLY);
  try {
    const bytes = readFileSync(fd);
    requireThat(digest(bytes) === spec.sha256, 'APPLIANCE_DIGEST_MISMATCH');
    return bytes;
  } finally { closeSync(fd); }
}
export function measure(approval, language) {
  requireThat(process.platform === 'linux' && process.arch === 'x64' && process.getuid() !== 0 &&
    process.getuid() === process.geteuid(), 'UNPRIVILEGED_LINUX_AMD64_REQUIRED');
  let info;
  try {
    info = JSON.parse(measured(approval, 32768).toString('utf8'));
    requireThat(info.schema === 'sandbox.agent.appliance/v1' &&
      ['qemu-kvm-x86_64','qemu-tcg-x86_64'].includes(info.backend), 'APPLIANCE_INCOMPATIBLE');
    requireThat(Object.hasOwn(languages, language) && info.interpreters.includes(language) &&
      /^[a-f0-9]{64}$/.test(info.interpreterDigests[language]), 'INTERPRETER_UNAVAILABLE');
    for (const p of info.systemLibraries || []) owner(p, false, true);
    owner(info.firmwareDirectory, false, true);
    const names = ['linuxboot_dma.bin', 'linuxboot.bin'];
    for (const [i,name] of names.entries()) {
      requireThat(info.roms[i].path === join(info.firmwareDirectory, name), 'FIRMWARE_MISMATCH');
      measured(info.roms[i], 1024 * 1024, true);
    }
    measured(info.qemu, 200 * 1024 * 1024, true);
    accessSync(info.qemu.path, constants.X_OK);
    {
      measured(info.guard, 4 * 1024 * 1024);
      requireThat(!(lstatSync(info.guard.path).mode & 0o6000),'UNSAFE_GUARD');
      accessSync(info.guard.path,constants.X_OK);
    }
    measured(info.kernel, 64 * 1024 * 1024);
    measured(info.bios, 1024 * 1024);
    const image = measured(info.image, 200 * 1024 * 1024);
    return { info, image, digest: approval.sha256 };
  } catch (e) {
    if (e instanceof Denied) throw e;
    throw new Denied('APPLIANCE_UNAVAILABLE');
  }
}

function newc(index, path, bytes) {
  const header = [index, 0o100444, 0, 0, 1, 0, bytes.length, 0, 0, 0, 0, path.length + 1, 0];
  const h = Buffer.from('070701' + header.map(n => n.toString(16).padStart(8, '0')).join('') + path + '\0');
  return Buffer.concat([h, Buffer.alloc(-h.length & 3), bytes, Buffer.alloc(-bytes.length & 3)]);
}
function overlay(nonce, values, { program, inputs }) {
  const request = Buffer.from(['agent-v1',nonce,...values].join(' ') + '\n');
  const parts = [newc(1,'request',request),newc(2,'image/input/program',program)];
  for (const { name, bytes } of inputs) {
    requireThat(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(name) && name !== 'program', 'INVALID_INPUT_NAME');
    parts.push(newc(parts.length+1,'image/input/' + name,bytes));
  }
  parts.push(newc(parts.length+1,'TRAILER!!!',Buffer.alloc(0)));
  return Buffer.concat(parts);
}
function parseReport(data, nonce, values) {
  const lines = data.toString('latin1').split(/\r?\n/).filter(s => s.startsWith('SBA1 ' + nonce + ' '));
  requireThat(lines.length === 1, 'UNVERIFIED_GUEST_RESULT');
  const [,,type,...fields] = lines[0].split(' ');
  if (type === 'ERR' && /^[A-Z_]{1,24}$/.test(fields[0])) throw new Denied('GUEST_' + fields[0]);
  const hex = fields.pop();
  requireThat(type === 'OK' && fields.length === 11 && fields.every(f => /^\d{1,16}$/.test(f) &&
    Number.isSafeInteger(Number(f))) && typeof hex === 'string' && !(hex.length%2) &&
    /^[a-f0-9]*$/.test(hex) && hex.length <= values[5]*2, 'INVALID_GUEST_RESULT');
  const [exitCode,reason,cpuMicros,peakBytes,elapsedMs,...applied] = fields.map(Number);
  requireThat(reason <= 3 && exitCode <= 255 && applied.join() === values.filter((_,i) => i!==5).join(),
    'ISOLATION_MISMATCH');
  return { exitCode, reason: ['EXIT','TIMEOUT','OUTPUT_LIMIT','OUT_OF_MEMORY'][reason],
    usage: { cpuMicros, peakBytes, elapsedMs }, output: Buffer.from(hex, 'hex') };
}
async function boot(file, args, env, cwd, timeoutMs, signal, initfd) {
  requireThat(!signal?.aborted, 'CANCELLED');
  return new Promise((resolve,reject) => {
    const child = spawn(file,args,{cwd,env,stdio:['ignore','pipe','ignore',initfd],shell:false});
    const chunks = [];
    let count = 0, error;
    const stop = code => { error ??= new Denied(code); if (child.pid) child.kill('SIGKILL'); };
    const cancel = () => stop('CANCELLED');
    const timer = setTimeout(() => stop('HYPERVISOR_TIMEOUT'),timeoutMs);
    if (signal) signal.addEventListener('abort', cancel, {once:true});
    child.stdout.on('data', bytes => {
      count += bytes.length;
      if (count > 192 * 1024) stop('TRANSPORT_LIMIT');
      else chunks.push(bytes);
    });
    child.on('error', () => stop('HYPERVISOR_UNAVAILABLE'));
    child.on('close', code => {
      clearTimeout(timer);
      signal?.removeEventListener('abort',cancel);
      if (error) reject(error);
      else if (code) reject(new Denied('HYPERVISOR_FAILED'));
      else resolve(Buffer.concat(chunks));
    });
  });
}
// Qualification mode is only for explicitly pinned local fixtures. The CLI and HTTP
// service never supply this parameter and cannot fall back to software emulation.
export async function executeVM({ state, appliance, job, signal }, qualification) {
  const {info,image} = appliance;
  const test = info.backend === 'qemu-tcg-x86_64';
  if (test) {
    requireThat(qualification && qualification.programSHA256 === digest(job.program) &&
      qualification.inputsSHA256 === digest(Buffer.concat(job.inputs.map(x=>x.bytes))), 'HARDWARE_ISOLATION_REQUIRED');
  } else {
    requireThat(info.backend === 'qemu-kvm-x86_64', 'HARDWARE_ISOLATION_REQUIRED');
    try {
      requireThat(lstatSync('/dev/kvm').isCharacterDevice(), 'KVM_UNAVAILABLE');
      accessSync('/dev/kvm', constants.R_OK | constants.W_OK);
    } catch { throw new Denied('KVM_UNAVAILABLE'); }
  }
  const p = job.policy;
  const nonce = randomBytes(16).toString('hex');
  const values = [languages[job.language], p.timeoutMs, p.memoryMiB, p.processes, p.diskMiB, p.outputBytes, p.cpuMillis];
  const archive = overlay(nonce,values,job);
  const dir = mkdtempSync(join(privateDirectory(state),'vm-'));
  const initrd = join(dir,'job.cpio');
  let fd, named = false;
  try {
    // No request bytes on a linked file, including on parent process loss.
    // The emulator receives only its own, explicitly inherited initramfs FD.
    fd = openSync(initrd, 'wx+', 0o600);
    named = true;
    unlinkSync(initrd);
    named = false;
    writeFileSync(fd,image);
    writeFileSync(fd,Buffer.alloc(-image.length & 3));
    writeFileSync(fd,archive);
    const args = ['-no-user-config','-nodefaults','-machine',test?'pc,accel=tcg,usb=off':'pc,accel=kvm,usb=off',
      '-cpu',test?'max,pmu=off':'host,pmu=off','-smp','1','-m',String(p.memoryMiB+512),'-display','none',
      '-monitor','none','-no-reboot','-nic','none','-serial','stdio','-L',info.firmwareDirectory,
      '-bios',info.bios.path,'-kernel',info.kernel.path,'-initrd','/proc/self/fd/3','-append',
      'console=ttyS0,115200 quiet loglevel=0 panic=1 rdinit=/init random.trust_cpu=on',
      '-sandbox','on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny'];
    const env = { PATH: '/usr/bin:/bin', HOME:dir, LANG:'C' };
    if (info.systemLibraries?.length) env.LD_LIBRARY_PATH = info.systemLibraries.join(':');
    if (test && info.systemLibraries?.length) {
      const dir = join(info.systemLibraries[0], 'qemu');
      owner(dir, false, true);
      owner(join(dir, 'accel-tcg-x86_64.so'), true, true);
      env.QEMU_MODULE_DIR = dir;
    }
    args.unshift(String(process.pid), info.qemu.path);
    const report = await boot(info.guard.path,args,env,dir,60000+p.timeoutMs,signal,fd);
    return parseReport(report, nonce, values);
  } finally {
    try { if(fd !== undefined) closeSync(fd); if(named) unlinkSync(initrd); rmdirSync(dir); }
    catch { throw new Denied('CLEANUP_FAILED'); }
  }
}
