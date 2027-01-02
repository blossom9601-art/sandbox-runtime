# AI agent isolation and evidence

[한국어](AGENT.ko.md) · [Native OCI](ROOTLESS.md) · [Build](BUILD.md)

This optional Linux x86-64 backend does not send code to a model, install an engine
or modify the host. The operator selects a local VM image. No control plane, model,
external account, Internet access or product licence server is required.
The actor is the Linux owner. A caller sharing the owner account shares its trust.

## Before the first run

Use an unprivileged account with existing access to /dev/kvm. Check both read and
write access. Do not grant the desktop root access or make the device public.
Windows requires a separate qualified Linux backend. Absence of KVM is a refusal,
including on a restarted Linux VM that no longer exposes the device. No guest runs
directly on the host or through an automatic fallback to software emulation.

On an isolated builder with the reviewed source, a static C toolchain and Linux
headers, build the guest init and parent-death guard. Do not add file capabilities
or a setuid bit. Use a trusted, patched Linux kernel with built-in initramfs, devtmpfs,
serial console, sysfs, cgroup v2 CPU, pids and memory controllers, tmpfs, procfs and
seccomp filters. No kernel modules can be fetched at launch. The operator supplies
SeaBIOS and a root-owned QEMU installation with linuxboot.bin and linuxboot_dma.bin.
Verify package signatures, redistribution rights and SHA-256 values on the preparation
system first. The kit builder imports code from the local OS, including the distribution
Python standard library if chosen. Use only a trusted OS image without user packages.

```sh
cc -static -Os -s -Wall -Wextra -Werror agent/guard.c -o guard
cc -static -Os -s -Wall -Wextra -Werror agent/guest-init.c -o guest-init
umask 077
# Supply absolute paths and previously approved digests via the builder environment.
python3 -IB agent/prepare.py \
  --init "$PWD/guest-init" --init-sha256 "$INIT_SHA256" \
  --guard "$PWD/guard" --guard-sha256 "$GUARD_SHA256" \
  --kernel "$KERNEL" --kernel-sha256 "$KERNEL_SHA256" \
  --qemu "$QEMU" --qemu-sha256 "$QEMU_SHA256" \
  --bios "$BIOS" --bios-sha256 "$BIOS_SHA256" \
  --firmware "$FIRMWARE" --python --shell \
  --node "$NODE" --node-sha256 "$NODE_SHA256" --output "$HOME/agent-1"
```

The builder requires Linux and Python 3.11 or later. Retain guard, QEMU, firmware and
the listed dependencies at their recorded absolute locations. Omit interpreters you
do not need. Inspect materials.json. Pin the reviewed appliance.json SHA-256 out of
band. Install a new kit in a separate directory for upgrades. Quiesce job submissions,
switch to the approved pin and location, run the known-good test, and revert both
settings to roll back. Never replace the guest while a job is running. Appliance
preparation is a separate administrator step. Generic desktop packages do not
contain a redistributable Linux OS or imply AI execution support.

## Run without exposing the program on a command line

```sh
export SANDBOX_AGENT_STATE="$HOME/.sandbox-agent"
export SANDBOX_AGENT_PROJECT=local
export SANDBOX_AGENT_APPLIANCE="$HOME/agent-1/appliance.json"
export SANDBOX_AGENT_APPLIANCE_SHA256="$APPROVED_MANIFEST_SHA256"
sandbox policy list
sandbox policy validate < examples/agent/offline.json
sandbox ai run < examples/agent/offline.json
sandbox receipt list
sandbox receipt show "$REQUEST_ID"
sandbox receipt audit
sandbox receipt export > report.json
```

The CLI generates a UUID when absent. An API client must supply its own lower-case
UUID and retain it across ambiguous failures. Reusing an ID and identical input
returns the receipt without replaying code or output. Changed input is rejected.
Exactly one VM may run per ledger. Keep a different private 0700 directory for
each owner and project. Do not share a key, socket or ledger across trust domains.
Output is base64, bounded, untrusted and available only in the original response.
The receipt and audit records exclude source, input and output text. Protect the
ledger and the exported metadata as potentially sensitive. Back up the complete
owner-only directory after stopping the API cleanly. Do not delete evidence to
retry a request.

The default restricted profile permits Python, JavaScript or POSIX sh when built
into the image. Available profiles are enumerated by the policy command. Custom
limits only lower the ceilings. Internal API access remains blocked pending a
destination-enforcement backend. Inline inputs are canonical base64, appear under
/input and cannot select host paths. The guest starts at /work, a temporary
size-limited filesystem. The guest has no NIC, no host management socket and no
host bind mounts. Processes run as 10001:10001 with no capabilities, no new
privileges and a seccomp filter. Limits inside the VM do not cap host VMM overhead.
The output policy limits size, not the sensitivity of what a program can print.
The VM, trusted boot assets, host kernel, system libraries and local operator
remain part of the trust boundary. See [QEMU security](https://www.qemu.org/docs/master/system/security.html).

## Owner-only HTTP

`sandbox ai serve` binds only `$SANDBOX_AGENT_STATE/agent-v1.sock`. Host must be
localhost. Browser origins, cookies and upstream credentials are rejected. POST is
application/json up to 2 MiB. GET endpoints include /v1/agent/identity, /profiles,
/receipts, /receipts/{requestId}, /audit and /report under the same /v1/agent
prefix. POST /v1/agent/plan inspects permissions. POST /v1/agent/runs runs an
approved request. The service never opens a TCP listener. Do not expose the Unix
socket to a browser or mount it in a workload.

Responses use 200 for a completed success, 202 for an existing running claim, 400
for invalid requests, 403 for origin or policy denial, 404 for missing evidence,
409 for an ID conflict or busy ledger, 413 for oversized input, 422 for a completed
unsuccessful program and 503 for unavailable execution or evidence. After a broken
connection read the receipt before acting. `sandbox cleanup` reconciles a stale
owner after four minutes without replaying work. An unconfirmed cleanup is never
reported as confirmed.

## Desktop review

Open **Tools → AI execution report** and select the locally exported JSON.
Each page contains up to 50 terminal pairs. Continue with
`sandbox receipt export N` using the prior page's `through` value. Compare the
prior `head` to the next `anchor`. In-flight work remains pending. The reader
checks page integrity and receipt digests, without proving who issued the file.
This local SHA-256 chain is distinct from signed WASM evidence. Archive trusted
anchors outside the owner account when tamper resistance is required. No raw
source, logs or results need to leave the execution host.
