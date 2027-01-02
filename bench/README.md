# Offline lab benchmarks

[한국어](README.ko.md) · [Rootless configuration](../examples/rootless-config.mjs)

Run only in an isolated, disposable Linux lab with **loopback as the sole interface**. These are opt-in developer tools. An OCI trial creates and destroys its own containers. Use a freshly staged daemon with no work or data to preserve. Keep a per-run record of machine, virtualization, distribution, runtime and security settings, image source and preloading method. A socket owner can have full administrative authority. Do not grant socket access or relax the host's protections for a benchmark.

## Native containers

Use Python 3.11+, a cgroup v2 hierarchy with CPU, memory and PIDs enforced, and a trusted OCI image whose configured process remains idle until stopped. It must run offline with no volumes, a read-only root and UID:GID 10001:10001. Validate that every daemon has the **same bytes**, manifest, config and startup arguments in its local store. For Sandbox, also pin the approved alias, manifest and account in the dedicated owner's grant. The lab owner supplies the Sandbox config digest from that reviewed layout. Docker/Podman confirm it via image inspect. Do not pass an arbitrary tag for the digest.

```sh
# Run as each daemon owner. SOCKET must be its private, absolute, canonical socket.
python3 -IB bench/engine.py --disposable --engine docker --socket "$SOCKET" --config "$CONFIG" --runs 10
python3 -IB bench/engine.py --disposable --engine podman --socket "$SOCKET" --config "$CONFIG" --runs 10
python3 -IB bench/engine.py --disposable --engine sandbox --socket "$SOCKET" --config "$CONFIG" \
  --ref "$APPROVED_ALIAS" --manifest "$MANIFEST" --project local --runs 10
```

Use full `sha256:` digests. The benchmark requires a matching socket and peer owner. The default serial trial requests 1 CPU, 256 MiB, 64 processes and no external network. `--idle 5` adjusts observation time. `--parallel 2` changes simultaneous submissions, up to 8. Plan and run on Sandbox and create and start on compatible APIs are **different boundaries**. A rootful Docker daemon and a rootless service do not provide equivalent isolation. Record those differences beside results. On failure stop testing and inspect that lab's residual state by request ID or daemon inventory before disposing of it. Do not run a global prune.

## WASI command

Install the restricted Linux 0.3 worker/broker first. Use a trusted path owned by root for the Runtime source root (containing `bin/sandbox.js`) and Node binary. Stage the pinned component in a protected directory. Run as an authorized non-root caller. The result must report enforced containment with no missing controls. Use only public, non-secret fixture arguments.

```sh
EXPECTED="sha256:$(printf 'sum=42\n' | sha256sum | cut -d' ' -f1)"
python3 -IB bench/command.py --disposable --runtime "$RUNTIME_ROOT" --node "$NODE" \
  --component "$COMPONENT" --digest "$COMPONENT_SHA256" --output-digest "$EXPECTED" \
  --arg 19 --arg 23 --runs 10
```

## Interpreting JSON

`sandbox.benchmark/v1` keeps the first observation, repeat statistics when applicable, raw rows, phases, failed count, failed fraction, wall time, and successful throughput including overhead. Each metric has its own sample count, arithmetic mean, median, nearest rank p95 and p99. Only successful observations with that metric contribute. A failed batch stops new batches. Compare attempted with requested, and do not treat missing metrics as zero. With three samples both upper percentiles equal the maximum and offer little evidence about tails. Preloaded images are not cold image loads. Filesystem caches are uncontrolled. Separate emulation and hardware, OCI and WASI, incompatible privileges and incomplete cohorts. Standalone receipt cost, network throughput, outage recovery and sustained reliability require separate experiments. No ranking is implied.
