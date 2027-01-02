# Runtime architecture and capability matrix

[한국어](ARCHITECTURE.ko.md) · [Build](BUILD.md) · [Standalone Linux](ROOTLESS.md)

The CLI, desktop and library use local plans. Native containers and Wasm have distinct workers and security boundaries. A node may implement only part of a contract. Ask `new NativeRuntimeApi({implementation}).describe()` from src/native/api.js for the actual operations before invoking a method. [Example](examples/describe-runtime.mjs) deliberately supplies no backend, so its implemented list is empty. A descriptor cannot establish that a host is healthy.

| Stage | Implementation | Limits to check |
| --- | --- | --- |
| Intent and admission | src/workload-intent.js, src/native/workload-admission.js | A legacy path must reject an explicit profile it cannot enforce. |
| Images and container lifecycle | src/native/image-store.js, snapshot-manager.js, oci-spec-compiler.js, shim/sandshim-supervisor.js | Import, verify, prepare, create, start, inspect, stop and delete depend on the Linux worker. Review writer identity and volumes before removal. |
| Linux isolation | src/native/rootless-node.js, rootless-profile.js, batch-profile.js | A separate delegated user service is optional. Nonzero process UID alone does not establish Rootless operation. Check mappings, cgroups, namespaces, seccomp and capabilities. |
| Network and storage | linux-network-namespace.js, managed-data-mount.js, native snapshot service | Networking, storage and devices are backend specific. The user-service profile is network-denied, read-only and single-replica. No attached data volumes in that profile. |
| Exec, terminal, logs and state | src/native/api.js and shim, recovery journal | A one-shot command is separate from terminal I/O. Confirm open/read/write/resize/close as a set. The optional user-service socket offers no shell. |
| Wasm and plugins | src/wasm, src/extensions, native/sandbox-wasm-worker | Component profiles and containment are checked separately. A working command is no proof of HTTP support. Missing prerequisites must cause a refusal. |
| Operations | desktop, bin and tools | Use the correct OS launcher and keep state separate from payloads. Recovery records are local. Cluster orchestration is not required. |

## Comparing workflows

The following examples express comparable tasks. They are not benchmark results or a promise of CLI, image, network or storage parity. Upstream behavior depends on the version and host. See [Docker CLI](https://docs.docker.com/reference/cli/docker/) and [Podman CLI](https://docs.podman.io/en/latest/markdown/podman.1.html).

| Task | Sandbox Runtime | Docker Engine | Podman |
| --- | --- | --- | --- |
| Check supported commands | `node bin/sandbox.js commands --json` | `docker --help` | `podman --help` |
| Linux rootless path | [User service preflight](ROOTLESS.md), explicit subordinate IDs and cgroup delegation | [Rootless daemon](https://docs.docker.com/engine/security/rootless/) | [Rootless operation](https://docs.podman.io/en/latest/markdown/podman.1.html#rootless-mode) |
| Inspect an image | native v1 inspectImage | `docker image inspect IMAGE` | `podman image inspect IMAGE` |
| Run a container | Reviewed plan, then `sandbox-rootless run` or native createContainer and startContainer | `docker run --rm IMAGE` | `podman run --rm IMAGE` |
| One-shot command | native v1 exec when reported | `docker exec NAME COMMAND` | `podman exec NAME COMMAND` |
| Wasm | Locked workers for specific command, HTTP and plugin contracts | Check the configured runtime | Check the configured runtime |

Use a local approved image digest in each environment. Do not run arbitrary images in order to compare features. This document makes no performance, high availability, GPU or application compatibility claim.
