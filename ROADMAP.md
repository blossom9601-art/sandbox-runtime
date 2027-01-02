# Roadmap

[한국어](ROADMAP.ko.md)

Work below is a release checklist, not a delivery promise.

- Extend reproducible builds across clean Windows and Linux machines. Compare dependency inventories and independently verified artifacts for each target.
- Validate Rootless user services across supported kernels, ownership mappings, local storage types, process limits and clean rollback. Refuse profiles a node cannot enforce.
- Test WASI command and HTTP profiles independently, including offline worker preparation, timeouts and cancellation. Track unsupported cases explicitly.
- Publish reproducible OCI and plugin benchmarks with hardware, image digest, cache conditions, setup cost, sample sizes and percentile latency. No cross-engine performance claim is assumed.
- Expand rollback and retained-state tests. Keep optional management clients separate from local lifecycle, execution and recovery.
