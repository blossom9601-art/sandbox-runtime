# Sandbox Runtime Community Edition

[Project website](https://sandbox-workspace.com/Sandbox/) · [Test results](https://github.com/blossom9601-art/sandbox-runtime/actions) · [Apache-2.0](LICENSE) · [Code signing policy](CODE_SIGNING_POLICY.md) · [Privacy policy](PRIVACY.md)

Run the same admission checks before a native container starts or a WebAssembly plugin receives a lifecycle event. Inspect the resulting plan, permissions and receipts from a local CLI.

Sandbox Runtime is an open-source project. The first-party Community Edition source is licensed under Apache-2.0.

## Downloads and current source

[한국어](README.ko.md) · [Download 1.0.1](https://sandbox-workspace.com/Sandbox/download/) · [GitHub release](https://github.com/blossom9601-art/sandbox-runtime/releases/tag/v1.0.1) · [Install](INSTALL.md) · [Build](BUILD.md) · [Changes](CHANGELOG.md)

Use the Windows x64 ZIP or the Ubuntu 24.04 amd64 DEB. Verify the owner's signed checksums before installing. Match all files to one release and use a separate directory for each product.

Individuals and companies can use, modify, redistribute and commercialize the first-party code under the [Apache License 2.0](LICENSE). No Stackliner checkout, account, license server, SaaS or enterprise plugin is needed for standalone execution. The npm private flag prevents accidental registry publication. It does not change the source license.

[Architecture and capability matrix](ARCHITECTURE.md) · [Rootless Linux](ROOTLESS.md) · [WASI command isolation](WASI-COMMAND.md) · [API example](examples/describe-runtime.mjs) · [Credits](THIRD_PARTY_NOTICES.md)

## What is included

Build the Windows and Linux desktop, native OCI runtime, Wasm workers and CLI from this checkout. See the [desktop build instructions](desktop/README.md).

First-party sources are available under Apache-2.0. This repository does not include operational data, signing keys or customer configuration.

## Try it locally

Install Node.js 24 and Rust 1.96.1 with rustup. Build the examples from the included Rust sources before testing.

~~~sh
npm ci --ignore-scripts
rustup target add wasm32-wasip2
npm run build:examples
node bin/sandbox.js commands --json
node bin/sandbox.js plugin examples
~~~

On Windows the plugin tests also require a locally built isolation worker and the MSVC build tools. In PowerShell, from this checkout, run

~~~powershell
Push-Location native/sandbox-wasm-worker
cargo build --locked
Pop-Location
$env:SANDBOX_WASM_WORKER = (Resolve-Path 'native/sandbox-wasm-worker/target/debug/sandbox-wasm-worker.exe').Path
npm test
~~~

On Linux, run `npm test` after building the examples. To build the standalone worker, run `cargo build --locked` inside `native/sandbox-wasm-worker`. The separate `p3` worker has its own Cargo manifest. Support depends on worker and artifact profile. The tests include rejection of experimental profiles by the stable worker.

| Explore | Source | Tests |
| --- | --- | --- |
| Container state and recovery | [Native modules](src/native) | [Journal](test/native-recovery-journal.test.js) |
| Wasm admission | [Contracts](src/wasm/contracts.js) | [Artifact validation](test/wasm-contract.test.js) |
| Plugin lifecycle | [SDK](src/extensions/sdk.js) · [Examples](examples/plugins) | [Activation](test/plugin-activation.test.js) |

[Contribute](CONTRIBUTING.md) · [Conduct](CODE_OF_CONDUCT.md) · [Security reports](SECURITY.md) · [Trademark policy](TRADEMARK.md) · [Roadmap](ROADMAP.md)

## Contributions and removal

Run tests in a disposable development environment with no real credentials. Keep reports free of private endpoints, keys, receipts and customer data. Submit focused changes with a test. The maintainer reviews external contributions before merging.

The quick start uses a local checkout. To uninstall, remove that checkout and any build outputs you created. If you configured workloads separately, stop them and retain needed volumes before removing their state. Node.js and Rust are shared prerequisites.

## Code signing policy

Read the [signing requirements and responsible roles](CODE_SIGNING_POLICY.md). There is no signed binary release in this source tree.

## License

First-party code is available under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and [scope](COMMUNITY.md). Dependency licenses remain in effect.

## Optional AI execution

[Run an offline agent and inspect its evidence](AGENT.md). An unprivileged Linux
owner with a pinned, qualified KVM appliance is required. Without it the execution
request is denied. Normal CLI, OCI and WASM paths have no agent dependency.

[Local SDKs and HTTP contract](sdk/README.md) · [OCI and WASI lab benchmarks](bench/README.md) · [Offline CLI packages](OFFLINE.md)

Desktop interface icons by [Flaticon Uicons](https://www.flaticon.com/uicons), Freepik Company.
