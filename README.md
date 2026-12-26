# Sandbox Runtime Community Edition

[Project website](https://sandbox-workspace.com/Sandbox/) · [Test results](https://github.com/blossom9601-art/sandbox-runtime/actions) · [Apache-2.0](LICENSE) · [Code signing policy](CODE_SIGNING_POLICY.md) · [Privacy policy](PRIVACY.md)

Run the same admission checks before a native container starts or a WebAssembly plugin receives a lifecycle event. Inspect the resulting plan, permissions and receipts from a local CLI.

## What is included

This first source preview includes the CLI, native OCI runtime modules, Wasm worker sources, the plugin SDK and eight Rust examples. Linux container execution requires a configured Linux host and OCI runtime. The tests exercise contracts and local implementations. They do not certify a particular host.

This is an independent open source project maintained by [blossom9601-art](https://github.com/blossom9601-art). The source version here is independent of internal desktop builds. This repository does not distribute desktop installers, proprietary assets, credentials or deployment configuration.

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

## Contributions and removal

Run tests in a disposable development environment with no real credentials. Keep reports free of private endpoints, keys, receipts and customer data. Submit focused changes with a test. The maintainer reviews external contributions before merging.

The quick start uses a local checkout. To uninstall, remove that checkout and any build outputs you created. If you configured workloads separately, stop them and retain needed volumes before removing their state. Node.js and Rust are shared prerequisites.

## Code signing policy

Read the [signing requirements and responsible roles](CODE_SIGNING_POLICY.md). There is no signed binary release in this preview.

## License

First-party code is available under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and [scope](COMMUNITY.md). Dependency licenses remain in effect.
