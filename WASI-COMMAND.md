# WASI 0.3.0 commands

Use the Sandbox CLI on Windows or Linux, including the Runtime bundled with Stackliner.
Select the command profile explicitly. The separator passes the remaining arguments to the component.

```sh
sandbox wasm version --json
sandbox wasm inspect ./sum.wasm --wasi 0.3 --json
sandbox wasm run ./sum.wasm --wasi 0.3 -- 19 23
sandbox wasm run ./sum.wasm --wasi 0.3 --json -- 19 23
```

The test command writes `sum=42` and a newline. The JSON response carries the artifact digest, invocation ID, containment report and separate base64 output streams. Pin the reviewed input with `--expected-digest sha256:<64 lowercase hexadecimal digits>`. Treat a nonzero exit, incompatible worker, failed receipt, or absent required OS control as a failed execution. Inspect the containment report on the target host before accepting untrusted workloads.

The worker loads a component exporting `wasi:cli/run@0.3.0`. A core Wasm module requires a component adapter. This path grants no HTTP, preopened host directory, host environment or caller-provided native executable. HTTP jobs and checkpoint state use their own explicit profiles. A successful CLI exit does not imply that an arbitrary component can be resumed at an instruction boundary.

Arguments are limited to 128 entries and 32 KiB in total. The programmatic `runWasiCommand` API accepts at most 1 MiB of stdin. Use the CLI flag --stdin before the argument separator to read a bounded binary stream from a pipe. The default input is empty. The default limits are 64 MiB of guest memory, 50 million fuel units, 5 seconds of execution and 64 KiB of combined output. Compilation and process start take additional time.

## Build the independent test component

Use a fresh directory and the CLI WIT dependencies from the Community source tree. Run the following commands from the repository root with Rust 1.96.1, its wasm32-wasip2 target and the matching P3 worker installed.

```sh
fixture=$(mktemp -d)
cp -R desktop/checkpoint/{wit,Cargo.toml,Cargo.lock} "$fixture/"
mkdir "$fixture/src"
cp test/p3-command-guest.rs "$fixture/src/lib.rs"
cargo build --manifest-path "$fixture/Cargo.toml" --target wasm32-wasip2 --release --locked
export SANDBOX_TEST_P3_COMMAND="$fixture/target/wasm32-wasip2/release/sandbox_p3_http_template.wasm"
node --test test/p3-command.test.js
```

The fixture uses the template's package name and CLI bindings with a different guest implementation. Set `SANDBOX_TEST_P3_HTTP` to an HTTP component to include a negative cross-profile check.
