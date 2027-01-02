# Build Sandbox Runtime from source

[한국어](BUILD.ko.md) · [Desktop tools and services](desktop/README.md) · [Installation](INSTALL.md)

Start in a clean, independently reviewed source directory. This document describes the tree containing RELEASE_INPUTS.json. An older tag uses its own build guide. No other product checkout, activation API or commercial module is required. Keep local output, dependency caches, identities and signing materials outside the tree.

## CLI and source archive

Use x64 Node.js 24 with npm, Python ≥3.11, Rust 1.96.1 with rustup and a C/C++ toolchain. The desktop pins Node.js 24.18.0. Use `python` for `python3` on Windows when appropriate. Use an ordinary account.

~~~sh
python3 -B tools/release_inputs.py
npm ci --ignore-scripts --no-fund --no-audit
rustup toolchain install 1.96.1 --profile minimal --target wasm32-wasip2
rustup override set 1.96.1
npm run build:examples
node bin/sandbox.js commands --json
node examples/describe-runtime.mjs
python3 -B tools/release_inputs.py --desktop-deps
python3 -B tools/release_inputs.py --archive ../runtime-source.tar.gz
python3 -B -m unittest discover -s tools -p 'test_release*.py'
~~~

Run `npm test` after configuring workers as described in [README](README.md). The Linux-specific tests need a Linux account. To enable the optional command suite, point SANDBOX_TEST_P3_COMMAND at a compiled test/p3-command-guest.rs component and SANDBOX_WASM_P3_WORKER at the corresponding release worker. Skips are not hardware results.

## Desktop

Read the [platform prerequisites](desktop/README.md#build-prerequisites). Use a fresh output directory for each build. Install FontTools in an isolated build environment. For Ubuntu 24.04 amd64 run

~~~sh
python3 -m venv ../desktop-venv
. ../desktop-venv/bin/activate
python -m pip install fonttools==4.62.1
python -B desktop/build.py linux --cache ../linux-inputs --out ../linux-out
~~~

On Windows x64 use a short, writable workspace path, MSVC, Roslyn and Windows SDK MakeAppx with MakePri in the same SDK directory. The packager uses the bundled product logo, verifies scaled, transparent PNGs and checks the asset index against the identity. In PowerShell

~~~powershell
python -m venv ..\desktop-venv
..\desktop-venv\Scripts\python.exe -m pip install fonttools==4.62.1
..\desktop-venv\Scripts\python.exe -B desktop/build.py windows --cache ../win-inputs --out ../windows-out
~~~

Only a matched Community build needs an additional `--stackliner ../stackliner`. That checkout must verify independently and must pin the SHA-256 of the Runtime RELEASE_INPUTS.json in desktop/runtime-source.sha256. The Git commit ID and the SHA-256 of the input manifest identify different objects. Verify both independently.

### Verify the Linux target

The builder needs GNU `readelf` from binutils. For a specific deployment floor, set `SANDBOX_TARGET_GLIBC=2.34` in the build environment before running the Linux build and the [offline packager](OFFLINE.md). The inspected payload determines the actual minimum, with a supported lower bound of 2.34. Packaging fails if an ELF requires a newer version than requested, a library is unrecognized or a non-system search path is present. Changing the metadata cannot fix an incompatible executable.

Use a dedicated builder for the target distribution or a matching, audited sysroot. For a separate native shim linker, set `SANDBOX_SHIM_LINKER` to its canonical absolute executable path and `SANDBOX_SHIM_LINKER_SHA256` to its independently approved lowercase digest. These optional variables only affect the native Rust worker. A linker wrapper must bind its compiler, startup objects, dynamic loader, libraries and linker scripts to verified versions. Use a different build cache for each toolchain and sysroot. No sysroot is installed with the application. Check both the Node and Wasm workers as well, then install and test on the target OS. The ELF check alone cannot establish kernel, GUI, cgroup or namespace support.

## Offline and reproducibility

1. On a trusted staging machine with the same OS and architecture, preinstall compilers and the Rust target. Populate a dedicated local npm cache with `npm ci --cache ../npm-cache --ignore-scripts --no-fund --no-audit`. Prepare an offline FontTools wheel and repeat the desktop build once to populate its cache, including Cargo registry metadata, archives and locked worker receipts. Include matching host packages such as WebView2 or GTK separately subject to their terms.
2. Record checksums of the archive, toolchains and dependency bundle and verify them through a trusted channel before transfer. Never include home directories, credential files or a general package cache. Use the verified source archive, the project-specific cache and preinstalled toolchains only. Do not copy credentials from Cargo or npm configuration.
3. With outbound access disabled, verify inputs, run `npm ci --offline --cache ../npm-cache --ignore-scripts --no-fund --no-audit`, rebuild examples and repeat the OS command with `--offline` and a fresh output. Cargo offline mode and archive verification fail on missing inputs. Use `pip install --no-index --find-links ../wheels fonttools==4.62.1` if the wheel is needed.
4. Check the product files.json and source-inputs.json in your output. Only the explicitly verified sources, the selected npm payload and one verified example are copied into the temporary build tree. The source archive excludes generated and npm inputs. Store identities, application packages and signing are separate steps. Use the published signature checks only on a signed binary distribution.

## Maintaining the inventory

Edit a reviewed source file, review its diff and record that exact file's SHA-256 in the files map using LF bytes. For a new path review ownership, permissions, tests and release scope before adding it explicitly. Update dependency or generated-input digests only from a reviewed lockfile or reproducible rebuild. A change to the inventory requires a new review of its digest and the optional pair pin. There is no automatic directory enrollment. The manifest alone is not a signature or an audit of code semantics. Local modifications and a regenerated manifest can never authenticate an official build.
