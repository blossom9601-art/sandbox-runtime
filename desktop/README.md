# Build the Community desktop

This tree contains the desktop host, controller or runtime and console sources. Use clean source checkouts and a new output folder. No installed product, customer certificate, private registry or signing key is an input. Version numbers of the source package, native host and unsigned local installer are independent. These instructions make installable development artifacts. They do not announce a public binary release.

## Build prerequisites

Use a short workspace path on Windows. Install Python 3.11 or newer, fonttools 4.62.1, Node.js 24 with npm and Rust 1.96.1 via rustup with the wasm32-wasip2 target. Install Visual Studio 2022 Build Tools with the C++ toolchain, MSBuild and Roslyn C# compiler and an x64 Windows SDK with MakeAppx on PATH for Windows. On Ubuntu 24.04 amd64 install build-essential, pkg-config and dpkg-dev. Use an unprivileged account and a separate, access-controlled build cache. Never reuse a cache provided by others. The first Rust build is substantial.

Clone the two repositories side by side. Use the revisions in the Stackliner desktop build instructions to build both. From the Sandbox Runtime checkout:

~~~sh
python -m pip install fonttools==4.62.1
rustup toolchain install 1.96.1 --profile minimal --target wasm32-wasip2
rustup override set 1.96.1
npm ci --ignore-scripts
npm run build:examples
~~~

## Windows

~~~powershell
python desktop/build.py windows --cache ../build-inputs --out ../windows-out --stackliner ../stackliner
~~~

Omit --stackliner for a Runtime-only build. Override --makeappx with the absolute path to MakeAppx.exe if needed. WebView2 Evergreen must be installed. The builder checks pinned Node.js and WebView2 archives and builds both Wasm workers with locked Cargo dependencies. The unsigned test MSIX files use isolated package identities. A Store package requires the confirmed Partner Center identity. Do not add trust roots or disable code integrity for testing.

The per-user installer uses the same application payload. Verify each digest against your own build record. Pass the 64-character digest to Install-Desktop.ps1. Keep the installer script beside the archives.

~~~powershell
cd ../windows-out
./Install-Desktop.ps1 -Product Sandbox -Sha256 $sandboxDigest
./Install-Desktop.ps1 -Product Stackliner -Sha256 $stacklinerDigest
~~~

Start the desktop from its versioned Start menu shortcut. Each payload is installed in a separate digest directory under LocalAppData/Programs/SandboxWorkspace/SourceBuilds. To remove it, exit that build and remove only its digest directory and matching shortcut. User data is separate. Running native Linux containers from Windows requires a configured Linux execution host. The package does not provision or replace a WSL distribution.

## Linux

~~~sh
python3 desktop/build.py linux --cache ../linux-inputs --out ../linux-out --stackliner ../stackliner
sudo apt install ../linux-out/sandbox-community-desktop_1.0.0-5_amd64.deb
sudo apt install ../linux-out/stackliner-community-desktop_1.0.0-5_amd64.deb
~~~

Use a non-root graphical session with GTK 3 and WebKitGTK 4.1. Linux inventory reads require the operator-provisioned local desktop service and its user-restricted /run/sandbox-desktop/owner.sock. The application can open and show local WASM activity independently. If the native service cannot be reached, reconnect it through the existing system administrator and use Refresh. Never make the socket world-accessible. The package does not install a privileged service. The Stackliner launcher takes an HTTPS controller origin via STACKLINER_CONSOLE_URL or prompts for one. The host must trust the server certificate. No controller endpoint, operator account or quorum peer is enrolled by the package. The controller CLI is under /opt/stackliner-community-desktop/bin. The Runtime CLI is under /opt/sandbox-community-desktop/bin. Each package has its own runtime/node/node executable. Check worker discovery with ./runtime/node/node bin/sandbox.js wasm version --json from the Runtime installation. In Stackliner, use ./runtime/node/node resources/sandbox/bin/sandbox.js wasm version --json from its installation. Both commands should find the packaged worker without environment overrides. The P3 worker is included for inspection and the opt-in experimental HTTP profile. Detection does not imply that execution is authorized. Provision the isolated runtime separately. A local GUI session must never run as root. For package removal use your package manager and preserve workload state separately.

The standalone Stackliner configuration selects its bundled Sandbox Runtime CLI, native worker and isolation tools as one unit. A separately installed Runtime is not a build prerequisite.

### Windows reproducibility checks

Use a fresh output and an isolated cache. Windows builds use Roslyn in deterministic mode and the Visual C++ linker reproducibility option. Pass --csc with the absolute path to the Visual Studio Roslyn csc.exe if vswhere cannot locate the compiler. The build verifies the files in each ZIP and unsigned MSIX against files.json before creating verification.json. It also checks the MSIX block map and scans first-party executable files for common local build paths. A successful comparison is not a digital signature. Never use an untrusted installation as a build input.

To compare your installed files, run the following from the source checkout and use the versioned installation directory printed by Install-Desktop.ps1.

~~~powershell
python desktop/verify_windows.py ../windows-out Sandbox --installed $sandboxPath
python desktop/verify_windows.py ../windows-out Stackliner --installed $stacklinerPath
python -m unittest discover -s desktop -p 'test_*.py'
~~~

Keep the exact compiler, Python, SDK and dependency versions with the package records. Compare payloads and ZIPs across builds. MakeAppx can record new archive timestamps in unsigned MSIX files.

## Partner Center packaging

Without an identity file the Windows builder emits isolated unsigned test packages only. Once the publisher has reserved both products, add --identity PATH to the Windows build command. Keep that UTF-8 JSON file outside the repository. Use top-level keys Sandbox and Stackliner. Each entry needs its matching Product key, Name, Publisher and PublisherDisplayName copied exactly from Partner Center. Set ConfirmedPartnerCenter to true only after comparing those values with the registered product. Version is optional, uses four numeric components and ends in .0 for Store submissions. Never put a private key or credentials in this file.

The builder checks every selected entry before creating outputs. It cannot confirm a Store reservation, submit a package or sign on Microsoft's behalf. The Windows and Linux application directories include target-specific Cargo dependency checksums and license documents under legal/wasm-workers, nested under resources/sandbox for Stackliner.

## Verification and limits

Use the files.json inventory under each output to verify installed application files. Run npm test in each source tree. Run the included tools/verify-native-activation.mjs only on a disposable, provisioned Linux host. It uses a temporary signing identity and local image. Never reuse a test identity in production.

The icon generator reads a pinned upstream Flaticon package. It checks each generated SVG against the registered hash. Review desktop/NOTICE.md and provider terms before distributing binaries. There is no private portrait collection, optional stickers, private device inventory, site configuration or prebuilt App Studio Wasm template pack in this source build. The included hello example is built from Rust. Rebuilding executable installers does not establish bit-for-bit equality between different compilers or OS images. Signing, real customer acceptance and disaster recovery are independent release gates.

### Isolated Linux checkpoint example

The desktop includes a source-built WASI 0.3.0 sum component and a fixed example manifest. Its first execution requires an operator-provisioned local job socket. The client refuses to start the worker outside that socket. It uses a per-user journal under ~/.sandbox-ce/desktop-sum-v1. Reopening the example after a completed run reads the verified checkpoint. It does not rerun the ten additions. This example does not create a remote deployment.

An administrator can stage a separate, offline service directory using the installed tools/stage-desktop-job.py with Python 3 in isolated mode. Pass a new absolute directory under a root-controlled parent, an existing dedicated group for desktop operators, and the independently reviewed SHA-256 of native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker. The tool prepares a read-only execution root and three proposed systemd unit files for review. It does not register units, grant access, change group membership or start services. Do not use a general login group. Only trusted members should have access. The listener defaults to /run/sandbox-ce-desktop-jobs.sock. A managed session may set SANDBOX_WASI_SOCKET to another trusted root-owned Unix socket under /run. Never run the GUI as root.

The guest source and its locked build inputs are under desktop/checkpoint. Its toolchain target is wasm32-wasip2, and its component exports the WASI HTTP handler 0.3.0 defined in its WIT interfaces. The HTTP profile remains opt-in. Native workloads and remote cluster access have separate prerequisites.

### Built-in Windows checkpoint example

From the installed Sandbox app directory, run the following command. For Stackliner use the embedded resources/sandbox/bin/sandbox.js with the runtime/node/node.exe in the parent application.

~~~powershell
.\runtime\node\node.exe .\bin\sandbox.js wasm checkpoint-example --json
~~~

The desktop runs the same command. With a registered SandboxRuntime WSL2 distribution the existing route stays authoritative. An unavailable registered service cannot fall back to the Windows worker. On an unregistered Windows desktop, this command accepts only the packaged ten-step WASI 0.3.0 component. The host verifies the package inventory and requires the restricted primary token, process limits, Job Object and mitigation receipts for every new step. The local inventory detects mismatched files within an already verified package. Verify the distribution independently before installing.

Results are committed per user, per product and per component revision under %LOCALAPPDATA%\SandboxWorkspace. Repeat the command to resume. A completed sample resumes at step ten without new work. Each new Windows step compiles in a fresh restricted process. No compilation time measurement is available. This demonstration does not imply remote failover or exactly-once effects outside the local journal.

### Console assets

Both public packages use the reviewed product marks and local icons. App Studio
and the account menu also work offline without optional profile art. Run
`python -m unittest discover -s desktop -p test_console_assets.py` to verify
the public build paths. An internal build can supply `--workspace-assets DIR`
to include the licensed Workspace originals. Only pinned marks, two owner
icons and the approved set of 21 portraits are accepted. Keep that directory
and the resulting internal packages outside the public repositories and
public release assets. The public build does not require this option.
