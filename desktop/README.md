# Build the Community desktop

This tree contains the desktop host, controller or runtime and console sources. Use clean source checkouts and a new output folder. No installed product, customer certificate, private registry or signing key is an input. Version 1.0.1 uses installer revision 1. Follow [the release verification steps](../INSTALL.md) for published archives. An unsigned local build is for independent testing.

## Build prerequisites

Use a short workspace path on Windows. Install Python 3.11 or newer, fonttools 4.62.1, Node.js 24 with npm and Rust 1.96.1 via rustup with the wasm32-wasip2 target. Install Visual Studio 2022 Build Tools with the C++ toolchain, MSBuild and Roslyn C# compiler and an x64 Windows SDK with MakeAppx on PATH for Windows. On Ubuntu 24.04 amd64 install build-essential, pkg-config and dpkg-dev. Use an unprivileged account and a separate, access-controlled build cache. Never reuse a cache provided by others. The first Rust build is substantial.

Use this Runtime checkout alone for a standalone build. For an optional Community pair, see the manifest check in [BUILD.md](../BUILD.md). From the Sandbox Runtime checkout:

~~~sh
python -m pip install fonttools==4.62.1
rustup toolchain install 1.96.1 --profile minimal --target wasm32-wasip2
rustup override set 1.96.1
npm ci --ignore-scripts
npm run build:examples
~~~

## Windows

Use MakePri and MakeAppx from the same Windows SDK directory. The packager uses the compiler already selected for the desktop host to build a temporary icon converter. Only the product's own verified artwork is used. The MSIX includes a local resources.pri and 63 PNGs per product. These include 100–400% scale assets and default, light and dark target sizes. The original 256px logo is preserved. Larger tile variants are resampled, with no additional source detail. The SDK resource dump is verified before packaging. Do not ship the converter, SDK dumps or per-user identity file.

See [Windows icon sizes](https://learn.microsoft.com/en-us/windows/apps/design/style/iconography/app-icon-construction) and [MakePri](https://learn.microsoft.com/en-us/windows/uwp/app-resources/makepri-exe-command-options).

~~~powershell
python desktop/build.py windows --cache ../build-inputs --out ../windows-out
~~~

For a compatible Community pair append --stackliner ../stackliner. Override --makeappx with the absolute path to MakeAppx.exe if needed. WebView2 Evergreen must be installed. The builder checks pinned Node.js and WebView2 archives and builds both Wasm workers with locked Cargo dependencies. The unsigned test MSIX files use isolated package identities. A Store package requires the confirmed Partner Center identity. Do not add trust roots or disable code integrity for testing.

The per-user installer uses the same application payload. Verify each digest against your own build record. Pass the 64-character digest to Install-Desktop.ps1. Keep the installer script beside the archives.

~~~powershell
cd ../windows-out
./Install-Desktop.ps1 -Product Sandbox -Sha256 $sandboxDigest
# Optional paired build only
# ./Install-Desktop.ps1 -Product Stackliner -Sha256 $stacklinerDigest
~~~

Start the desktop from its versioned Start menu shortcut. Each payload is installed in a separate digest directory under LocalAppData/Programs/SandboxWorkspace/SourceBuilds. To remove it, exit that build and remove only its digest directory and matching shortcut. User data is separate. Running native Linux containers from Windows requires a configured Linux execution host. The package does not provision or replace a WSL distribution.

## Linux

~~~sh
python3 desktop/build.py linux --cache ../linux-inputs --out ../linux-out
sudo apt install ../linux-out/sandbox-community-desktop_1.0.1-1_amd64.deb
# Optional paired build only
# sudo apt install ../linux-out/stackliner-community-desktop_1.0.1-1_amd64.deb
~~~

Use a non-root graphical session with GTK 3 and WebKitGTK 4.1. On Ubuntu 24.04
launch the installed application from its menu entry. Each package includes
an AppArmor profile for its exact executable launcher. This lets WebKit use a
private user namespace while preserving the system-wide restriction. Running
the launcher indirectly through Python does not select this profile. Keep
WebKit sandboxing enabled. If local policy blocks the launcher, ask your
administrator to review the product profile and any site overrides.

Linux inventory reads require the operator-provisioned local desktop service and its user-restricted /run/sandbox-desktop/owner.sock. The application can open and show local WASM activity independently. If the native service cannot be reached, reconnect it through the existing system administrator and use Refresh. Never make the socket world-accessible. The package supplies unit templates but never enables a privileged service. The Stackliner launcher takes an HTTPS controller origin via STACKLINER_CONSOLE_URL or prompts for one. The host must trust the server certificate. No controller endpoint, operator account or quorum peer is enrolled by the package. The controller CLI is under /opt/stackliner-community-desktop/bin. The Runtime CLI is under /opt/sandbox-community-desktop/bin. Each package has its own runtime/node/node executable. Check worker discovery with ./runtime/node/node bin/sandbox.js wasm version --json from the Runtime installation. In Stackliner, use ./runtime/node/node resources/sandbox/bin/sandbox.js wasm version --json from its installation. Both commands should find the packaged worker without environment overrides. The P3 worker is included for inspection and the opt-in experimental HTTP profile. Detection does not imply that execution is authorized. Provision the isolated runtime separately. A local GUI session must never run as root. For package removal use your package manager and preserve workload state separately.

The standalone Stackliner configuration selects its bundled Sandbox Runtime CLI, native worker and isolation tools as one unit. A separately installed Runtime is not a build prerequisite.

### Windows reproducibility checks

Use a fresh output and an isolated cache. Windows builds use Roslyn in deterministic mode and the Visual C++ linker reproducibility option. Pass --csc with the absolute path to the Visual Studio Roslyn csc.exe if vswhere cannot locate the compiler. The build verifies the files in each ZIP and unsigned MSIX against files.json before creating verification.json. It also checks the MSIX block map and scans first-party executable files for common local build paths. A successful comparison is not a digital signature. Never use an untrusted installation as a build input.

To compare your installed files, run the following from the source checkout and use the versioned installation directory printed by Install-Desktop.ps1.

~~~powershell
python desktop/verify_windows.py ../windows-out Sandbox --installed $sandboxPath
# Optional paired build only
# python desktop/verify_windows.py ../windows-out Stackliner --installed $stacklinerPath
python -m unittest discover -s desktop -p 'test_*.py'
~~~

Keep the exact compiler, Python, SDK and dependency versions with the package records. Compare payloads and ZIPs across builds. MakeAppx can record new archive timestamps in unsigned MSIX files.

## Partner Center packaging

Without an identity file the Windows builder emits isolated unsigned test packages only. Once the publisher has reserved both products, add --identity PATH to the Windows build command. Keep that UTF-8 JSON file outside the repository. Use top-level keys Sandbox and Stackliner. Each entry needs its matching Product key, Name, Publisher and PublisherDisplayName copied exactly from Partner Center. Supply DisplayName as the exact reserved product title if it differs from the Community Edition title. Set ConfirmedPartnerCenter to true only after comparing those values with the registered product. Keep the Store build separate from locally signed installation tests. Version is optional, uses four numeric components and ends in .0 for Store submissions. Never put a private key or credentials in this file.

The builder checks every selected entry before creating outputs. It cannot confirm a Store reservation, submit a package or sign on Microsoft's behalf. The Windows and Linux application directories include target-specific Cargo dependency checksums and license documents under legal/wasm-workers, nested under resources/sandbox for Stackliner.

## Verification and limits

Use the files.json inventory under each output to verify installed application files. Run npm test in each source tree. Run the included tools/verify-native-activation.mjs only on a disposable, provisioned Linux host. It uses a temporary signing identity and local image. Never reuse a test identity in production.

The icon generator reads a pinned upstream Flaticon package. It checks each generated SVG against the registered hash. Review desktop/NOTICE.md and provider terms before distributing binaries. There is no private portrait collection, optional stickers, private device inventory, site configuration or prebuilt App Studio Wasm template pack in this source build. The included hello example is built from Rust. Rebuilding executable installers does not establish bit-for-bit equality between different compilers or OS images. Signing, real customer acceptance and disaster recovery are independent release gates.

### Isolated Linux checkpoint example

The desktop includes a source-built WASI 0.3.0 sum component and a fixed example manifest. Its first execution requires an operator-provisioned local job socket. The client refuses to start the worker outside that socket. It uses a per-user journal under ~/.sandbox-ce/desktop-sum-v1. Reopening the example after a completed run reads the verified checkpoint. It does not rerun the ten additions. This example does not create a remote deployment.

An administrator can stage a separate, offline service directory using the installed tools/stage-desktop-job.py with Python 3 in isolated mode. Pass a new absolute directory under a root-controlled parent, an existing dedicated group for desktop operators, and the independently reviewed SHA-256 of native/sandbox-wasm-worker/p3/bin/sandbox-wasm-p3-worker. The tool prepares a read-only execution root and three proposed systemd unit files for review. It does not register units, grant access, change group membership or start services. Do not use a general login group. Only trusted members should have access. The listener defaults to /run/sandbox-ce-desktop-jobs.sock. A managed session may set SANDBOX_WASI_SOCKET to another trusted root-owned Unix socket under /run. Never run the GUI as root.

The guest source and its locked build inputs are under desktop/checkpoint. Its toolchain target is wasm32-wasip2, and its component exports the WASI HTTP handler 0.3.0 defined in its WIT interfaces. The HTTP profile remains opt-in. Native workloads and remote cluster access have separate prerequisites.

### Local Native Container inventory on Linux

This is a separate, optional operator installation for a dedicated machine.
The desktop does not ask for root access. The package supplies the native
daemon launcher and restricted operator service. Use an existing managed
endpoint if present. Do not replace another installation's socket, policy,
state, unit files or credentials. Stop if any of the following paths already
belong to another deployment. Use only verified, root-owned packages.

* The daemon is bound to `/var/lib/sandbox-ce-native/runtime`. Only containers
  admitted to that private runtime appear here. There is no remote listener.
  Enrollment does not import existing images or launch sample workloads.
* The operator socket `/run/sandbox-desktop/owner.sock` checks Unix peer UID
  against the selected account. Each request rechecks the root-owned policy.
  Choose an existing non-root operator with a private primary group.
* The policy names one trusted operator. That account can read inventory for
  this entire runtime. Keep log access and stop disabled unless authorized.
  Stop applies to all managed containers. A policy change requires restarting
  the operator service. No arbitrary CLI or shell is forwarded.

After reviewing the two units create the policy as administrator in a new or
existing root-owned settings directory. Use mode 0600. Replace DESKTOP_USER.
Never paste credentials here.

~~~json
{"operator":"DESKTOP_USER","allowLogs":false,"allowStop":false}
~~~

~~~sh
sudo install -d -m0755 /etc/sandbox-workspace
sudoedit /etc/sandbox-workspace/native-operator.json
sudo chmod 0600 /etc/sandbox-workspace/native-operator.json
base=/opt/sandbox-community-desktop
sudo install -m0644 "$base/desktop/sandbox-ce-native.service" /etc/systemd/system/
sudo install -m0644 "$base/desktop/sandbox-ce-operator.service" /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sandbox-ce-operator.service
systemctl is-active sandbox-ce-native.service sandbox-ce-operator.service
~~~

Open the desktop and refresh the inventory. The native service uses its own
state even if a different runtime was used from your shell. Stop workloads
through the normal owner workflow before removal. Disable the operator with
`sudo systemctl disable --now sandbox-ce-operator.service` and then stop
`sandbox-ce-native.service`. Preserve its state and review both units before
an upgrade. For a standalone Stackliner package the templates in
`/opt/stackliner-community-desktop/desktop` target its own embedded Runtime.
Configure at most one provider per host. Stackliner's cluster view still uses
the selected HTTPS controller.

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

### Isolated Linux WASI 0.3 commands

The Linux CLI requires a separate local supervisor. Missing service, unsupported
kernel controls and incomplete receipts stop execution. No command runs as the
desktop user. Install on Linux with Python 3.11+, util-linux, a cgroup v2 root
delegating memory and pids, and a private service account with a nologin shell.
Use the root-owned installed package. Verify the pinned P3 worker SHA-256 against
the independently reviewed release manifest. Do not use a digest supplied by
the caller.

On Ubuntu 24.04 use the **systemd unit below**. It keeps temporary worker files
in its own bounded memory filesystem, so the host can leave /run mounted noexec.
It records the broker's mount and network namespaces immediately before
creating a separate set for the worker. It does not need to inspect PID 1
or acquire a ptrace capability. The worker enters a separate PID namespace
before unprivileged execution.

The following foreground option is for a compatible /run mount only. It
refuses execution on a noexec mount. Never change host mount settings to run
it. From a dedicated administrator terminal run the following command,
substituting the existing desktop login, separate service user and approved hash.

```sh
sudo /usr/bin/python3 -I /opt/sandbox-community-desktop/tools/wasi-command-broker.py serve DESKTOP_USER WORKER_USER P3_SHA256
```

For a standalone Stackliner installation use
`/opt/stackliner-community-desktop/resources/sandbox/tools/wasi-command-broker.py`.
Run one supervisor for one local desktop user. Only that UID can submit requests.
The service accepts component bytes and bounded arguments through a local socket,
runs one request at a time and creates a fresh read-only root and cgroup for it.
No client path is mounted. The service stays in the foreground. Stop it with
SIGTERM after commands have finished. A desktop restart does not start this
privileged process. An administrator must investigate a stale socket or cgroup
after an unclean service shutdown before restarting. This setup applies to WASI
0.3 CLI commands only. The checkpoint runner has its own provisioning procedure.


#### Start the Linux command service at boot

On Ubuntu 24.04 with systemd 255 and cgroup v2, the administrator may enable
one local service for both desktop applications. The package leaves it disabled.
Use a dedicated non-login worker account, a different desktop user and the SHA-256
of the approved P3 binary from the release inventory. Keep the JSON configuration
and its parent owned by root with no group or other write access.

~~~sh
sudo install -d -m 0755 /etc/sandbox-workspace
sudoedit /etc/sandbox-workspace/wasi-command.json
~~~

Use the following format and replace all three values before enabling the unit.

~~~json
{"operator":"DESKTOP_USER","worker":"WORKER_USER","sha256":"APPROVED_WORKER_SHA256"}
~~~

Choose the installed package that will supply this service. For a standalone
Stackliner installation, substitute `stackliner-community-desktop` for
`sandbox-community-desktop`. Both use the same local socket. Stop any previously
started foreground command broker before enabling this service.

~~~sh
sudo install -m 0644 /opt/sandbox-community-desktop/desktop/sandbox-wasi-command.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sandbox-wasi-command.service
systemctl is-active sandbox-wasi-command.service
~~~

Check the command with the configured user's CLI. The service rejects unapproved
workers and users. The process and memory limits apply to each command in a new
leaf under the service's delegated cgroup. Verify the new worker digest and
update the unit and configuration during upgrades. Stop and disable this unit
before removing the chosen package.

~~~sh
sudo systemctl disable --now sandbox-wasi-command.service
~~~
