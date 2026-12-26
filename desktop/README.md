# Build the Community desktop

This tree contains the desktop host, controller or runtime and console sources. Use clean source checkouts and a new output folder. No installed product, customer certificate, private registry or signing key is an input. Version numbers of the source package, native host and unsigned local installer are independent. These instructions make installable development artifacts. They do not announce a public binary release.

## Build prerequisites

Use a short workspace path on Windows. Install Python 3.11 or newer, fonttools 4.62.1, Node.js 24 with npm and Rust 1.96.1 via rustup with the wasm32-wasip2 target. Install Visual Studio C++ build tools and an x64 Windows SDK with MakeAppx on PATH for Windows. On Ubuntu 24.04 amd64 install build-essential, pkg-config and dpkg-dev. Use an unprivileged account and a separate, access-controlled build cache. Never reuse a cache provided by others. The first Rust build is substantial.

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
sudo apt install ../linux-out/sandbox-community-desktop_1.0.0-1_amd64.deb
sudo apt install ../linux-out/stackliner-community-desktop_1.0.0-1_amd64.deb
~~~

Use a non-root graphical session with GTK 3 and WebKitGTK 4.1. The Stackliner launcher takes an HTTPS controller origin via STACKLINER_CONSOLE_URL or prompts for one. The host must trust the server certificate. No controller endpoint, operator account or quorum peer is enrolled by the package. The controller CLI is under /opt/stackliner-community-desktop/bin. The Runtime CLI is under /opt/sandbox-community-desktop/bin. Each package has its own runtime/node/node executable. Provision the isolated runtime separately. A local GUI session must never run as root. For package removal use your package manager and preserve workload state separately.

## Verification and limits

Use the files.json inventory under each output to verify installed application files. Run npm test in each source tree. Run the included tools/verify-native-activation.mjs only on a disposable, provisioned Linux host. It uses a temporary signing identity and local image. Never reuse a test identity in production.

The icon generator reads a pinned upstream Flaticon package. It checks each generated SVG against the registered hash. Review desktop/NOTICE.md and provider terms before distributing binaries. There is no private portrait collection, optional stickers, private device inventory, site configuration or prebuilt App Studio Wasm template pack in this source build. The included hello example is built from Rust. Rebuilding executable installers does not establish bit-for-bit equality between different compilers or OS images. Signing, real customer acceptance and disaster recovery are independent release gates.
