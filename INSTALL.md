# Install Sandbox Runtime Community Edition 1.0.1

[Download Sandbox Runtime 1.0.1](https://sandbox-workspace.com/Sandbox/download/). The [GitHub release](https://github.com/blossom9601-art/sandbox-runtime/releases/tag/v1.0.1) contains the same desktop files. Use only files from one release and one product. A local rebuild has different checksums.

Supported release packages are x64 Windows with WebView2 Evergreen and Ubuntu
24.04 amd64 with a graphical session. Install in your own account. Keep data
and operator configuration in a separate, backed-up location.

Native Linux containers require a compatible host and a provisioned operator service. On Windows, use a provisioned Linux backend for Linux containers. WASI 0.3 command execution on Linux requires an explicit operator policy and an isolated worker. See [the setup instructions](desktop/README.md#isolated-linux-wasi-03-commands).

## Verify first

Obtain the release archive for your OS, its matching SHA256SUMS, SHA256SUMS.p7s
and SandboxWorkspace.cer from the same verified distribution directory.
For the scripted Windows install also download Install-Desktop.ps1. Keep file
names unchanged. Start in a fresh directory under your own account.

The release uses a detached CMS signature by the owner of Sandbox Workspace.
Compare the SHA-256 fingerprint of the DER signing certificate with a trusted
copy of the following value before running an installer. Source builds have
their own digests. Never install the certificate as a system trust root.

~~~
A177E7B3185440F3EBBD248F78D8F3573C30B067DC7DBCB49F2F5D400D234B9D
~~~

### Windows

In PowerShell 7, authenticate the signed list and the two files you use. Stop
on any mismatch. Verify the script from a trusted copy of this source first.

~~~powershell
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$pin = 'A177E7B3185440F3EBBD248F78D8F3573C30B067DC7DBCB49F2F5D400D234B9D'
if ((Get-FileHash -LiteralPath ./SandboxWorkspace.cer).Hash -cne $pin) { throw 'Signer mismatch' }
$bytes = [IO.File]::ReadAllBytes((Resolve-Path ./SHA256SUMS).Path)
$sig = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($bytes), $true)
$sig.Decode([IO.File]::ReadAllBytes((Resolve-Path ./SHA256SUMS.p7s).Path))
$sig.CheckSignature($true)
if ($sig.SignerInfos.Count -ne 1 -or $sig.SignerInfos[0].Certificate.GetCertHashString('SHA256') -cne $pin) { throw 'Unexpected signer' }
foreach ($name in 'Sandbox-x64.zip','Install-Desktop.ps1') {
    $digest = (Get-FileHash -LiteralPath $name).Hash.ToLowerInvariant()
    if ($name -ceq 'Sandbox-x64.zip') { $archiveHash = $digest }
    if (([Text.Encoding]::UTF8.GetString($bytes) -split "\n") -cnotcontains "$digest  $name") { throw "Unverified $name" }
}
~~~

Keep verified files in that directory. If local policy permits the script,
run it as a standard user. Otherwise extract the verified ZIP into an empty
per-user folder and run Sandbox.Windows.exe there under your usual policy.
Do not bypass your organization's trust settings.

~~~powershell
./Install-Desktop.ps1 -Product Sandbox -Sha256 $archiveHash
~~~

The installer creates a version-specific folder and Start menu shortcut.
To uninstall, close this version and remove only its folder and shortcut.
Do not remove independent installations, credentials or workload directories.

### Linux

In Bash, OpenSSL verifies the signature against the exact pinned signer
instead of adding a self-signed issuer to the machine trust store.
Verify each command succeeded before continuing.

~~~sh
set -eu
printf '%s  %s\n' 'a177e7b3185440f3ebbd248f78d8f3573c30b067dc7dbcb49f2f5d400d234b9d' SandboxWorkspace.cer | sha256sum -c -
openssl x509 -inform der -in SandboxWorkspace.cer -out signer.pem
openssl cms -verify -binary -inform DER -in SHA256SUMS.p7s -content SHA256SUMS \
  -nointern -certfile signer.pem -noverify -out /dev/null
package='sandbox-community-desktop_1.0.1-1_amd64.deb'
digest=$(sha256sum "$package" | cut -d' ' -f1)
grep -Fxq "$digest  $package" SHA256SUMS
sudo apt install "./$package"
~~~

On Ubuntu 24.04 this package installs an AppArmor profile for the exact
`/opt/sandbox-community-desktop/desktop/launch.py` entry point. It permits
user namespaces for the sandboxed WebKit process. The installer respects the
profile's disable marker. Keep the host's global user namespace policy intact.
If the profile conflicts with local policy, consult the host administrator
before deploying. Start the desktop from the application menu. Review the [operator setup](desktop/README.md)
before enabling any optional local service. Stop and disable services you
provisioned from this package before removal. Use
`sudo apt remove sandbox-community-desktop` to remove the desktop.
The local profile is a conffile. Purge the package only if you intend to
remove its configuration too.

## Distribution

First-party code is [Apache-2.0](LICENSE). The product marks and third-party
software have [separate terms](desktop/NOTICE.md). Uicons by
[Flaticon](https://www.flaticon.com/uicons). See the [signing policy](CODE_SIGNING_POLICY.md).

Desktop interface icons by [Flaticon Uicons](https://www.flaticon.com/uicons), Freepik Company.
