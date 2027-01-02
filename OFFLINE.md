# Build a Linux CLI kit without network access

[한국어](OFFLINE.ko.md) · [Desktop build](BUILD.md) · [Install](INSTALL.md)

This additional x86-64 packaging path uses the approved Linux Desktop DEB and the corresponding relative-path → SHA-256 JSON table from the same build. It ships the reviewed application tree with Node, licenses and workers. It does not install desktop autostart, a broker, an engine, image or a service. No Stackliner account or binary is required. The separate Stackliner Community package can use the same packaging utility with its own approved DEB and map.

## Prepare on a build machine

Use a non-root Linux build account with Python 3.11+, GNU readelf, dpkg-deb, gzip/tar and, for RPM only, rpmbuild and its distribution macros. Provide a private working directory. Obtain each expected digest independently from your offline release authority, as 64 lowercase hexadecimal digits. Verify the source checkout and build tools first. A digest calculated on an untrusted file does not authenticate it. All paths must be trusted, the DEB path canonical, and the output directory new. Select only the formats needed.

```sh
umask 077
python3 -IB tools/offline_linux.py sandbox \
  --deb "$REVIEWED_DEB" --sha256 "$APPROVED_DEB_SHA256" \
  --files "$REVIEWED_MAP" --map-sha256 "$APPROVED_MAP_SHA256" \
  --formats tar rpm deb --output "$NEW_DIRECTORY"
```

Inspect `inventory.json` for per-file modes, hashes and archive digests. Check the distribution dependencies and ABI on your target. Sign the output catalog using your organization's approved release procedure before transfer. This tool does not sign packages. Include license notices, approved OCI layouts, local package dependencies, offline verification tools and a matching rollback kit. Never copy a live state directory into a distributable archive.

## Install and update

Use the vendor's package verification and repository policy on managed systems. Packages install in `/opt/sandbox-community-cli`. For a non-system test use the verified TAR in a new private path.

```sh
printf '%s  %s\n' "$APPROVED_TAR_SHA256" "$TAR_PATH" | sha256sum -c - || exit 1
NEW="$(mktemp -d)" || exit 1
tar --no-same-owner -xzf "$TAR_PATH" -C "$NEW" || exit 1
"$NEW/sandbox-community-cli/sandbox" commands --json
"$NEW/sandbox-community-cli/sandbox" policy list --json
```

Use the launcher at its actual path. No compiler or separately installed Node is needed on the target. The Linux kit requires a compatible x86-64 system with libgcc, libstdc++, coreutils, /bin/sh and the glibc version declared by that build (at least 2.34). Set `SANDBOX_TARGET_GLIBC` when building to reject incompatible binaries before packaging. Record the inspected floor alongside TAR files, which have no package manager to enforce it. Bring Python 3 and crun from the approved offline repository for their respective host functions. Check namespace mappings, delegated cgroup v2, storage and security policy first. A WASI command needs the isolated worker service. AI code execution needs a separately approved [appliance](AGENT.md). Installing a package does not grant those capabilities.

The three sample service units under `desktop/` use the package's fixed `/opt/<product>-community-cli` installation path. The [provisioning steps](desktop/README.md) still require explicit operator approval. Choose one Runtime installation to own the local service, protected configuration and socket. Never install the units from a relocated TAR, mix service files across installations or overwrite an active desktop service. The optional WASI 0.3 broker needs dedicated accounts and delegated cgroup v2 controllers. On systemd 251–253 it must see the delegation attribute and only its own process in the unit before creating a leaf. It refuses the request if isolation cannot be established. Verify the component, CLI and service together on the target distribution.

Keep previous verified bytes and a consistent backup of each user's state, grant and configuration. Stop accepting new work on the test target and drain it before switching versions. Check the candidate in an independent state directory, preflight and test the required capabilities, then promote via your host deployment process. Roll back by switching to the previous verified package and its compatible state snapshot. Reconcile changed state before reopening. Never run two versions against the same state, replace a running service automatically or restore an older security policy without approval. The optional management reader and SDK can be disabled independently.
