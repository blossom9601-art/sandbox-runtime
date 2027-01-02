# Running an optional Linux user service

[한국어](ROOTLESS.ko.md) · [Architecture](ARCHITECTURE.md)

This local-only profile supports one read-only replica per request, a verified local OCI layout, explicit nonzero UID:GID, CPU, memory and PID limits, and no network. It provides no HTTP ingress, terminal, GPU attachment or retained data mount. A network or device request must not silently run in another profile. The standard native API and existing operator configuration are unchanged.

Use a dedicated, unprivileged Linux account with its own subordinate UID and GID ranges, newuidmap/newgidmap, crun at /usr/bin/crun, enabled user namespaces, a delegated cgroup v2 subtree with cpu, memory and pids, and an executable writable filesystem for private state. Host policy may prohibit this. Never weaken AppArmor, SELinux or seccomp. See [user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) and [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html).

`node bin/sandbox-rootless.js probe` is a preliminary observation. Outside a delegated unit a rejection is expected. A successful preflight is not proof a particular image can start. The service starts with an exclusive cgroup, checks the effective credentials, mapping files and enforced limits, and observes the init process after the exec transition. A failure is reported without retrying as root.

## Run an isolated example

Use the built source tree and Node 24.18.0. Set LAYOUT to the canonical local path of an approved Linux amd64 OCI image, REF to its exact tagged reference and DIGEST to a SHA-256 manifest digest from an independently approved inventory. The image must run a long-lived non-root process. Use new directories and an ordinary systemd user session. The test quota in the generated owner-only configuration is an operator choice.

~~~sh
umask 077
: "${LAYOUT:?}" "${REF:?}" "${DIGEST:?}" "${XDG_RUNTIME_DIR:?}"
BASE="$HOME/sandbox-example"
node examples/rootless-config.mjs "$LAYOUT" "$BASE" "$XDG_RUNTIME_DIR/sbu" "$REF" "$DIGEST"
cli="$PWD/bin/sandbox-rootless.js"
cfg="$BASE/config.json"
systemd-run --user --unit=sandbox-example --property=Delegate=yes --property=UMask=0077 \
  "$(command -v node)" "$cli" serve "$cfg"
node "$cli" capabilities "$cfg" </dev/null
node -e 'process.stdout.write(JSON.stringify({intent:require(process.argv[1])}))' "$BASE/intent.json" >"$BASE/plan-input.json"
node "$cli" plan "$cfg" <"$BASE/plan-input.json" >"$BASE/plan.json"
cat "$BASE/plan.json"
~~~

Review the image digest, mappings, limits, user and placement. Wait for the user service to be ready. Only after reviewing that plan, run

~~~sh
node -e 'const {randomUUID}=require("node:crypto"); console.log(JSON.stringify({intent:require(process.argv[1]),planDigest:require(process.argv[2]).planDigest,requestId:randomUUID()}))' "$BASE/intent.json" "$BASE/plan.json" >"$BASE/run.json"
node "$cli" run "$cfg" <"$BASE/run.json" >"$BASE/result.json"
node "$cli" list "$cfg" </dev/null
node -e 'const {containerId,runtimeGeneration}=require(process.argv[1]); if (!containerId || !runtimeGeneration) process.exit(1); console.log(JSON.stringify({containerId,runtimeGeneration}))' "$BASE/result.json" >"$BASE/target.json"
node "$cli" inspect "$cfg" <"$BASE/target.json"
node "$cli" stop "$cfg" <"$BASE/target.json"
systemctl --user stop sandbox-example
~~~

Reusing the same request ID and plan retrieves the existing instance. If the reply was lost, send the original requestId via `status`. Check the observed host UID and GID, container identity, cgroup and generation. Inspect or stop requires the exact container ID and generation. The user-only socket is in the run directory with mode 0600. Do not share its directory, the cache or the SQLite database with another mode.

## Service lifecycle

For regular use create a user unit in ~/.config/systemd/user with the same absolute ExecStart paths, Delegate=yes, UMask=0077 and WantedBy=default.target. Enable only that unit with `systemctl --user enable --now UNIT` after verifying policy. User-manager availability across logout depends on host policy. Have the administrator review lingering separately. Do not enable it automatically. Quiesce workloads, back up the dedicated state, cache and configuration, stop the unit and switch its ExecStart only after verification. On rollback restore matching state and the previous executable. On removal disable the unit and remove only its definition. Retained files require separate operator review. The ephemeral example above does not install a permanent unit.
