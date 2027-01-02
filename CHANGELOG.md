# Sandbox Runtime releases

## 1.0.1

- Add a separately configured Linux KVM execution policy, local agent API and receipt inspection. Supply a compatible guest and firmware separately.
- Preserve directory permissions in local OCI layouts. Report a vanished detached process as INIT_PROCESS_EXITED without relaunching it.

- Verify approved source and dependency bytes before packaging. Build standalone or pair with a matching Community manifest.
- Add optional Linux user-service planning, explicit ID map validation and independent workload state. Retain the existing container and Wasm paths.
- Document third-party distribution scope, local builds and upgrade checks.


Sandbox Runtime is an open-source project. The first-party Community Edition source is licensed under Apache-2.0.

- The desktop starts with software composition on X11 hosts that have no usable graphics device. Explicit WebKit preferences take precedence. The WebKit process sandbox stays enabled.
- If a container exits just before a stop request, the runtime can reconcile the final state from the same worker’s verified exit record. If ownership or the exit code is uncertain, it retains the existing error and port leases.
- The Windows Store build keeps the application ID stable when processing publisher fields. It accepts the reserved display name separately from the package identity.

See [installation and verification](INSTALL.md) before upgrading. Back up local state and retain the previous package for rollback.
