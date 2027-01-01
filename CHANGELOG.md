# Sandbox Runtime releases

## 1.0.1

Sandbox Runtime is an open-source project. The first-party Community Edition source is licensed under Apache-2.0.

- The desktop starts with software composition on X11 hosts that have no usable graphics device. Explicit WebKit preferences take precedence. The WebKit process sandbox stays enabled.
- If a container exits just before a stop request, the runtime can reconcile the final state from the same worker’s verified exit record. If ownership or the exit code is uncertain, it retains the existing error and port leases.
- The Windows Store build keeps the application ID stable when processing publisher fields. It accepts the reserved display name separately from the package identity.

See [installation and verification](INSTALL.md) before upgrading. Back up local state and retain the previous package for rollback.
