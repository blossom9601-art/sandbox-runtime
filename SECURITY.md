# Security reporting

[한국어](SECURITY.ko.md)

Report potential vulnerabilities privately. Check the repository Security tab for **Report a vulnerability**. If that option is unavailable, ask the [maintainer](https://github.com/blossom9601-art) for a verified private contact through a non-sensitive message. Do not include details in a public issue. This document does not promise that private reporting has been enabled or set a response SLA.

Provide the affected revision, OS, workload isolation profile, attack prerequisites, impact and a minimal sanitized reproduction. Exclude access tokens, private keys, customer data, production endpoints, database files, raw terminal logs and identifiers. Never send a live credential to demonstrate exposure. Revoke exposed credentials and replace them through the affected provider.

Verify release digests and the independently trusted signer. A hash next to an archive cannot establish authorship. Preserve user namespaces, cgroup limits, AppArmor, seccomp and application sandboxing. A local system administrator is a separate trust boundary. Keep privileged endpoints inaccessible to web clients. Use the latest reviewed build and report regressions against the precise tag used.
