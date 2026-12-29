# Code signing policy

Sandbox Runtime Community Edition publishes source under Apache-2.0. The
maintainer can sign the Community release manifest with a Sandbox Workspace
owner certificate. That signature covers the listed file digests. It gives no
Microsoft Store, third-party trust, SignPath or Authenticode endorsement.
See the [verification procedure](INSTALL.md) and check the signer independently.

## Roles

[blossom9601-art](https://github.com/blossom9601-art) is the sole maintainer, trusted author, reviewer of external contributions and designated release approver. There is currently no independent second approver.

## Release requirements

1. Require multi-factor authentication for repository access and signing accounts before enabling signing.
2. Review external changes, dependencies, licenses and the intended contents of each artifact.
3. Build from a reviewed revision using CI, run tests, record the commit and digest and verify the build origin. Never sign a contributor's prebuilt artifact.
4. Require explicit maintainer approval for each signing request. Never sign pull request builds automatically.
5. Publish verification information, the matching source revision and this policy on each release page. Withdraw affected binaries if integrity checks fail.

The maintainer is responsible for the release decision. The signing key stays
on the release machine and never enters a repository, build job or CI secret.
A successful automated test cannot authorize a signature. A change of signer
requires a new fingerprint and an announcement through an independent channel.

[Privacy policy](PRIVACY.md)
