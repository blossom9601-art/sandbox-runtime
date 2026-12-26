# Code signing policy

Sandbox Runtime Community Edition is currently distributed as source. No SignPath Foundation approval or signature is claimed.

## Roles

[blossom9601-art](https://github.com/blossom9601-art) is the sole maintainer, trusted author, reviewer of external contributions and designated release approver. There is currently no independent second approver.

## Release requirements

1. Require multi-factor authentication for repository access and signing accounts before enabling signing.
2. Review external changes, dependencies, licenses and the intended contents of each artifact.
3. Build from a reviewed revision using CI, run tests, record the commit and digest and verify the build origin. Never sign a contributor's prebuilt artifact.
4. Require explicit maintainer approval for each signing request. Never sign pull request builds automatically.
5. Publish verification information, the matching source revision and this policy on each release page. Withdraw affected binaries if integrity checks fail.

If accepted, the project will credit free code signing by [SignPath.io](https://about.signpath.io/) and the certificate by [SignPath Foundation](https://signpath.org/). This policy describes the planned process. Signing is not enabled.

[Privacy policy](PRIVACY.md)
