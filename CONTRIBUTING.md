# Contributing

[한국어](CONTRIBUTING.ko.md)

Reproduce the problem in an isolated account. For security issues use [SECURITY.md](SECURITY.md). For other issues include the OS, worker version, profile, expected result and a minimal redacted reproduction. Avoid production data and private registries.

1. Start from a reviewed revision. Read [BUILD.md](BUILD.md) and [the conduct rules](CODE_OF_CONDUCT.md).
2. Make a focused change with a regression test, a documented failure case and offline instructions when relevant. Preserve existing data formats and public contracts. A required isolation profile must never downgrade on failure.
3. Check `npm test`, `python3 -B -m unittest discover -s desktop` and `python3 -B -m unittest discover -s tools` with provisioned prerequisites. Identify skips and distinguish a simulated result from an installed run.
4. Include only code and assets you may contribute under the applicable terms. Provide upstream versions, notices, integrity pins and attribution. State any license exception. Review the file-by-file release inventory with the change. Keep credentials, customer logs, negotiated contracts, deployment configuration and unrelated product code out of the diff.

Submit changes under the project's Apache-2.0 contribution terms unless explicitly agreed otherwise. The maintainer reviews changes before merge. Publishing and signing are separate operations.
