# sandshim-worker third-party dependency inventory

Status: build-time inventory baseline, not the final release NOTICE bundle (2026-08-08)

The exact resolved versions and registry checksums are pinned in `Cargo.lock`. The worker is built with the following Rust crates.

| Crate | Version | Declared license |
|---|---:|---|
| `itoa` | 1.0.18 | MIT OR Apache-2.0 |
| `memchr` | 2.8.3 | Unlicense OR MIT |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `serde` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.228 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.149 | MIT OR Apache-2.0 |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.24 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `zmij` | 1.0.23 | MIT |

Sources are the crates.io packages recorded by the lockfile. Before a public binary release, the selected license texts, copyright notices, source URLs, SBOM component entries and vulnerability scan results must be assembled into the root release NOTICE/SBOM evidence. This inventory alone is not a completed supply-chain gate.
