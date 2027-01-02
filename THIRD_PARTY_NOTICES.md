# Third-party components

[한국어](THIRD_PARTY_NOTICES.ko.md) · [Project license](LICENSE) · [Desktop credits](desktop/NOTICE.md)

Each component retains its own terms. A source checkout does not contain the desktop redistributables. Rebuild the component inventories from the locked inputs for each OS. Preserve accompanying license and attribution files with binaries.

| Component | Use and evidence |
| --- | --- |
| yaml 2.9.0 | ISC. The [lockfile](package-lock.json) records registry integrity. The installed package retains `node_modules/yaml/LICENSE`. |
| Node.js 24.18.0 | The desktop embeds Node. `runtime/node/LICENSE` contains its license and bundled dependency notices. |
| Wasmtime 47.0.2 and 48.0.2 workers | The command workers use separate Cargo locks. Read `legal/wasm-workers/THIRD_PARTY_NOTICES.txt` and its machine inventory, plus `legal/checkpoint`. Preserve the Bytecode Alliance notices and any license exceptions. |
| Linux worker | See `native/sandshim-worker/THIRD_PARTY_LICENSES.md` in source and `legal/sandshim.md` when shipped. The host provides crun, systemd and WebKitGTK. |
| WebView2 SDK 1.0.4078.44 | Windows desktop only. The redistributed DLLs have their own Microsoft terms and notices under `legal/webview2`. The host needs WebView2 Runtime. |
| Uicons 3.3.1, Regular Rounded | Uicons by [Flaticon](https://www.flaticon.com/uicons), Freepik Company. Selected icons are integrated into the interface. Preserve `src/console/assets/icons/THIRD_PARTY_NOTICES.md` and applicable attribution. Review the [terms](https://www.flaticon.com/legal) for the intended distribution before releasing binaries. |
| FontTools 4.62.1 | Build tool, MIT. It processes the pinned icon input and is not shipped as application code. |

The [Rust toolchain](https://www.rust-lang.org/policies/licenses) and system packages can have additional notices. A lockfile describes possible inputs. Desktop worker inventories are target-specific. Neither substitutes for reviewing the files actually shipped. Model weights, private artwork collections and application images are not included by this list.
