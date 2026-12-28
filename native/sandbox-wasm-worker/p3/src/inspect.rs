use anyhow::{Result, bail, ensure};
use serde::Serialize;
use std::collections::BTreeSet;
use wasmparser::{
    ComponentDefinedType, ComponentType, ComponentTypeDeclaration, InstanceTypeDeclaration, Parser,
    Payload, Validator, WasmFeatures,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub schema: &'static str,
    pub kind: &'static str,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub interfaces: Vec<Interface>,
    pub features: BTreeSet<&'static str>,
    pub world: Option<String>,
    pub digest: String,
}
#[derive(Debug, Serialize)]
pub struct Interface {
    pub name: String,
    pub version: Option<String>,
    pub direction: &'static str,
}

fn type_features(ty: ComponentType<'_>, features: &mut BTreeSet<&'static str>) {
    match ty {
        ComponentType::Defined(ComponentDefinedType::Stream(_)) => {
            features.insert("stream");
        }
        ComponentType::Defined(ComponentDefinedType::Future(_)) => {
            features.insert("future");
        }
        ComponentType::Func(f) if f.async_ => {
            features.insert("async");
        }
        ComponentType::Component(items) => {
            for item in items {
                if let ComponentTypeDeclaration::Type(ty) = item {
                    type_features(ty, features);
                }
            }
        }
        ComponentType::Instance(items) => {
            for item in items {
                if let InstanceTypeDeclaration::Type(ty) = item {
                    type_features(ty, features);
                }
            }
        }
        _ => {}
    }
}
pub fn inspect(bytes: &[u8]) -> Result<Inspection> {
    ensure!(
        bytes.len() <= 32 * 1024 * 1024,
        "artifact exceeds 32 MiB inspection bound"
    );
    let mut features = WasmFeatures::default();
    features.set(WasmFeatures::CM_MAP, false);
    features.set(WasmFeatures::CM_IMPLEMENTS, false);
    Validator::new_with_features(features).validate_all(bytes)?;
    let mut result = Inspection {
        schema: "sandbox.wasm.binary-inspection/v1",
        kind: "core-module",
        imports: vec![],
        exports: vec![],
        interfaces: vec![],
        features: BTreeSet::new(),
        world: None,
        digest: crate::digest(bytes),
    };
    let mut depth = 0u32;
    for payload in Parser::new(0).parse_all(bytes) {
        match payload? {
            Payload::Version { encoding, .. } => {
                depth += 1;
                if depth == 1 && encoding == wasmparser::Encoding::Component {
                    result.kind = "component";
                    result.features.insert("component-model");
                }
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ComponentImportSection(reader) if depth == 1 => {
                for item in reader {
                    result.imports.push(item?.name.name.into());
                }
            }
            Payload::ComponentExportSection(reader) if depth == 1 => {
                for item in reader {
                    result.exports.push(item?.name.name.into());
                }
            }
            Payload::ImportSection(reader) if depth == 1 => {
                for item in reader.into_imports() {
                    let item = item?;
                    result
                        .imports
                        .push(format!("{}#{}", item.module, item.name));
                }
            }
            Payload::ExportSection(reader) if depth == 1 => {
                for item in reader {
                    result.exports.push(item?.name.into());
                }
            }
            Payload::ComponentTypeSection(reader) => {
                for ty in reader {
                    type_features(ty?, &mut result.features);
                }
            }
            _ => {}
        }
    }
    ensure!(
        result.imports.len() + result.exports.len() <= 512,
        "too many external interfaces"
    );
    for (names, direction) in [(&result.imports, "import"), (&result.exports, "export")] {
        for raw in names {
            ensure!(raw.len() <= 4096, "interface name exceeds bound");
            if raw.contains(':') && raw.contains('/') {
                let (name, version) = raw
                    .rsplit_once('@')
                    .map_or((raw.as_str(), None), |(n, v)| (n, Some(v.to_string())));
                if name.starts_with("wasi:") {
                    if let Some(v) = &version {
                        ensure!(
                            !v.contains('-') && !v.contains('+'),
                            "WASI prerelease/RC interfaces are not admitted"
                        );
                        ensure!(
                            v != "0.3.1" && !v.starts_with("0.3.1."),
                            "WASI 0.3.1 is unsupported: map/implements not enabled"
                        );
                        ensure!(
                            !v.starts_with("0.3.") || v == "0.3.0",
                            "unsupported WASI 0.3 interface version"
                        );
                    }
                }
                result.interfaces.push(Interface {
                    name: name.into(),
                    version,
                    direction,
                });
            }
        }
    }
    // The binary has no normative WIT world name. Never infer it from custom text.
    Ok(result)
}
pub fn admit_p3(result: &Inspection) -> Result<()> {
    ensure!(
        result.kind == "component",
        "P3 requires a WebAssembly component"
    );
    ensure!(
        result
            .exports
            .iter()
            .any(|v| v == "wasi:http/handler@0.3.0"),
        "P3 HTTP handler export missing"
    );
    check_imports(result)
}
pub fn admit_command(result: &Inspection) -> Result<()> {
    ensure!(result.kind == "component" && result.exports.iter().any(|v| v=="wasi:cli/run@0.3.0"),
        "WASI 0.3.0 CLI entry point missing");
    ensure!(!result.imports.iter().any(|v| v.starts_with("wasi:http/")),
        "command profile does not grant HTTP access");
    check_imports(result)
}
fn check_imports(result: &Inspection) -> Result<()> {
    for name in &result.imports {
        let Some((interface, version)) = name.rsplit_once('@') else {
            bail!("unversioned or unknown import denied: {name}")
        };
        let stable_p2 =
            version.starts_with("0.2.") && version[4..].chars().all(|c| c.is_ascii_digit());
        let stable_p3 = version == "0.3.0";
        let package = interface.split('/').next().unwrap_or_default();
        ensure!(
            (stable_p2 || stable_p3)
                && matches!(
                    package,
                    "wasi:cli"
                        | "wasi:clocks"
                        | "wasi:random"
                        | "wasi:io"
                        | "wasi:filesystem"
                        | "wasi:sockets"
                        | "wasi:http"
                ),
            "import denied: {name}"
        );
        if package == "wasi:http" {
            ensure!(
                stable_p3
                    && matches!(
                        interface,
                        "wasi:http/types" | "wasi:http/client" | "wasi:http/handler"
                    ),
                "unsupported HTTP import: {name}"
            );
        }
    }
    Ok(())
}
