//! Pre-instantiation admission for WebAssembly Component imports.
//!
//! This module intentionally inventories Wasmtime's validated component type
//! instead of scanning artifact bytes. Only interfaces implemented by
//! `wasmtime_wasi::p2::add_to_linker_sync` are admitted, and every admitted
//! interface must explicitly target the stable WASI 0.2 line.

use serde::Serialize;
use wasmtime::Engine;
use wasmtime::component::Component;
use wasmtime::component::types::ComponentItem;

pub const IMPORT_INVENTORY_SCHEMA: &str = "sandbox.wasm.import-inventory/v1";

// Keep this list aligned with the stable interfaces documented and linked by
// wasmtime-wasi 47.0.2's `p2::add_to_linker_sync`.
const WASI_P2_COMMAND_INTERFACES: &[&str] = &[
    "wasi:cli/environment",
    "wasi:cli/exit",
    "wasi:cli/stderr",
    "wasi:cli/stdin",
    "wasi:cli/stdout",
    "wasi:cli/terminal-input",
    "wasi:cli/terminal-output",
    "wasi:cli/terminal-stderr",
    "wasi:cli/terminal-stdin",
    "wasi:cli/terminal-stdout",
    "wasi:clocks/monotonic-clock",
    "wasi:clocks/wall-clock",
    "wasi:filesystem/preopens",
    "wasi:filesystem/types",
    "wasi:io/error",
    "wasi:io/poll",
    "wasi:io/streams",
    "wasi:random/insecure-seed",
    "wasi:random/insecure",
    "wasi:random/random",
    "wasi:sockets/instance-network",
    "wasi:sockets/ip-name-lookup",
    "wasi:sockets/network",
    "wasi:sockets/tcp-create-socket",
    "wasi:sockets/tcp",
    "wasi:sockets/udp-create-socket",
    "wasi:sockets/udp",
];

// These imports are admitted only for a function plan. The outgoing-handler
// interface must be linkable because it is part of the standard proxy world,
// but the worker's WasiHttpHooks implementation rejects every outbound request.
const WASI_P2_HTTP_INTERFACES: &[&str] = &["wasi:http/outgoing-handler", "wasi:http/types"];

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportInventory {
    pub schema: &'static str,
    pub decision: &'static str,
    pub imports: Vec<ImportRecord>,
    pub denied: Vec<String>,
}

impl ImportInventory {
    pub fn enforce(&self) -> Result<(), String> {
        if self.denied.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "component import admission denied: {}",
                self.denied.join(", ")
            ))
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportRecord {
    pub name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implements: Option<String>,
    pub disposition: &'static str,
}

pub fn inventory(component: &Component, engine: &Engine, allow_http: bool) -> ImportInventory {
    let mut imports = component
        .component_type()
        .imports(engine)
        .map(|(name, external)| {
            let admitted = is_admitted_import(name, allow_http)
                && external
                    .implements
                    .is_none_or(|implemented| is_admitted_import(implemented, allow_http));
            ImportRecord {
                name: name.to_string(),
                kind: item_kind(&external.ty),
                implements: external.implements.map(str::to_string),
                disposition: if admitted { "allowed" } else { "denied" },
            }
        })
        .collect::<Vec<_>>();
    imports.sort_by(|left, right| left.name.cmp(&right.name));
    let denied = imports
        .iter()
        .filter(|import| import.disposition == "denied")
        .map(|import| import.name.clone())
        .collect::<Vec<_>>();
    ImportInventory {
        schema: IMPORT_INVENTORY_SCHEMA,
        decision: if denied.is_empty() { "allow" } else { "deny" },
        imports,
        denied,
    }
}

fn is_admitted_import(name: &str, allow_http: bool) -> bool {
    is_stable_wasi_p2_command_import(name) || (allow_http && is_stable_wasi_p2_http_import(name))
}

fn split_stable_p2_import(name: &str) -> Option<&str> {
    let Some((interface, version)) = name.rsplit_once('@') else {
        return None;
    };
    if (version == "0.2" || version.starts_with("0.2."))
        && version[3..]
            .chars()
            .all(|character| character.is_ascii_digit() || character == '.')
    {
        Some(interface)
    } else {
        None
    }
}

fn is_stable_wasi_p2_command_import(name: &str) -> bool {
    split_stable_p2_import(name).is_some_and(|name| WASI_P2_COMMAND_INTERFACES.contains(&name))
}

fn is_stable_wasi_p2_http_import(name: &str) -> bool {
    split_stable_p2_import(name).is_some_and(|name| WASI_P2_HTTP_INTERFACES.contains(&name))
}

fn item_kind(item: &ComponentItem) -> &'static str {
    match item {
        ComponentItem::ComponentFunc(_) => "component-function",
        ComponentItem::CoreFunc(_) => "core-function",
        ComponentItem::Module(_) => "core-module",
        ComponentItem::Component(_) => "component",
        ComponentItem::ComponentInstance(_) => "component-instance",
        ComponentItem::Type(_) => "type",
        ComponentItem::Resource(_) => "resource",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_encoder::{
        Component as EncodedComponent, ComponentImportSection, ComponentTypeRef,
        ComponentTypeSection, InstanceType,
    };
    use wasmtime::{Config, Engine};

    fn engine() -> Engine {
        let mut config = Config::new();
        config.wasm_component_model(true);
        Engine::new(&config).expect("component engine")
    }

    fn component_with_instance_import(engine: &Engine, name: &str) -> Component {
        let mut types = ComponentTypeSection::new();
        types.instance(&InstanceType::new());
        let mut imports = ComponentImportSection::new();
        imports.import(name, ComponentTypeRef::Instance(0));
        let mut encoded = EncodedComponent::new();
        encoded.section(&types);
        encoded.section(&imports);
        Component::new(engine, encoded.finish()).expect("valid test component")
    }

    #[test]
    fn admits_versioned_wasi_p2_command_interface() {
        let engine = engine();
        let component = component_with_instance_import(&engine, "wasi:cli/environment@0.2.6");
        let inventory = inventory(&component, &engine, false);
        assert_eq!(inventory.decision, "allow");
        assert!(inventory.denied.is_empty());
        assert_eq!(inventory.imports[0].kind, "component-instance");
        assert_eq!(inventory.imports[0].disposition, "allowed");
    }

    #[test]
    fn denies_custom_interface_before_linking() {
        let engine = engine();
        let component = component_with_instance_import(&engine, "null:host/secrets@1.0.0");
        let inventory = inventory(&component, &engine, false);
        assert_eq!(inventory.decision, "deny");
        assert_eq!(inventory.denied, ["null:host/secrets@1.0.0"]);
        assert!(
            inventory
                .enforce()
                .unwrap_err()
                .contains("null:host/secrets")
        );
    }

    #[test]
    fn denies_unversioned_future_and_unknown_wasi_interfaces() {
        assert!(!is_stable_wasi_p2_command_import("wasi:cli/environment"));
        assert!(!is_stable_wasi_p2_command_import(
            "wasi:cli/environment@0.3.0"
        ));
        assert!(!is_stable_wasi_p2_command_import(
            "wasi:http/outgoing-handler@0.2.6"
        ));
        assert!(!is_stable_wasi_p2_command_import("wasi:http/types@0.2.6"));
        assert!(!is_stable_wasi_p2_command_import(
            "wasi:custom/root-key@0.2.6"
        ));
        assert!(is_stable_wasi_p2_http_import("wasi:http/types@0.2.6"));
        assert!(is_stable_wasi_p2_http_import(
            "wasi:http/outgoing-handler@0.2.6"
        ));
    }

    #[test]
    fn inventories_checked_in_wasi_command_fixture() {
        let engine = engine();
        let fixture = std::path::Path::new("../../fixtures/wasm/hello.wasm");
        if !fixture.is_file() {
            return;
        }
        let component =
            Component::from_file(&engine, fixture).expect("checked-in command component");
        let inventory = inventory(&component, &engine, false);
        assert!(
            !inventory.imports.is_empty(),
            "command fixture must declare WASI imports"
        );
        assert_eq!(
            inventory.decision, "allow",
            "unexpected fixture imports: {:?}",
            inventory.denied
        );
        inventory.enforce().expect("WASI command fixture admitted");
    }
}
