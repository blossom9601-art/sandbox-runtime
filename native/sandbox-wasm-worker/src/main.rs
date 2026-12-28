#[cfg(any(windows,target_os = "linux"))]
mod isolated_plugins;
mod admission;
mod containment;
#[cfg(windows)]
mod launch_gate;
mod http_function;

use base64::Engine as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p2::bindings::sync::Command;
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_http::WasiHttpCtx;
use wasmtime_wasi_http::p2::{WasiHttpCtxView, WasiHttpView};

const PLAN_SCHEMA: &str = "sandbox.wasm.worker-plan/v1";
const RECEIPT_SCHEMA: &str = "sandbox.execution-receipt/v1";
const MAX_PLAN_BYTES: u64 = 128 * 1024;
const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_FUEL: u64 = 9_007_199_254_740_991;
const ENGINE_VERSION: &str = "47.0.2";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    digest: String,
    bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Workload {
    kind: String,
    profile: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EngineContract {
    name: String,
    embedding: String,
    wasi: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Limits {
    timeout_ms: u64,
    memory_bytes: usize,
    fuel: u64,
    max_output_bytes: usize,
    #[serde(default)]
    max_request_headers: Option<usize>,
    #[serde(default)]
    max_request_header_bytes: Option<usize>,
    #[serde(default)]
    max_request_body_bytes: Option<usize>,
    #[serde(default)]
    max_response_headers: Option<usize>,
    #[serde(default)]
    max_response_header_bytes: Option<usize>,
    #[serde(default)]
    max_response_body_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Capabilities {
    requested: Vec<String>,
    granted: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerPlan {
    schema: String,
    invocation_id: String,
    created_at: String,
    artifact: Artifact,
    workload: Workload,
    engine: EngineContract,
    isolation_class: String,
    limits: Limits,
    capabilities: Capabilities,
    #[serde(default)]
    request: Option<http_function::HttpRequestEnvelope>,
    #[serde(default)]
    stdin_base64: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExecutionReceipt {
    schema: &'static str,
    receipt_id: String,
    invocation_id: String,
    started_at: String,
    finished_at: String,
    duration_ms: u128,
    artifact_digest: String,
    engine: &'static str,
    engine_version: &'static str,
    wasi: String,
    isolation_class: String,
    outcome: &'static str,
    exit_code: i32,
    reason: Option<String>,
    stdout: String,
    stderr: String,
    output_truncated: bool,
    policy_digest: String,
    limits: ReceiptLimits,
    capabilities_granted: Vec<String>,
    import_inventory: Option<admission::ImportInventory>,
    containment: Option<containment::ContainmentReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_response: Option<http_function::HttpFunctionResponse>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptLimits {
    timeout_ms: u64,
    memory_bytes: usize,
    fuel: u64,
    max_output_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_request_headers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_request_header_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_request_body_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_headers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_header_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_response_body_bytes: Option<usize>,
}

struct WorkerState {
    ctx: WasiCtx,
    http_ctx: WasiHttpCtx,
    http_hooks: http_function::DenyOutboundHttp,
    table: ResourceTable,
    limits: StoreLimits,
}

impl WasiView for WorkerState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for WorkerState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        http_function::http_view(&mut self.http_ctx, &mut self.table, &mut self.http_hooks)
    }
}

fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn validate_resource_bounds(plan: &WorkerPlan) -> Result<(), String> {
    if !(8..=MAX_ARTIFACT_BYTES).contains(&plan.artifact.bytes) {
        return Err("artifact bytes must be from 8 through 268435456".into());
    }
    if !(1..=300_000).contains(&plan.limits.timeout_ms) {
        return Err("timeoutMs must be from 1 through 300000".into());
    }
    let memory_bytes = u64::try_from(plan.limits.memory_bytes)
        .map_err(|_| "memoryBytes is not representable by this worker")?;
    if !(1_048_576..=4_294_967_296).contains(&memory_bytes) {
        return Err("memoryBytes must be from 1048576 through 4294967296".into());
    }
    if !(1_000..=MAX_FUEL).contains(&plan.limits.fuel) {
        return Err(format!("fuel must be from 1000 through {MAX_FUEL}"));
    }
    let max_output_bytes = u64::try_from(plan.limits.max_output_bytes)
        .map_err(|_| "maxOutputBytes is not representable by this worker")?;
    if !(1_024..=16_777_216).contains(&max_output_bytes) {
        return Err("maxOutputBytes must be from 1024 through 16777216".into());
    }
    if plan.workload.kind == "function" {
        http_bounds(plan)?;
    }
    Ok(())
}

fn required_http_bound(
    value: Option<usize>,
    name: &str,
    minimum: usize,
    maximum: usize,
) -> Result<usize, String> {
    let value = value.ok_or_else(|| format!("{name} is required for HTTP functions"))?;
    if !(minimum..=maximum).contains(&value) {
        return Err(format!("{name} must be from {minimum} through {maximum}"));
    }
    Ok(value)
}

fn http_bounds(plan: &WorkerPlan) -> Result<http_function::HttpBounds, String> {
    Ok(http_function::HttpBounds {
        max_request_headers: required_http_bound(
            plan.limits.max_request_headers,
            "maxRequestHeaders",
            0,
            128,
        )?,
        max_request_header_bytes: required_http_bound(
            plan.limits.max_request_header_bytes,
            "maxRequestHeaderBytes",
            0,
            32_768,
        )?,
        max_request_body_bytes: required_http_bound(
            plan.limits.max_request_body_bytes,
            "maxRequestBodyBytes",
            0,
            1_048_576,
        )?,
        max_response_headers: required_http_bound(
            plan.limits.max_response_headers,
            "maxResponseHeaders",
            0,
            128,
        )?,
        max_response_header_bytes: required_http_bound(
            plan.limits.max_response_header_bytes,
            "maxResponseHeaderBytes",
            0,
            32_768,
        )?,
        max_response_body_bytes: required_http_bound(
            plan.limits.max_response_body_bytes,
            "maxResponseBodyBytes",
            1_024,
            16_777_216,
        )?,
    })
}

fn validate_plan_structure(plan: &WorkerPlan, plan_path: &Path) -> Result<(), String> {
    if let Some(encoded) = &plan.stdin_base64 {
        if plan.workload.kind != "command" || encoded.len() > 87384 {
            return Err("stdin is limited to 64 KiB for command workloads".into());
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_| "stdinBase64 is invalid")?;
        if bytes.len() > 65536 || base64::engine::general_purpose::STANDARD.encode(&bytes) != *encoded || std::str::from_utf8(&bytes).is_err() {
            return Err("stdin must be canonical base64 of bounded UTF-8 text".into());
        }
    }
    if plan.schema != PLAN_SCHEMA {
        return Err("unsupported worker plan schema".into());
    }
    if plan.created_at.is_empty() {
        return Err("worker plan timestamp is required".into());
    }
    if !matches!(plan.workload.kind.as_str(), "command" | "function")
        || plan.workload.profile.is_empty()
    {
        return Err("worker admits bounded command and HTTP function workloads only".into());
    }
    if plan.engine.name != "wasmtime" || plan.engine.embedding != "rust-library" {
        return Err("worker requires the embedded Wasmtime engine".into());
    }
    if plan.engine.wasi != "0.2" {
        return Err("stable worker admits WASI 0.2 components only".into());
    }
    if plan.capabilities.requested != plan.capabilities.granted
        || !plan.capabilities.granted.is_empty()
    {
        return Err("worker does not admit ambient or requested capabilities".into());
    }
    match (&plan.workload.kind[..], &plan.request) {
        ("command", None) | ("function", Some(_)) => {}
        ("command", Some(_)) => return Err("command plans must not include an HTTP request".into()),
        ("function", None) => return Err("HTTP function plans require a request envelope".into()),
        _ => unreachable!("workload kind was validated"),
    }
    if plan.artifact.path.is_relative() || plan_path.is_relative() {
        return Err("plan and artifact paths must be absolute".into());
    }
    validate_resource_bounds(plan)?;
    Ok(())
}

fn open_artifact(plan: &WorkerPlan) -> Result<fs::File, String> {
    let path_metadata = fs::symlink_metadata(&plan.artifact.path)
        .map_err(|error| format!("artifact metadata failed: {error}"))?;
    if !path_metadata.is_file()
        || path_metadata.file_type().is_symlink()
        || path_metadata.len() != plan.artifact.bytes
    {
        return Err("artifact identity changed after admission".into());
    }
    let file = fs::File::open(&plan.artifact.path)
        .map_err(|error| format!("artifact open failed: {error}"))?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| format!("artifact handle metadata failed: {error}"))?;
    if !opened_metadata.is_file() || opened_metadata.len() != plan.artifact.bytes {
        return Err("artifact identity changed while opening the admitted file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if path_metadata.dev() != opened_metadata.dev()
            || path_metadata.ino() != opened_metadata.ino()
        {
            return Err("artifact identity changed while opening the admitted file".into());
        }
    }
    Ok(file)
}

fn read_open_artifact(plan: &WorkerPlan, file: fs::File) -> Result<Vec<u8>, String> {
    let metadata = file
        .metadata()
        .map_err(|error| format!("artifact handle metadata failed: {error}"))?;
    if !metadata.is_file() || metadata.len() != plan.artifact.bytes {
        return Err("artifact identity changed after containment".into());
    }
    read_artifact_bytes(plan, file)
}

fn read_artifact_bytes(plan: &WorkerPlan, file: impl Read) -> Result<Vec<u8>, String> {
    let maximum = plan
        .artifact
        .bytes
        .checked_add(1)
        .ok_or_else(|| "artifact read bound overflowed".to_string())?;
    let mut bytes = Vec::with_capacity(
        usize::try_from(plan.artifact.bytes)
            .map_err(|_| "artifact size is not representable by this worker")?,
    );
    file.take(maximum)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("artifact read failed: {error}"))?;
    if bytes.len() as u64 != plan.artifact.bytes {
        return Err("artifact identity changed while reading the admitted file".into());
    }
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err("artifact is not WebAssembly".into());
    }
    if sha256(&bytes) != plan.artifact.digest {
        return Err("artifact digest mismatch".into());
    }
    Ok(bytes)
}

fn read_plan(plan_path: &Path) -> Result<String, String> {
    if plan_path.is_relative() {
        return Err("plan path must be absolute".into());
    }
    let metadata = fs::symlink_metadata(plan_path)
        .map_err(|error| format!("plan metadata failed: {error}"))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("plan path must name a regular non-symlink file".into());
    }
    if metadata.len() > MAX_PLAN_BYTES {
        return Err(format!("worker plan exceeds {MAX_PLAN_BYTES} byte limit"));
    }
    let file = fs::File::open(plan_path).map_err(|error| format!("plan read failed: {error}"))?;
    let mut json = String::new();
    file.take(MAX_PLAN_BYTES + 1)
        .read_to_string(&mut json)
        .map_err(|error| format!("plan read failed: {error}"))?;
    if json.len() as u64 > MAX_PLAN_BYTES {
        return Err(format!("worker plan exceeds {MAX_PLAN_BYTES} byte limit"));
    }
    Ok(json)
}

fn policy_digest(plan: &WorkerPlan) -> String {
    let source = serde_json::to_vec(&(
        &plan.workload.kind,
        &plan.workload.profile,
        &plan.isolation_class,
        plan.limits.timeout_ms,
        plan.limits.memory_bytes,
        plan.limits.fuel,
        plan.limits.max_output_bytes,
        plan.limits.max_request_headers,
        plan.limits.max_request_header_bytes,
        plan.limits.max_request_body_bytes,
        plan.limits.max_response_headers,
        plan.limits.max_response_header_bytes,
        plan.limits.max_response_body_bytes,
        &plan.capabilities,
    ))
    .unwrap_or_default();
    sha256(&source)
}

fn classify(error: &str) -> &'static str {
    let lower = error.to_ascii_lowercase();
    if lower.contains("epoch deadline") || lower.contains("interrupt") {
        "timed_out"
    } else if lower.contains("fuel") {
        "fuel_exhausted"
    } else if lower.contains("memory") || lower.contains("resource limit") {
        "resource_exhausted"
    } else if lower.contains("component") || lower.contains("import") || lower.contains("wasi:cli")
    {
        "rejected"
    } else {
        "failed"
    }
}

fn execute(plan: WorkerPlan, plan_path: &Path, strict_linux: bool) -> ExecutionReceipt {
    let started_at = now();
    let started = Instant::now();
    let digest = plan.artifact.digest.clone();
    let policy = policy_digest(&plan);
    let stdout_pipe = MemoryOutputPipe::new(plan.limits.max_output_bytes);
    let stderr_pipe = MemoryOutputPipe::new(plan.limits.max_output_bytes);
    let mut containment_report = None;
    let mut import_inventory = None;
    let mut http_response = None;

    let result: Result<i32, String> = (|| {
        validate_plan_structure(&plan, plan_path)?;
        // Open the already-admitted artifact before Linux installs its
        // open/openat seccomp denial. The handle identity is checked both here
        // and after containment; untrusted bytes are not compiled or parsed
        // until every required OS control has been applied and queried.
        let artifact = if strict_linux { None } else { Some(open_artifact(&plan)?) };
        let containment = containment::apply(plan.limits.memory_bytes);
        let containment_failure = containment.failure.clone();
        let containment_applied = containment.applied;
        let complete = containment.status == "enforced" && containment.unavailable_controls.is_empty();
        containment_report = Some(containment);
        // Reject incomplete confinement before reading or compiling guest code.
        if strict_linux && !complete {
            return Err("Linux isolation is required but not all controls were verified".into());
        }
        if !containment_applied {
            return Err(format!(
                "OS containment failed: {}",
                containment_failure.unwrap_or_else(|| "required controls were not applied".into())
            ));
        }
        let bytes = match artifact {
            Some(file) => read_open_artifact(&plan, file)?,
            None => read_artifact_bytes(&plan, std::io::stdin().lock())?,
        };
        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        let engine = Engine::new(&config).map_err(|error| format!("{error:#}"))?;
        let component = Component::new(&engine, bytes).map_err(|error| format!("{error:#}"))?;
        import_inventory = Some(admission::inventory(
            &component,
            &engine,
            plan.workload.kind == "function",
        ));
        import_inventory
            .as_ref()
            .expect("inventory was assigned")
            .enforce()?;
        let mut linker = Linker::<WorkerState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker).map_err(|error| format!("{error:#}"))?;
        if plan.workload.kind == "function" {
            wasmtime_wasi_http::p2::add_only_http_to_linker_sync(&mut linker)
                .map_err(|error| format!("{error:#}"))?;
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(plan.limits.memory_bytes)
            .instances(8)
            .tables(16)
            .memories(4)
            .trap_on_grow_failure(true)
            .build();
        let mut builder = WasiCtxBuilder::new();
        builder
            .stdout(stdout_pipe.clone())
            .stderr(stderr_pipe.clone());
        if let Some(encoded) = &plan.stdin_base64 {
            let input = base64::engine::general_purpose::STANDARD.decode(encoded).map_err(|_| "stdinBase64 is invalid")?;
            builder.stdin(MemoryInputPipe::new(input));
        }
        let mut store = Store::new(
            &engine,
            WorkerState {
                ctx: builder.build(),
                http_ctx: WasiHttpCtx::new(),
                http_hooks: http_function::DenyOutboundHttp,
                table: ResourceTable::new(),
                limits,
            },
        );
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(plan.limits.fuel)
            .map_err(|error| format!("{error:#}"))?;
        store.set_epoch_deadline(1);
        store.epoch_deadline_trap();

        let (cancel_tx, cancel_rx) = mpsc::channel();
        let timer_engine = engine.clone();
        let timeout = Duration::from_millis(plan.limits.timeout_ms);
        let timer = thread::spawn(move || {
            if cancel_rx.recv_timeout(timeout).is_err() {
                timer_engine.increment_epoch();
            }
        });

        let invocation = if plan.workload.kind == "command" {
            (|| {
                let command = Command::instantiate(&mut store, &component, &linker)
                    .map_err(|error| format!("{error:#}"))?;
                let outcome = command
                    .wasi_cli_run()
                    .call_run(&mut store)
                    .map_err(|error| format!("{error:#}"))?;
                Ok(if outcome.is_ok() { 0 } else { 1 })
            })()
        } else {
            let request = plan
                .request
                .as_ref()
                .expect("HTTP request presence was validated");
            let response = http_function::invoke(
                &mut store,
                &component,
                &linker,
                request,
                http_bounds(&plan)?,
            )?;
            http_response = Some(response);
            Ok(0)
        };
        let _ = cancel_tx.send(());
        let _ = timer.join();
        invocation
    })();

    let (outcome, exit_code, reason) = match result {
        Ok(0) => ("succeeded", 0, None),
        Ok(code) => (
            "failed",
            code,
            Some("component returned failure".to_string()),
        ),
        Err(error) => (classify(&error), 1, Some(error)),
    };
    ExecutionReceipt {
        schema: RECEIPT_SCHEMA,
        receipt_id: format!("receipt:{}", plan.invocation_id),
        invocation_id: plan.invocation_id,
        started_at,
        finished_at: now(),
        duration_ms: started.elapsed().as_millis(),
        artifact_digest: digest,
        engine: "wasmtime-embedded",
        engine_version: ENGINE_VERSION,
        wasi: plan.engine.wasi,
        isolation_class: plan.isolation_class,
        outcome,
        exit_code,
        reason,
        stdout: String::from_utf8_lossy(&stdout_pipe.contents()).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_pipe.contents()).into_owned(),
        output_truncated: false,
        policy_digest: policy,
        limits: ReceiptLimits {
            timeout_ms: plan.limits.timeout_ms,
            memory_bytes: plan.limits.memory_bytes,
            fuel: plan.limits.fuel,
            max_output_bytes: plan.limits.max_output_bytes,
            max_request_headers: plan.limits.max_request_headers,
            max_request_header_bytes: plan.limits.max_request_header_bytes,
            max_request_body_bytes: plan.limits.max_request_body_bytes,
            max_response_headers: plan.limits.max_response_headers,
            max_response_header_bytes: plan.limits.max_response_header_bytes,
            max_response_body_bytes: plan.limits.max_response_body_bytes,
        },
        capabilities_granted: plan.capabilities.granted,
        import_inventory,
        containment: containment_report,
        http_response,
    }
}

fn version_descriptor() -> serde_json::Value {
    serde_json::json!({
        "schema": "sandbox.wasm.worker-version/v1",
        "version": env!("CARGO_PKG_VERSION"),
        "engine": "wasmtime-embedded",
        "engineVersion": ENGINE_VERSION,
        "wasi": { "0.2": "supported", "0.3": "experimental-not-admitted" },
        "httpFunctions": {
            "status": "supported",
            "world": "wasi:http/proxy@0.2",
            "handler": "wasi:http/incoming-handler@0.2",
            "requiredCrate": "wasmtime-wasi-http = 47.0.2",
            "dependencyState": "locked-offline",
            "capability": "wasm-http-function-v1",
            "outboundNetwork": "deny",
            "hostBinding": "wasmtime-wasi-http-p2",
            "compatibilityAdapter": "none"
        },
        "containment": {
            "windows": "restricted-primary-token-empty-environment-verified-job-and-process-mitigations",
            "linux": "verified-no-new-privileges-rlimits-and-seccomp-with-read-only-launcher-boundary-detection"
        }
    })
}

fn read_framed_plan() -> Result<String, String> {
    let mut input=std::io::stdin().lock();
    let mut prefix=[0u8; 4];
    input.read_exact(&mut prefix).map_err(|_|"missing plan length")?;
    let n=u32::from_be_bytes(prefix);
    if n==0 || u64::from(n)>MAX_PLAN_BYTES {return Err("invalid plan length".into());}
    let mut bytes=vec![0;n as usize];
    input.read_exact(&mut bytes).map_err(|_|"truncated plan")?;
    String::from_utf8(bytes).map_err(|_|"invalid plan encoding".into())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["version"] {
        println!("{}", version_descriptor());
        return;
    }
    #[cfg(windows)]
    let mut args = args;
    #[cfg(windows)]
    {
        if containment::is_restricted_child(&args) {
            args.remove(0);
        } else if (args.len() == 3 && args[0] == "run" && args[1] == "--plan") || args == ["plugin-isolated"] {
            // A busy exit occurs only before creating any guest. The process
            // slot lives through the child wait, including all cleanup.
            let _capacity = if args == ["plugin-isolated"] {
                match launch_gate::acquire() {
                    Ok(Some(slot)) => Some(slot),
                    Ok(None) => std::process::exit(123),
                    Err(_) => std::process::exit(2),
                }
            } else { None };
            match containment::launch_restricted_child(&args) {
                Ok(exit_code) => { drop(_capacity); std::process::exit(exit_code as i32) },
                Err(error) => {
                    eprintln!("restricted worker launch failed: {error}");
                    std::process::exit(2);
                }
            }
        }
    }
    #[cfg(windows)]
    if args == ["plugin-isolated"] {
        if let Err(reason)=isolated_plugins::serve_windows(){
            eprintln!("{reason}"); std::process::exit(2);
        }
        return;
    }
    #[cfg(target_os = "linux")]
    if args == ["plugins-isolated"] {
        if let Err(msg) = isolated_plugins::serve() {
            eprintln!("{msg}");
            std::process::exit(2);
        }
        return;
    }
    let strict_linux = cfg!(target_os = "linux") && args == ["run-isolated"];
    if !strict_linux && (args.len() != 3 || args[0] != "run" || args[1] != "--plan") {
        eprintln!("usage: sandbox-wasm-worker run --plan <absolute-plan.json>");
        std::process::exit(2);
    }
    let plan_path = if strict_linux { PathBuf::from("/in-memory-plan") } else { PathBuf::from(&args[2]) };
    let result = (if strict_linux { read_framed_plan() } else { read_plan(&plan_path) }).and_then(|json| {
        serde_json::from_str::<WorkerPlan>(&json)
            .map_err(|error| format!("plan parse failed: {error}"))
    });
    match result {
        Ok(plan) => {
            let receipt = execute(plan, &plan_path, strict_linux);
            let exit_code = if receipt.outcome == "succeeded" { 0 } else { 1 };
            println!(
                "{}",
                serde_json::to_string(&receipt).expect("serialize receipt")
            );
            std::process::exit(exit_code);
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::process::Command as ProcessCommand;

    fn bounded_plan() -> WorkerPlan {
        WorkerPlan {
            schema: PLAN_SCHEMA.to_string(),
            invocation_id: "00000000-0000-4000-8000-000000000000".to_string(),
            created_at: "2026-08-08T00:00:00Z".to_string(),
            artifact: Artifact {
                path: PathBuf::from(r"C:\fixture.wasm"),
                digest: format!("sha256:{}", "0".repeat(64)),
                bytes: 8,
            },
            workload: Workload {
                kind: "command".to_string(),
                profile: "ai-untrusted".to_string(),
            },
            engine: EngineContract {
                name: "wasmtime".to_string(),
                embedding: "rust-library".to_string(),
                wasi: "0.2".to_string(),
            },
            isolation_class: "wasm-hardened-process".to_string(),
            limits: Limits {
                timeout_ms: 1,
                memory_bytes: 1_048_576,
                fuel: 1_000,
                max_output_bytes: 1_024,
                max_request_headers: None,
                max_request_header_bytes: None,
                max_request_body_bytes: None,
                max_response_headers: None,
                max_response_header_bytes: None,
                max_response_body_bytes: None,
            },
            capabilities: Capabilities {
                requested: vec![],
                granted: vec![],
            },
            request: None,
            stdin_base64: None,
        }
    }

    #[test]
    fn classifies_limits_without_hiding_failures() {
        assert_eq!(classify("all fuel consumed"), "fuel_exhausted");
        assert_eq!(classify("epoch deadline reached"), "timed_out");
        assert_eq!(classify("component import missing"), "rejected");
    }

    #[test]
    fn approved_stdin_is_bounded_canonical_utf8_and_command_only() {
        let mut plan = bounded_plan();
        let path = Path::new(if cfg!(windows) { r"C:\fixture-plan.json" } else { "/fixture-plan.json" });
        plan.artifact.path = PathBuf::from(if cfg!(windows) { r"C:\fixture.wasm" } else { "/fixture.wasm" });
        plan.stdin_base64 = Some(base64::engine::general_purpose::STANDARD.encode("hello 한글"));
        assert!(validate_plan_structure(&plan, path).is_ok());
        plan.stdin_base64 = Some(base64::engine::general_purpose::STANDARD.encode(vec![b'x'; 65537]));
        assert!(validate_plan_structure(&plan, path).is_err());
        plan.stdin_base64 = Some(base64::engine::general_purpose::STANDARD.encode([255]));
        assert!(validate_plan_structure(&plan, path).is_err());
        plan.stdin_base64 = Some("eA==".into());
        plan.workload.kind = "function".into();
        assert!(validate_plan_structure(&plan, path).is_err());
    }

    #[test]
    fn digest_is_content_addressed() {
        assert_eq!(
            sha256(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn version_distinguishes_standard_host_binding_from_compatibility_adapters() {
        let descriptor = version_descriptor();
        let http = descriptor
            .get("httpFunctions")
            .and_then(serde_json::Value::as_object)
            .expect("HTTP function descriptor");
        assert_eq!(
            http.get("status").and_then(serde_json::Value::as_str),
            Some("supported")
        );
        assert_eq!(
            http.get("hostBinding").and_then(serde_json::Value::as_str),
            Some("wasmtime-wasi-http-p2")
        );
        assert_eq!(
            http.get("compatibilityAdapter")
                .and_then(serde_json::Value::as_str),
            Some("none")
        );
        assert!(!http.contains_key("adapter"));
    }

    #[test]
    fn rejects_resource_bounds_before_containment() {
        let mut plan = bounded_plan();
        validate_resource_bounds(&plan).expect("minimum bounds are admitted");

        plan.limits.memory_bytes = 1_048_575;
        assert!(
            validate_resource_bounds(&plan)
                .unwrap_err()
                .contains("memoryBytes")
        );
        plan = bounded_plan();
        plan.limits.timeout_ms = 300_001;
        assert!(
            validate_resource_bounds(&plan)
                .unwrap_err()
                .contains("timeoutMs")
        );
        plan = bounded_plan();
        plan.limits.fuel = 999;
        assert!(
            validate_resource_bounds(&plan)
                .unwrap_err()
                .contains("fuel")
        );
        plan = bounded_plan();
        plan.limits.max_output_bytes = 16_777_217;
        assert!(
            validate_resource_bounds(&plan)
                .unwrap_err()
                .contains("maxOutputBytes")
        );
        plan = bounded_plan();
        plan.artifact.bytes = MAX_ARTIFACT_BYTES + 1;
        assert!(
            validate_resource_bounds(&plan)
                .unwrap_err()
                .contains("artifact bytes")
        );
    }

    #[test]
    fn rejects_http_functions_without_a_request_envelope() {
        let mut plan = bounded_plan();
        plan.workload.kind = "function".to_string();
        plan.limits.max_request_headers = Some(16);
        plan.limits.max_request_header_bytes = Some(4_096);
        plan.limits.max_request_body_bytes = Some(4_096);
        plan.limits.max_response_headers = Some(16);
        plan.limits.max_response_header_bytes = Some(4_096);
        plan.limits.max_response_body_bytes = Some(4_096);
        let error = validate_plan_structure(&plan, Path::new(r"C:\plan.json"))
            .expect_err("HTTP function request must be explicit");
        assert!(error.contains("require a request envelope"));
    }

    #[test]
    fn invokes_checked_in_standard_wasi_http_proxy_fixture() {
        let fixture_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("wasi-http-ok");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let build = ProcessCommand::new(cargo)
            .args([
                "build",
                "--manifest-path",
                fixture_root
                    .join("Cargo.toml")
                    .to_str()
                    .expect("fixture path"),
                "--target",
                "wasm32-wasip2",
                "--release",
                "--locked",
                "--offline",
            ])
            .status()
            .expect("start fixture build");
        assert!(build.success(), "locked offline HTTP fixture build failed");
        let fixture = fixture_root
            .join("target")
            .join("wasm32-wasip2")
            .join("release")
            .join("sandbox_wasi_http_ok_fixture.wasm");

        let mut config = Config::new();
        config.wasm_component_model(true);
        config.consume_fuel(true);
        config.epoch_interruption(true);
        let engine = Engine::new(&config).expect("HTTP fixture engine");
        let component = Component::from_file(&engine, &fixture).expect("HTTP fixture component");
        let inventory = admission::inventory(&component, &engine, true);
        inventory.enforce().unwrap_or_else(|error| {
            panic!(
                "HTTP fixture imports were denied: {error}; {:?}",
                inventory.denied
            )
        });

        let mut linker = Linker::<WorkerState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker).expect("WASI P2 imports");
        wasmtime_wasi_http::p2::add_only_http_to_linker_sync(&mut linker)
            .expect("WASI HTTP imports");
        let limits = StoreLimitsBuilder::new()
            .memory_size(64 * 1024 * 1024)
            .instances(8)
            .tables(16)
            .memories(4)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            &engine,
            WorkerState {
                ctx: WasiCtxBuilder::new().build(),
                http_ctx: WasiHttpCtx::new(),
                http_hooks: http_function::DenyOutboundHttp,
                table: ResourceTable::new(),
                limits,
            },
        );
        store.limiter(|state| &mut state.limits);
        store.set_fuel(50_000_000).expect("fixture fuel");
        store.set_epoch_deadline(1);
        store.epoch_deadline_trap();

        let request = http_function::HttpRequestEnvelope {
            schema: http_function::REQUEST_SCHEMA.into(),
            request_id: "rust-host-e2e".into(),
            method: "POST".into(),
            scheme: "https".into(),
            authority: "sandbox.invalid".into(),
            path_with_query: "/fixture".into(),
            headers: BTreeMap::from([("content-type".into(), "text/plain".into())]),
            body_base64: "aGVsbG8=".into(),
        };
        let response = http_function::invoke(
            &mut store,
            &component,
            &linker,
            &request,
            http_function::HttpBounds {
                max_request_headers: 16,
                max_request_header_bytes: 4_096,
                max_request_body_bytes: 4_096,
                max_response_headers: 16,
                max_response_header_bytes: 4_096,
                max_response_body_bytes: 4_096,
            },
        )
        .expect("standard wasi:http/proxy invocation");
        assert_eq!(response.schema, http_function::RESPONSE_SCHEMA);
        assert_eq!(response.request_id, "rust-host-e2e");
        assert_eq!(response.status, 200);
        assert_eq!(response.body_base64, "c2FuZGJveC13YXNpLWh0dHAtb2s=");
        assert_eq!(response.body_bytes, 20);
        assert_eq!(
            response.body_digest,
            "sha256:e65880000be83fc34129803ec765b076941b8c3210752231218f00bd59e0cfe3"
        );
    }
}
