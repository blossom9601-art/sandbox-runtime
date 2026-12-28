//! WASI 0.3.0 HTTP process. Legacy SDK experiments and bounded jobs use distinct contracts.
#[path = "../../src/containment.rs"]
mod containment;
mod inspect;
mod command;
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};
use wasmtime::component::{Component, Linker, Resource, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_http::p3::bindings::http::types::ErrorCode;
use wasmtime_wasi_http::p3::{Request, Response, bindings::Service};
use wasmtime_wasi_http::{
    Error, RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks, WasiHttpView,
};
const PROFILE: &str = "wasi-0.3.0-http-experimental";
const JOB_PROFILE: &str = "wasi-0.3.0-http-job";
const MAX_ARTIFACT: u64 = 32 * 1024 * 1024;
fn descriptor() -> Result<Value> {
    let mut config = Config::new();
    config.wasm_component_model_async(true);
    let engine = Engine::new(&config)?;
    let _linker = host_linker(&engine)?;
    // Matches add_to_linker modules in the pinned SDK. Filesystem/network interfaces
    // being linkable grants no authority: context/preopens/hooks still deny access.
    let groups = [
        (
            "cli",
            "exit environment stdin stdout stderr terminal-input terminal-output terminal-stdin terminal-stdout terminal-stderr",
        ),
        ("clocks", "types monotonic-clock system-clock"),
        ("filesystem", "types preopens"),
        ("random", "random insecure insecure-seed"),
        ("sockets", "types ip-name-lookup"),
        ("http", "types client handler"),
    ];
    let mut interfaces = vec![];
    for (package, names) in groups {
        for name in names.split_whitespace() {
            interfaces.push(json!({"name":format!("wasi:{package}/{name}"), "version":"0.3.0", "direction":"import"}));
        }
    }
    interfaces.push(json!({"name":"wasi:http/handler", "version":"0.3.0", "direction":"export"}));
    interfaces.push(json!({"name":"wasi:cli/run","version":"0.3.0","direction":"export"}));
    // Mixed P2 standard-library imports observed and executed in our Rust P3 fixture.
    for name in [
        "wasi:io/poll",
        "wasi:io/error",
        "wasi:io/streams",
        "wasi:cli/environment",
        "wasi:cli/exit",
        "wasi:cli/stdin",
        "wasi:cli/stdout",
        "wasi:cli/stderr",
        "wasi:cli/terminal-input",
        "wasi:cli/terminal-output",
        "wasi:cli/terminal-stdin",
        "wasi:cli/terminal-stdout",
        "wasi:cli/terminal-stderr",
        "wasi:clocks/wall-clock",
        "wasi:filesystem/types",
        "wasi:filesystem/preopens",
    ] {
        interfaces.push(json!({"name":name,"version":"0.2.6","direction":"import"}));
    }
    Ok(
        json!({"schema":"sandbox.wasm.p3-worker-version/v1", "version":"0.2.0", "engineVersion":"48.0.2", "runtimeProfile":PROFILE, "experimental":true, "defaultEnabled":false, "wasi":{"0.3.0":"command-and-bounded-http-job","0.3.1":"unsupported"}, "interfaces":interfaces, "features":["component-model","async","stream","future"], "profiles":[PROFILE,JOB_PROFILE,command::PROFILE_ID], "authority":{"filesystem":"none","network":"none","environment":"none","secrets":"none"}}),
    )
}
pub fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Plan {
    schema: String,
    runtime_profile: String,
    experimental: bool,
    invocation_id: String,
    artifact: Artifact,
    request: RequestEnvelope,
    timeout_ms: u64,
    memory_bytes: usize,
    fuel: u64,
    max_body_bytes: usize,
    #[serde(default)]
    middleware: Option<Artifact>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    digest: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestEnvelope {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body_base64: String,
}
struct DenyOutbound;
impl WasiHttpHooks for DenyOutbound {
    fn send_request(
        &mut self,
        _: http::Request<WasiBody>,
        _: Option<RequestOptions>,
        _: Box<dyn Future<Output = Result<(), Error>> + Send>,
    ) -> Box<
        dyn Future<
                Output = Result<
                    (
                        http::Response<WasiBody>,
                        Box<dyn Future<Output = Result<(), Error>> + Send>,
                    ),
                    Error,
                >,
            > + Send,
    > {
        Box::new(async { Err(Error::HttpRequestDenied) })
    }
}
struct State {
    table: ResourceTable,
    wasi: WasiCtx,
    http: WasiHttpCtx,
    hooks: DenyOutbound,
    limits: StoreLimits,
    downstream: Option<std::sync::Arc<Service>>,
}
impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}
impl WasiHttpView for State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}
fn open_bounded(path: &Path, limit: u64) -> Result<File> {
    ensure!(path.is_absolute(), "absolute file path required");
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= limit,
        "file identity/type/size rejected"
    );
    let file = File::open(path)?;
    ensure!(
        file.metadata()?.len() == meta.len(),
        "file changed while opening"
    );
    Ok(file)
}
fn read_bounded(file: File, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "file exceeds bound");
    Ok(bytes)
}
fn apply(memory: usize) -> Result<containment::ContainmentReport> {
    let report = containment::apply(memory);
    ensure!(
        report.applied,
        "OS containment required: {:?}",
        report.failure
    );
    Ok(report)
}
fn inspect_file(path: &Path) -> Result<Value> {
    let file = open_bounded(path, MAX_ARTIFACT)?;
    let _containment = apply(256 * 1024 * 1024)?;
    let bytes = read_bounded(file, MAX_ARTIFACT)?;
    let inspection = inspect::inspect(&bytes)?;
    let mut value = serde_json::to_value(&inspection)?;
    if inspection.kind == "component" {
        let mut config = Config::new();
        config.wasm_component_model_async(true);
        let engine = Engine::new(&config)?;
        let component = Component::new(&engine, &bytes)?;
        let linker = host_linker(&engine)?;
        match linker.instantiate_pre(&component) {
            Ok(_) => {
                value["linkerCompatible"] = json!(true);
            }
            Err(error) => {
                value["linkerCompatible"] = json!(false);
                value["linkerError"] = json!(format!("{error:#}"));
            }
        }
    } else {
        value["linkerCompatible"] = json!(false);
        value["linkerError"] =
            json!("P1/core modules require a separate compatibility runtime; not admitted here");
    }
    Ok(value)
}
fn host_linker(engine: &Engine) -> Result<Linker<State>> {
    let mut linker = Linker::<State>::new(engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    wasmtime_wasi::p3::add_to_linker(&mut linker)?;
    wasmtime_wasi_http::p3::add_to_linker(&mut linker)?;
    linker
        .instance("wasi:http/handler@0.3.0")?
        .func_wrap_concurrent("handle", |accessor, (request,): (Resource<Request>,)| {
            Box::pin(async move {
                let (downstream, request) = accessor
                    .with(|mut store| {
                        let downstream = store.data_mut().downstream.clone().context(
                            "middleware requires an explicitly provided downstream component",
                        )?;
                        let request = store.data_mut().table.delete(request)?;
                        Ok::<_, anyhow::Error>((downstream, request))
                    })
                    .map_err(wasmtime::Error::from_anyhow)?;
                let result = downstream.handle(accessor, request).await?;
                let result: Result<Resource<Response>, ErrorCode> = match result {
                    Ok(response) => {
                        Ok(accessor.with(|mut store| store.data_mut().table.push(response))?)
                    }
                    Err(error) => Err(error),
                };
                Ok((result,))
            })
        })?;
    Ok(linker)
}
fn encode_headers(headers: &http::HeaderMap) -> Result<Vec<(String, String)>> {
    ensure!(headers.len() <= 64, "HTTP headers exceed count bound");
    let mut total = 0usize;
    let mut result = vec![];
    for (name, value) in headers {
        total += name.as_str().len() + value.as_bytes().len();
        ensure!(total <= 16384, "HTTP headers exceed byte bound");
        result.push((name.to_string(), value.to_str()?.to_string()));
    }
    Ok(result)
}
async fn invoke(
    store: &mut Store<State>,
    component: &Component,
    middleware: Option<&Component>,
    linker: &Linker<State>,
    request: http::Request<Full<Bytes>>,
    max: usize,
) -> Result<Value> {
    let mut service = Service::instantiate_async(&mut *store, component, linker).await?;
    if let Some(middleware) = middleware {
        store.data_mut().downstream = Some(std::sync::Arc::new(service));
        service = Service::instantiate_async(&mut *store, middleware, linker).await?;
    }
    let (request, io) = Request::from_http(&mut store.data_mut().hooks, request);
    let response = store.run_concurrent(async |accessor| {
        let (result, ()) = tokio::try_join!(async {
            let response = service.handle(accessor, request).await?.map_err(|err| anyhow::anyhow!("guest HTTP error: {err:?}"))?;
            let response = accessor.with(|store| response.into_http(store, async { Ok(()) }))?;
            let (parts, mut body) = response.into_parts();
            let headers = encode_headers(&parts.headers)?;
            let mut output = Vec::new(); let mut trailers = vec![];
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                if let Some(data) = frame.data_ref() {
                    ensure!(output.len().checked_add(data.len()).is_some_and(|n| n <= max), "HTTP response body exceeds bound"); output.extend_from_slice(data);
                }
                if let Some(fields) = frame.trailers_ref() { trailers = encode_headers(fields)?; }
            }
            Ok::<_, anyhow::Error>(json!({"status":parts.status.as_u16(), "headers":headers, "trailers":trailers, "bodyBase64":base64::engine::general_purpose::STANDARD.encode(&output), "bodyBytes":output.len(), "bodyDigest":digest(&output)}))
        }, async { io.await.map_err(anyhow::Error::from) })?;
        Ok::<_, anyhow::Error>(result)
    }).await??;
    Ok(response)
}
fn run(plan_path: &Path) -> Result<Value> {
    let raw = read_bounded(open_bounded(plan_path, 3 * 1024 * 1024)?, 3 * 1024 * 1024)?;
    #[derive(Deserialize)]
    struct Kind { schema: String }
    if serde_json::from_slice::<Kind>(&raw)?.schema == "sandbox.wasm.cli-command/v1" {
        return command::execute(serde_json::from_slice(&raw)?);
    }
    let plan: Plan = serde_json::from_slice(&raw)?;
    let job = plan.schema == "sandbox.wasm.http-job/v1" && plan.runtime_profile == JOB_PROFILE;
    if job {
        ensure!(!plan.experimental && plan.middleware.is_none()
            && plan.request.method == "POST" && plan.request.headers.is_empty()
            && plan.request.path == "/step" && plan.max_body_bytes <= 65536,
            "bounded job must be a headerless POST /step without middleware");
    }
    ensure!(job || (plan.schema == "sandbox.wasm.p3-plan/v1"
            && plan.runtime_profile == PROFILE
            && plan.experimental),
        "P3 requires explicit experimental profile opt-in"
    );
    ensure!(
        (1..=30000).contains(&plan.timeout_ms)
            && (16 * 1024 * 1024..=256 * 1024 * 1024).contains(&plan.memory_bytes),
        "invalid time/memory limit"
    );
    ensure!(
        (1000..=100_000_000).contains(&plan.fuel)
            && (1..=1024 * 1024).contains(&plan.max_body_bytes),
        "invalid fuel/body limit"
    );
    ensure!(
        plan.invocation_id.len() <= 100,
        "invalid invocation identity"
    );
    let file = open_bounded(&plan.artifact.path, MAX_ARTIFACT)?;
    let middleware_file = plan
        .middleware
        .as_ref()
        .map(|artifact| open_bounded(&artifact.path, MAX_ARTIFACT))
        .transpose()?;
    let containment = apply(plan.memory_bytes)?;
    let bytes = read_bounded(file, MAX_ARTIFACT)?;
    ensure!(
        digest(&bytes) == plan.artifact.digest,
        "artifact digest changed"
    );
    let inspection = inspect::inspect(&bytes)?;
    inspect::admit_p3(&inspection)?;
    if job {
        ensure!(!inspection.imports.iter().any(|name| name.starts_with("wasi:http/handler@")),
            "HTTP job requires a service, not middleware");
    }
    let middleware_bytes = middleware_file
        .map(|f| read_bounded(f, MAX_ARTIFACT))
        .transpose()?;
    if let (Some(bytes), Some(artifact)) = (&middleware_bytes, &plan.middleware) {
        ensure!(
            digest(bytes) == artifact.digest,
            "middleware digest changed"
        );
        let meta = inspect::inspect(bytes)?;
        inspect::admit_p3(&meta)?;
        ensure!(
            meta.imports.iter().any(|v| v == "wasi:http/handler@0.3.0"),
            "middleware must import downstream HTTP handler"
        );
    }
    ensure!(
        plan.request.path.starts_with('/')
            && !plan.request.path.starts_with("//")
            && plan.request.path.len() <= 4096,
        "request path rejected"
    );
    ensure!(plan.request.headers.len() <= 64, "too many request headers");
    let body = base64::engine::general_purpose::STANDARD.decode(&plan.request.body_base64)?;
    ensure!(
        body.len() <= plan.max_body_bytes,
        "request body exceeds bound"
    );
    let mut request = http::Request::builder()
        .method(plan.request.method.as_str())
        .uri(format!("http://sandbox.local{}", plan.request.path));
    let mut header_bytes = 0usize;
    for (name, value) in &plan.request.headers {
        header_bytes += name.len() + value.len();
        ensure!(header_bytes <= 16384, "request headers exceed bound");
        ensure!(
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "host"
                    | "connection"
                    | "transfer-encoding"
            ),
            "sensitive or transport header rejected"
        );
        request = request.header(name, value);
    }
    let request = request.body(Full::new(Bytes::from(body)))?;
    let engine = job_engine()?;
    let component = Component::new(&engine, &bytes)?;
    let middleware = middleware_bytes
        .map(|bytes| Component::new(&engine, bytes))
        .transpose()?;
    let linker = host_linker(&engine)?;
    let mut value = dispatch(&engine, &component, middleware.as_ref(), &linker, request,
        plan.memory_bytes, plan.fuel, plan.timeout_ms, plan.max_body_bytes)?;
    value.as_object_mut().context("response must be object")?.extend(json!({"schema":"sandbox.wasm.p3-http-result/v1", "outcome":"succeeded", "invocationId":plan.invocation_id, "runtimeProfile":PROFILE, "engineVersion":"48.0.2", "experimental":true, "middlewareDigest":plan.middleware.map(|a|a.digest), "containment":containment, "inspection":inspection}).as_object().unwrap().clone());
    if job {
        value["schema"] = json!("sandbox.wasm.http-job-result/v1");
        value["runtimeProfile"] = json!(JOB_PROFILE);
        value.as_object_mut().unwrap().remove("experimental");
    }
    Ok(value)
}
fn job_engine() -> Result<Engine> {
    let mut config = Config::new();
    config.wasm_component_model(true).wasm_component_model_async(true)
        .consume_fuel(true).epoch_interruption(true);
    Ok(Engine::new(&config)?)
}

// Compiled code is immutable. No Store, guest instance, WASI handles, timer,
// fuel, response buffer or Tokio runtime survives an invocation.
fn dispatch(engine: &Engine, component: &Component, middleware: Option<&Component>,
    linker: &Linker<State>, request: http::Request<Full<Bytes>>,
    memory: usize, fuel: u64, timeout: u64, max_body: usize) -> Result<Value> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(memory)
        .instances(8)
        .tables(16)
        .memories(4)
        .trap_on_grow_failure(true)
        .build();
    let mut http = WasiHttpCtx::new();
    http.set_field_size_limit(16384);
    let mut table = ResourceTable::new();
    table.set_max_capacity(256);
    let state = State {
        table,
        wasi: WasiCtxBuilder::new().build(),
        http,
        hooks: DenyOutbound,
        limits,
        downstream: None,
    };
    let mut store = Store::new(engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(fuel)?;
    store.set_epoch_deadline(1);
    store.epoch_deadline_trap();
    let (done_tx, done_rx) = mpsc::channel();
    let timer_engine = engine.clone();
    let deadline = Duration::from_millis(timeout);
    let timer = std::thread::spawn(move || {
        if done_rx.recv_timeout(deadline).is_err() {
            timer_engine.increment_epoch();
        }
    });
    let started = Instant::now();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let result = runtime.block_on(async {
        tokio::time::timeout(
            deadline,
            invoke(
                &mut store,
                component,
                middleware,
                linker,
                request,
                max_body,
            ),
        )
        .await
    });
    let _ = done_tx.send(());
    let _ = timer.join();
    // Dropping only a concurrent call future does not cancel guest tasks; drop its Store.
    drop(store);
    drop(runtime);
    let mut value = match result {
        Ok(value) => value?,
        Err(_) => bail!("P3 execution timed out; Store and runtime dropped"),
    };
    value["durationMs"] = json!(started.elapsed().as_millis());
    value["cancellation"] = json!("store-drop-on-timeout; process-tree-on-host-abort");
    value["cleanup"] = json!("store-runtime-dropped");
    Ok(value)
}

#[cfg(target_os="linux")]
fn serve_job(strict: bool) -> Result<()> {
    const MEMORY: usize = 64 * 1024 * 1024;
    let containment = apply(MEMORY)?;
    if strict {
        ensure!(containment.unavailable_controls.is_empty()
            && containment.controls.contains(&"read-only-service-root-verified"),
            "isolated profile refused: {:?}", containment.unavailable_controls);
    }
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    let mut length = [0u8; 4];
    input.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    ensure!((8..=MAX_ARTIFACT as usize).contains(&size), "invalid component length");
    let mut bytes = vec![0u8; size];
    input.read_exact(&mut bytes)?;
    let mut expected = [0u8; 32];
    input.read_exact(&mut expected)?;
    ensure!(Sha256::digest(&bytes)[..] == expected, "wrong component digest");
    let inspection = inspect::inspect(&bytes)?;
    inspect::admit_p3(&inspection)?;
    ensure!(!inspection.imports.iter().any(|v| v.starts_with("wasi:http/handler@")), "unexpected middleware");
    let start = Instant::now();
    let engine = job_engine()?;
    let component = Component::new(&engine, &bytes)?;
    drop(bytes);
    let linker = host_linker(&engine)?;
    let compile_us = start.elapsed().as_micros();
    for seq in 0..256 {
        if input.read(&mut length[..1])? == 0 { break }
        input.read_exact(&mut length[1..])?;
        let len = u32::from_be_bytes(length) as usize;
        ensure!((1..=65536).contains(&len), "invalid request length");
        let mut id = [0u8;36];
        input.read_exact(&mut id)?;
        let mut data = vec![0u8; len];
        input.read_exact(&mut data)?;
        let request = http::Request::post("http://sandbox.local/step").body(Full::new(Bytes::from(data)))?;
        let mut value = dispatch(&engine,&component,None,&linker,request,MEMORY,50_000_000,5000,65536)?;
        value.as_object_mut().context("invalid result")?.extend(json!({
          "schema":"sandbox.wasm.http-job-result/v1","outcome":"succeeded",
          "runtimeProfile":JOB_PROFILE,"engineVersion":"48.0.2","invocationId":std::str::from_utf8(&id)?,
          "inspection":inspection,"containment":containment,"sequence":seq,
          "compileUs":if seq == 0 {compile_us} else {0},
        }).as_object().unwrap().clone());
        writeln!(output,"{value}")?;
        output.flush()?;
    }
    Ok(())
}
fn main() {
    #[allow(unused_mut)]
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(target_os="linux")]
    if args == ["serve-job"] || args == ["serve-job-isolated"] {
        if let Err(e) = serve_job(args == ["serve-job-isolated"]) {
            eprintln!("{e:#}");
            std::process::exit(2);
        }
        return;
    }
    if args == ["version"] {
        match descriptor() {
            Ok(value) => println!("{value}"),
            Err(error) => {
                eprintln!("{error:#}");
                std::process::exit(2);
            }
        }
        return;
    }
    #[cfg(windows)]
    {
        if containment::is_restricted_child(&args) {
            args.remove(0);
        } else if args.len() == 3 && matches!(args[0].as_str(), "run" | "inspect") {
            match containment::launch_restricted_child(&args) {
                Ok(code) => std::process::exit(code as i32),
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            }
        }
    }
    let result = if args.len() == 3 && args[0] == "inspect" && args[1] == "--artifact" {
        inspect_file(Path::new(&args[2]))
    } else if args.len() == 3 && args[0] == "run" && args[1] == "--plan" {
        run(Path::new(&args[2]))
    } else {
        Err(anyhow::anyhow!(
            "usage: sandbox-wasm-p3-worker inspect --artifact ABS | run --plan ABS"
        ))
    };
    match result {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("{error:#}");
            std::process::exit(2);
        }
    }
}
