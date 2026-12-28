//! A separate CLI entry point. Never coerce HTTP plans or P2 exports into commands.
use super::*;
use wasmtime_wasi::p2::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::p3::bindings::Command;

pub const PROFILE_ID: &str = "wasi-0.3.0-command";
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandPlan {
    schema: String,
    runtime_profile: String,
    invocation_id: String,
    artifact: Artifact,
    args: Vec<String>,
    stdin_base64: String,
    timeout_ms: u64,
    memory_bytes: usize,
    fuel: u64,
    max_output_bytes: usize,
}

pub fn execute(plan: CommandPlan) -> Result<Value> {
    ensure!(plan.schema=="sandbox.wasm.cli-command/v1" && plan.runtime_profile==PROFILE_ID,
        "wrong CLI profile");
    ensure!((1..=100).contains(&plan.invocation_id.len()) &&
        (1..=30000).contains(&plan.timeout_ms) &&
        (16*1024*1024..=256*1024*1024).contains(&plan.memory_bytes) &&
        (1000..=100_000_000).contains(&plan.fuel) &&
        (1..=1024*1024).contains(&plan.max_output_bytes), "invalid CLI limits");
    ensure!(plan.args.len()<=128 && plan.args.iter().all(|s|!s.contains('\0')) &&
        plan.args.iter().map(String::len).sum::<usize>()<=32768,"invalid command arguments");
    let input=base64::engine::general_purpose::STANDARD.decode(&plan.stdin_base64)?;
    ensure!(input.len()<=1024*1024,"invalid stdin");
    let file=open_bounded(&plan.artifact.path, MAX_ARTIFACT)?;
    let containment=apply(plan.memory_bytes)?;
    let bytes=read_bounded(file, MAX_ARTIFACT)?;
    ensure!(digest(&bytes)==plan.artifact.digest,"artifact digest changed");
    let inspection=inspect::inspect(&bytes)?;
    inspect::admit_command(&inspection)?;
    let engine=job_engine()?;
    let component=Component::new(&engine, &bytes)?;
    drop(bytes);
    let mut linker=Linker::<State>::new(&engine);
    wasmtime_wasi::p2::add_to_linker_async(&mut linker)?;
    wasmtime_wasi::p3::add_to_linker(&mut linker)?;
    let mut table=ResourceTable::new();
    table.set_max_capacity(256);
    // The extra byte makes truncation a failure rather than a successful receipt.
    let stdout=MemoryOutputPipe::new(plan.max_output_bytes+1);
    let stderr=MemoryOutputPipe::new(plan.max_output_bytes+1);
    let wasi=WasiCtxBuilder::new().arg("component").args(&plan.args)
        .stdin(MemoryInputPipe::new(input)).stdout(stdout.clone()).stderr(stderr.clone()).build();
    let limits=StoreLimitsBuilder::new().memory_size(plan.memory_bytes).instances(12)
        .tables(16).memories(4).trap_on_grow_failure(true).build();
    let mut store=Store::new(&engine,State{table,wasi,http:WasiHttpCtx::new(),
        hooks:DenyOutbound,limits,downstream:None});
    store.limiter(|s|&mut s.limits);
    store.set_fuel(plan.fuel)?;
    store.set_epoch_deadline(1);
    store.epoch_deadline_trap();
    let runtime=tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let start=Instant::now();
    let deadline=Duration::from_millis(plan.timeout_ms);
    let (tx,rx)=mpsc::channel();
    let timer=std::thread::spawn(move || {
        if rx.recv_timeout(deadline).is_err() { engine.increment_epoch(); }
    });
    let result=runtime.block_on(async {
        tokio::time::timeout(deadline,async {
            let cmd=Command::instantiate_async(&mut store,&component,&linker).await?;
            let code=store.run_concurrent(async move |s| cmd.wasi_cli_run().call_run(s).await).await;
            match code {
                Ok(Ok(Ok(())))=>Ok(()),
                Ok(Ok(Err(())))=>bail!("CLI guest returned failure"),
                Ok(Err(e))|Err(e) if e.downcast_ref::<wasmtime_wasi::I32Exit>().is_some_and(|x|x.0==0)=>Ok(()),
                Ok(Err(e))|Err(e)=>Err(anyhow::Error::from(e)),
            }
        }).await
    });
    let _=tx.send(());
    let _=timer.join();
    drop(store);
    drop(runtime);
    result.context("WASI command timed out")??;
    let out=stdout.contents();
    let err=stderr.contents();
    ensure!(out.len()+err.len()<=plan.max_output_bytes,"output exceeds limit");
    Ok(json!({"schema":"sandbox.wasm.cli-command-result/v1","runtimeProfile":PROFILE_ID,
        "engineVersion":"48.0.2","outcome":"succeeded","invocationId":plan.invocation_id,
        "inspection":inspection,"containment":containment,"durationMs":start.elapsed().as_millis(),
        "stdoutBase64":base64::engine::general_purpose::STANDARD.encode(out),
        "stderrBase64":base64::engine::general_purpose::STANDARD.encode(err),"exitCode":0}))
}
