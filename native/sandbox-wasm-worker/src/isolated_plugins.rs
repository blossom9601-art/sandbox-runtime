//! One strictly confined Linux supervisor per invocation. Each signed or
//! explicitly granted plugin runs in its own short-lived, single-use child.
use crate::containment;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value,json};
use std::io::{Read,Write};
use wasmtime::{Caller,Config,Engine,Linker,Module,Store,StoreLimits,StoreLimitsBuilder};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    bytes:String, hash:String, grants:Vec<String>, timeout:u32,
    memory:u32, events:Vec<Value>,
}
struct Host { input:Value, calls:u32, output:Vec<Value>, limits:StoreLimits }
const ABI:[&str;8]=["event.read","metrics.read","workload.info","config.read",
    "log.write","event.emit","health.report","output.write"];

fn number(input:&Value,name:&str)->i32{
    input[name].as_i64().and_then(|n|i32::try_from(n).ok()).filter(|n| *n>=0).unwrap_or(-1)
}
fn host(mut caller:Caller<'_,Host>,key:&str,arg:i32)->wasmtime::Result<i32>{
    let h=caller.data_mut();
    h.calls+=1;
    if h.calls>128 {return Err(wasmtime::Error::msg("call limit"));}
    let names:&[&str]=match key{
      "event.read"=>&["code","sequence","exitCode"],
      "metrics.read"=>&["memoryMiB","cpuMillis","pids"],
      "workload.info"=>&["running","allocMiB","readOnly"],
      "config.read"=>&["config"],
      "log.write"|"event.emit"|"health.report"|"output.write"=>{
        if h.output.len()>=16 || !(0..=65535).contains(&arg) || (key=="health.report" && arg>2){
            return Err(wasmtime::Error::msg("output limit"));
        }
        h.output.push(json!({"key":key,"value":arg}));return Ok(0);
      },
      _=>return Err(wasmtime::Error::msg("unknown capability")),
    };
    Ok(names.get(arg as usize).map(|k|number(&h.input,k)).unwrap_or(-1))
}

#[cfg(target_os="linux")]
fn deadline(ms:u32)->Result<(),String>{
    let timer=libc::itimerval{it_interval:libc::timeval{tv_sec:0,tv_usec:0},
        it_value:libc::timeval{tv_sec:(ms/1000).into(),tv_usec:((ms%1000)*1000).into()}};
    // SAFETY: timer points to a fully initialized local value. Only the isolated child arms it.
    if unsafe{libc::setitimer(libc::ITIMER_REAL,&timer,std::ptr::null_mut())}!=0{return Err("timer".into());}
    Ok(())
}
// The watchdog and the first guest race for a single dispatch decision.
// Only the winner of the pre-dispatch cancellation can report exit 125.
#[cfg(windows)]
static DISPATCH: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(windows)]
fn deadline(ms:u32)->Result<(),String>{
    use std::sync::{OnceLock,mpsc};
    use std::time::Duration;
    static WATCH:OnceLock<mpsc::Sender<u32>>=OnceLock::new();
    let tx=WATCH.get_or_init(||{
        let (tx,rx)=mpsc::channel::<u32>();
        std::thread::spawn(move||{
            let mut limit=Duration::from_secs(5);
            loop{
                match rx.recv_timeout(limit){
                    Ok(n)=>limit=Duration::from_millis(u64::from(n)),
                    Err(mpsc::RecvTimeoutError::Timeout)=>{
                        use std::sync::atomic::Ordering::SeqCst;
                        let before = DISPATCH.compare_exchange(0, 2, SeqCst, SeqCst).is_ok();
                        std::process::exit(if before { 125 } else { 124 });
                    },
                    Err(_)=>break,
                }
            }
        });
        tx
    });
    tx.send(ms).map_err(|_|"watchdog".to_string())
}

// Each Windows request has its own restricted primary token, process and Job Object.
// Only the pre-opened input/output pipes cross this boundary. No WASI linker is exposed.
#[cfg(windows)]
pub fn serve_windows()->Result<(),String>{
    let confinement=containment::apply(64*1024*1024);
    if !confinement.applied||confinement.status!="enforced"||!confinement.unavailable_controls.is_empty(){
        return Err("Windows isolation required".into());
    }
    deadline(5000)?;
    let mut raw=Vec::new();
    std::io::stdin().take(1500001).read_to_end(&mut raw).map_err(|_|"input")?;
    if raw.is_empty()||raw.len()>1500000{return Err("invalid request".into());}
    let started=std::time::Instant::now();
    let mut setup=0_u128;
    let results=execute(&raw,||{
        use std::sync::atomic::Ordering::SeqCst;
        DISPATCH.compare_exchange(0, 1, SeqCst, SeqCst)
            .map_err(|_|"preparation expired".to_string())?;
        setup=started.elapsed().as_micros();
        Ok(())
    })?;
    let mut out=std::io::stdout().lock();
    serde_json::to_writer(&mut out,&json!({"containment":confinement,"results":results,"setupUs":setup})).map_err(|_|"output")?;
    out.flush().map_err(|_|"flush".to_string())
}

fn execute(raw:&[u8], before_guest:impl FnOnce()->Result<(),String>)->Result<Vec<Value>,String>{
    deadline(2000)?;
    let r:Request=serde_json::from_slice(raw).map_err(|_|"bad request")?;
    if !(1..=64).contains(&r.memory)||!(1..=2000).contains(&r.timeout)||r.events.is_empty()||
       r.events.len()>16||r.grants.len()>8{return Err("limits".into());}
    let b=base64::engine::general_purpose::STANDARD.decode(r.bytes).map_err(|_|"encoding")?;
    if b.len()>1048576||crate::sha256(&b)!=r.hash{return Err("digest".into());}
    let mut cfg=Config::new();
    // These modules run once. Trade high-tier code optimisation for lower cold-start latency.
    cfg.cranelift_opt_level(wasmtime::OptLevel::None).consume_fuel(true).memory_reservation(64*1024*1024).memory_guard_size(65536);
    let engine=Engine::new(&cfg).map_err(|_|"engine")?;
    let module=Module::new(&engine,b).map_err(|_|"module")?;
    let mut links=Linker::new(&engine);
    for grant in r.grants{
        let key=ABI.iter().copied().find(|k|*k==grant).ok_or("grant")?;
        links.func_wrap("sandbox",key,move |c:Caller<'_,Host>,v:i32|host(c,key,v)).map_err(|_|"duplicate grant")?;
    }
    // Resolve imports once, under the preparation watchdog. Instantiation,
    // including the module start function, remains inside the event deadline.
    let prepared=links.instantiate_pre(&module);
    before_guest()?;
    let mut results=Vec::new();
    for event in r.events {
        let limits=StoreLimitsBuilder::new().instances(1).tables(1).memories(1).table_elements(1024)
            .memory_size((r.memory as usize)*1048576).build();
        let mut store=Store::new(&engine,Host{input:event,limits,calls:0,output:Vec::new()});
        store.limiter(|h|&mut h.limits);
        store.set_fuel(50_000_000).map_err(|_|"fuel")?;
        let start=std::time::Instant::now();
        deadline(r.timeout)?;
        let result=prepared.as_ref().map_err(|_|wasmtime::Error::msg("link"))
            .and_then(|pre|pre.instantiate(&mut store))
            .and_then(|m|m.get_typed_func::<(),i32>(&mut store,"handle"))
            .and_then(|f|f.call(&mut store,()));
        let elapsed=start.elapsed();
        deadline(2000)?;
        // If the OS descheduled the watchdog, don't commit an over-budget result.
        if elapsed.as_nanos()>=u128::from(r.timeout)*1_000_000 {
            results.push(json!({"ok":false,"reason":"timeout","output":[],"calls":store.data().calls,
                "duration":elapsed.as_secs_f64()*1000.0}));
            break;
        }
        let data=store.data();
        let reason=match result {
          Ok(0)=>None,Ok(_)=>Some("rejected"),
          Err(ref e) if e.downcast_ref::<wasmtime::Trap>()==Some(&wasmtime::Trap::OutOfFuel)=>Some("fuel"),
          Err(_)=>Some("trap"),
        };
        let output=if result.is_ok(){data.output.clone()}else{vec![]};
        results.push(json!({"ok":reason.is_none(),"reason":reason,"output":output,"calls":data.calls,
            "duration":elapsed.as_secs_f64()*1000.0}));
        if reason.is_some(){break;}
    }
    Ok(results)
}

// The supervisor never initializes an engine or starts threads. No module,
// instance, host state or native handles from a previous guest are reused.
#[cfg(target_os="linux")]
fn starved_before_start(alarm:bool, read_ok:bool, bytes:usize, cpu_us:i64, budget:u8)->bool{
    alarm && read_ok && bytes==0 && (0..250_000).contains(&cpu_us) && budget>0
}
#[cfg(target_os="linux")]
fn child(raw:&[u8],budget:&mut u8,can_retry:bool)->Result<Value,String>{
    let mut fds=[0;2];
    // SAFETY: pipe2 writes two valid descriptors; the parent owns only the read end.
    if unsafe{libc::pipe2(fds.as_mut_ptr(),libc::O_CLOEXEC)}!=0{return Err("pipe".into());}
    use std::os::fd::FromRawFd;
    let (rx,mut tx)=unsafe{(std::fs::File::from_raw_fd(fds[0]),std::fs::File::from_raw_fd(fds[1]))};
    // SAFETY: this branch is entered only in the single-threaded, confined supervisor.
    let pid=unsafe{libc::fork()};
    if pid<0{return Err("fork".into());}
    if pid==0{
        drop(rx);
        // SAFETY: guest processing cannot inherit the supervisor's command/response streams.
        unsafe{libc::close(0);libc::close(1);libc::close(2);libc::signal(libc::SIGALRM,libc::SIG_DFL);}
        // One atomic marker must reach the supervisor before any guest can start.
        // No output, trap, event timeout or partially dispatched batch is replayed.
        let success=execute(raw,||tx.write_all(b"G").map_err(|_|"marker".to_string())).ok().is_some_and(|r|serde_json::to_writer(&mut tx,&r).is_ok());
        // SAFETY: never run parent destructors on the forked child path.
        unsafe{libc::_exit(if success{0}else{1})}
    }
    drop(tx);
    let mut buf=Vec::new();
    let read=rx.take(32770).read_to_end(&mut buf);
    let mut status=0;
    // SAFETY: rusage has only numeric fields and is populated by wait4.
    let mut usage:libc::rusage=unsafe{std::mem::zeroed()};
    // SAFETY: wait only for this invocation's child; status is a valid writable integer.
    loop{
        if unsafe{libc::wait4(pid,&mut status,0,&mut usage)}==pid{break;}
        if std::io::Error::last_os_error().kind()!=std::io::ErrorKind::Interrupted{return Err("wait".into());}
    }
    let alarm=libc::WIFSIGNALED(status)&&libc::WTERMSIG(status)==libc::SIGALRM;
    let micros=|v:libc::timeval| v.tv_sec as i64*1_000_000+v.tv_usec as i64;
    let cpu=micros(usage.ru_utime)+micros(usage.ru_stime);
    if can_retry && starved_before_start(alarm,read.is_ok(),buf.len(),cpu,*budget){
        *budget-=1;
        return child(raw,budget,false);
    }
    if read.is_err()||buf.first()!=Some(&b'G')||buf.len()>32769||!libc::WIFEXITED(status)||libc::WEXITSTATUS(status)!=0{
        let reason=if alarm{"timeout"}else{"worker failure"};
        return Ok(json!([{"ok":false,"reason":reason,"stage":if buf.is_empty(){"setup"}else{"guest"},"output":[]}]));
    }
    serde_json::from_slice(&buf[1..]).map_err(|_|"invalid response".into())
}
#[cfg(target_os="linux")]
pub fn serve()->Result<(),String>{
    let confinement=containment::apply(64*1024*1024);
    if !confinement.applied || confinement.status!="enforced" || !confinement.unavailable_controls.is_empty(){
        return Err(format!("Isolation required: {:?}",confinement.unavailable_controls));
    }
    let mut input=std::io::stdin().lock();
    let mut output=std::io::stdout().lock();
    let mut total=0;
    let mut jobs=Vec::new();
    let mut budget=2u8;
    for _ in 0..=128{
        let mut header=[0u8;4];
        input.read_exact(&mut header).map_err(|_|"truncated frame")?;
        let len=u32::from_be_bytes(header) as usize;
        if len==0 {
            let msg=json!({"containment":confinement,"jobs":jobs});
            serde_json::to_writer(&mut output,&msg).map_err(|_|"response")?;
            return output.flush().map_err(|_|"flush".into());
        }
        total+=len;
        if len>1500000||total>16*1024*1024||jobs.len()>=128{return Err("batch limit".into());}
        let mut raw=vec![0;len];input.read_exact(&mut raw).map_err(|_|"truncated body")?;
        let start=std::time::Instant::now();
        let before=budget;
        let mut results=child(&raw,&mut budget,true)?;
        if before!=budget { results[0]["setupRetries"]=json!(1); }
        jobs.push(json!({"results":results,"elapsedMs":start.elapsed().as_secs_f64()*1000.0}));
    }
    Err("unterminated batch".into())
}

#[cfg(all(test,target_os="linux"))]
#[test]
fn only_starved_preparation_is_retryable(){
    assert!(starved_before_start(true,true,0,249_999,1));
    for (alarm,ok,n,t,b) in [(false,true,0,1,1),(true,false,0,1,1),(true,true,1,0,1),
        (true,true,120,0,1),(true,true,0,250_000,1),(true,true,0,1,0)]{
        assert!(!starved_before_start(alarm,ok,n,t,b));
    }
}
