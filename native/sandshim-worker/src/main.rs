use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
#[cfg(target_os = "linux")]
use std::io::BufReader;
use std::io::{self, BufRead, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::thread::JoinHandle;
#[cfg(target_os = "linux")]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PLAN_SCHEMA: &str = "sandbox.native.shim-worker-plan/v1";
const STATE_SCHEMA: &str = "sandbox.native.shim-worker-state/v1";
const RESULT_SCHEMA: &str = "sandbox.native.shim-worker-result/v1";
const MAX_PLAN_BYTES: u64 = 64 * 1024;
const MAX_CGROUP_FILE_BYTES: u64 = 64 * 1024;
const MIN_LOG_BYTES: u64 = 64 * 1024;
const MAX_LOG_BYTES: u64 = 1024 * 1024 * 1024;
const TERMINAL_PLAN_SCHEMA: &str = "sandbox.native.terminal-worker-plan/v1";
const TERMINAL_RESULT_SCHEMA: &str = "sandbox.native.terminal-worker-result/v1";
const TERMINAL_EVENT_SCHEMA: &str = "sandbox.native.terminal-worker-event/v1";
const MAX_TERMINAL_PLAN_BYTES: u64 = 64 * 1024;
const MIN_TERMINAL_FRAME_BYTES: u64 = 4 * 1024;
const MAX_TERMINAL_FRAME_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_TERMINAL_STDIN_BYTES: usize = 64 * 1024;
const MAX_TERMINAL_PROCESS_BYTES: u64 = 1024 * 1024;
const MAX_UNIX_SOCKET_BYTES: usize = 100;
#[cfg(target_os = "linux")]
const TERMINAL_CHANNEL_DEPTH: usize = 32;
#[cfg(target_os = "linux")]
const TERMINAL_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const TERMINAL_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct WorkerError {
    code: &'static str,
    message: &'static str,
}

impl WorkerError {
    fn new(code: &'static str, message: &'static str) -> Self {
        Self { code, message }
    }
}

impl From<io::Error> for WorkerError {
    fn from(_: io::Error) -> Self {
        Self::new("SANDSHIM_WORKER_IO_FAILED", "sandshim worker I/O failed")
    }
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct WorkerPlan {
    schema: String,
    container_id: String,
    runtime_generation: String,
    state_root: PathBuf,
    crun_executable: PathBuf,
    runtime_root: PathBuf,
    bundle_path: PathBuf,
    pid_file: PathBuf,
    state_path: PathBuf,
    result_path: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    max_log_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkerState<'a> {
    schema: &'static str,
    container_id: &'a str,
    runtime_generation: &'a str,
    status: &'a str,
    worker_pid: u32,
    worker_start_identity: Option<&'a str>,
    container_pid: Option<u32>,
    updated_at_unix_ms: u128,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct WorkerResult<'a> {
    schema: &'static str,
    container_id: &'a str,
    runtime_generation: &'a str,
    status: &'static str,
    exit_code: Option<i32>,
    signal: Option<i32>,
    oom_killed: bool,
    oom_evidence: OomEvidence,
    worker_pid: u32,
    worker_start_identity: Option<&'a str>,
    container_pid: Option<u32>,
    stdout_bytes: u64,
    stderr_bytes: u64,
    started_at_unix_ms: u128,
    finished_at_unix_ms: u128,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ConsoleSize {
    height: u16,
    width: u16,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TerminalPlan {
    schema: String,
    runtime_generation: String,
    session_id: String,
    container_id: String,
    crun_executable: PathBuf,
    runtime_root: PathBuf,
    process_path: PathBuf,
    pid_file: PathBuf,
    console_socket: PathBuf,
    initial_console_size: ConsoleSize,
    max_frame_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TerminalCleanup {
    console_socket_removed: bool,
    pty_closed: bool,
    child_reaped: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TerminalResult<'a> {
    schema: &'static str,
    runtime_generation: &'a str,
    session_id: &'a str,
    stream_id: &'a str,
    container_id: &'a str,
    status: &'static str,
    exit_code: Option<i32>,
    signal: Option<i32>,
    error_code: Option<&'static str>,
    close_sequence: Option<u64>,
    worker_pid: u32,
    worker_start_identity: Option<&'a str>,
    container_pid: Option<u32>,
    received_fd: bool,
    is_tty: bool,
    cleanup: TerminalCleanup,
    started_at_unix_ms: u128,
    finished_at_unix_ms: u128,
}

#[derive(Debug, Deserialize)]
#[cfg(any(target_os = "linux", test))]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum TerminalCommand {
    Stdin {
        sequence: u64,
        data: String,
    },
    Resize {
        sequence: u64,
        console_size: ConsoleSize,
    },
    Close {
        sequence: u64,
    },
}

#[cfg(any(target_os = "linux", test))]
impl TerminalCommand {
    fn sequence(&self) -> u64 {
        match self {
            Self::Stdin { sequence, .. }
            | Self::Resize { sequence, .. }
            | Self::Close { sequence } => *sequence,
        }
    }
}

#[cfg(target_os = "linux")]
enum PtyCommand {
    Stdin(Vec<u8>),
    Resize { sequence: u64, size: ConsoleSize },
    Close { sequence: Option<u64> },
    Invalid(WorkerError),
}

struct TerminalCompletion {
    status: ExitStatus,
    container_pid: u32,
    received_fd: i32,
    close_sequence: Option<u64>,
    cleanup: TerminalCleanup,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct MemoryEvents {
    oom: u64,
    oom_kill: u64,
    oom_group_kill: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct OomEvidence {
    source: &'static str,
    status: &'static str,
    before: Option<MemoryEvents>,
    after: Option<MemoryEvents>,
    oom_kill_delta: Option<u64>,
    oom_group_kill_delta: Option<u64>,
    exit_was_kill_compatible: bool,
}

impl OomEvidence {
    fn unavailable(status: &'static str, exit_was_kill_compatible: bool) -> Self {
        Self {
            source: "cgroup-v2-memory.events",
            status,
            before: None,
            after: None,
            oom_kill_delta: None,
            oom_group_kill_delta: None,
            exit_was_kill_compatible,
        }
    }
}

struct CgroupMemoryMonitor {
    events: File,
    before: MemoryEvents,
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn validate_container_id(value: &str) -> Result<(), WorkerError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().enumerate().all(|(index, byte)| {
            if index == 0 {
                byte.is_ascii_lowercase() || byte.is_ascii_digit()
            } else {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            }
        })
    {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_CONTAINER_ID_INVALID",
            "container ID is invalid",
        ));
    }
    Ok(())
}

fn validate_runtime_generation(value: &str) -> Result<(), WorkerError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'-'))
        })
    {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_GENERATION_INVALID",
            "runtime generation is invalid",
        ));
    }
    Ok(())
}

fn validate_session_id(value: &str) -> Result<(), WorkerError> {
    if value.is_empty()
        || value.len() > 128
        || !value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'.' | b'_' | b'-'))
        })
    {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_SESSION_ID_INVALID",
            "terminal session ID is invalid",
        ));
    }
    Ok(())
}

fn validate_console_size(size: ConsoleSize) -> Result<(), WorkerError> {
    if size.height == 0 || size.width == 0 {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_SIZE_INVALID",
            "terminal console size is invalid",
        ));
    }
    Ok(())
}

fn terminal_result_path(plan: &TerminalPlan) -> Result<PathBuf, WorkerError> {
    let root = plan.process_path.parent().ok_or_else(|| {
        WorkerError::new(
            "SANDSHIM_TERMINAL_PATH_INVALID",
            "terminal session root is missing",
        )
    })?;
    Ok(root.join("result.json"))
}

fn terminal_crun_arguments(plan: &TerminalPlan) -> Vec<&OsStr> {
    vec![
        OsStr::new("--root"),
        plan.runtime_root.as_os_str(),
        OsStr::new("exec"),
        OsStr::new("--process"),
        plan.process_path.as_os_str(),
        OsStr::new("--pid-file"),
        plan.pid_file.as_os_str(),
        OsStr::new("--console-socket"),
        plan.console_socket.as_os_str(),
        OsStr::new(&plan.container_id),
    ]
}

fn validate_terminal_plan(plan: &TerminalPlan) -> Result<PathBuf, WorkerError> {
    if plan.schema != TERMINAL_PLAN_SCHEMA {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_PLAN_SCHEMA_INVALID",
            "terminal worker plan schema is unsupported",
        ));
    }
    validate_runtime_generation(&plan.runtime_generation)?;
    validate_session_id(&plan.session_id)?;
    validate_container_id(&plan.container_id)?;
    validate_console_size(plan.initial_console_size)?;
    if plan.max_frame_bytes < MIN_TERMINAL_FRAME_BYTES
        || plan.max_frame_bytes > MAX_TERMINAL_FRAME_BYTES
    {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_FRAME_LIMIT_INVALID",
            "terminal frame limit is invalid",
        ));
    }
    for candidate in [
        &plan.crun_executable,
        &plan.runtime_root,
        &plan.process_path,
        &plan.pid_file,
        &plan.console_socket,
    ] {
        require_safe_absolute(candidate, "SANDSHIM_TERMINAL_PATH_INVALID")?;
    }
    if !crun_name(&plan.crun_executable) {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_EXECUTABLE_DENIED",
            "terminal worker executable must be crun",
        ));
    }
    let session_root = plan.process_path.parent().ok_or_else(|| {
        WorkerError::new(
            "SANDSHIM_TERMINAL_PATH_INVALID",
            "terminal session root is missing",
        )
    })?;
    if plan.pid_file.parent() != Some(session_root)
        || plan.console_socket.parent() != Some(session_root)
    {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_PATH_ESCAPE",
            "terminal worker path escapes the session root",
        ));
    }
    if plan.console_socket.as_os_str().as_encoded_bytes().len() > MAX_UNIX_SOCKET_BYTES {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_SOCKET_PATH_TOO_LONG",
            "terminal console socket path is too long",
        ));
    }
    let executable = fs::symlink_metadata(&plan.crun_executable)?;
    if !executable.is_file() || executable.file_type().is_symlink() {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_EXECUTABLE_INVALID",
            "crun executable is not a non-symlink regular file",
        ));
    }
    let process_metadata = fs::symlink_metadata(&plan.process_path)?;
    if !process_metadata.is_file()
        || process_metadata.file_type().is_symlink()
        || process_metadata.len() > MAX_TERMINAL_PROCESS_BYTES
    {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_PROCESS_INVALID",
            "terminal OCI process document is missing or too large",
        ));
    }
    let process_bytes = fs::read(&plan.process_path)?;
    let process: Value = serde_json::from_slice(&process_bytes).map_err(|_| {
        WorkerError::new(
            "SANDSHIM_TERMINAL_PROCESS_INVALID",
            "terminal OCI process document is invalid",
        )
    })?;
    if process.get("terminal") != Some(&Value::Bool(true)) {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_TTY_REQUIRED",
            "terminal worker requires an OCI TTY process",
        ));
    }
    let canonical_session_root = fs::canonicalize(session_root)?;
    let canonical_process = fs::canonicalize(&plan.process_path)?;
    if canonical_process.parent() != Some(canonical_session_root.as_path()) {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_PATH_ESCAPE",
            "terminal process path escapes the session root",
        ));
    }
    if plan.pid_file.exists() || plan.console_socket.exists() {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_SESSION_CONFLICT",
            "terminal session already has runtime artifacts",
        ));
    }
    let result_path = terminal_result_path(plan)?;
    if result_path.exists() {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_SESSION_CONFLICT",
            "terminal session already has a result",
        ));
    }
    fs::create_dir_all(&plan.runtime_root)?;
    Ok(result_path)
}

fn read_terminal_plan(path: &Path) -> Result<TerminalPlan, WorkerError> {
    require_safe_absolute(path, "SANDSHIM_TERMINAL_PLAN_PATH_INVALID")?;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_TERMINAL_PLAN_BYTES {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_PLAN_LIMIT",
            "terminal worker plan is missing or too large",
        ));
    }
    serde_json::from_slice(&fs::read(path)?).map_err(|_| {
        WorkerError::new(
            "SANDSHIM_TERMINAL_PLAN_INVALID",
            "terminal worker plan JSON is invalid",
        )
    })
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str, max_bytes: usize) -> Result<Vec<u8>, WorkerError> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 || bytes.len() > ((max_bytes + 2) / 3) * 4 {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_STDIN_INVALID",
            "terminal stdin base64 is invalid or too large",
        ));
    }
    let mut output = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_index, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = chunk_index + 1 == bytes.len() / 4;
        let a = base64_value(chunk[0]);
        let b = base64_value(chunk[1]);
        let c = (chunk[2] != b'=').then(|| base64_value(chunk[2])).flatten();
        let d = (chunk[3] != b'=').then(|| base64_value(chunk[3])).flatten();
        if a.is_none()
            || b.is_none()
            || (chunk[2] != b'=' && c.is_none())
            || (chunk[3] != b'=' && d.is_none())
            || (!last && (chunk[2] == b'=' || chunk[3] == b'='))
            || (chunk[2] == b'=' && chunk[3] != b'=')
        {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_STDIN_INVALID",
                "terminal stdin base64 is invalid or too large",
            ));
        }
        let a = a.unwrap_or(0);
        let b = b.unwrap_or(0);
        let c = c.unwrap_or(0);
        let d = d.unwrap_or(0);
        if chunk[2] == b'=' && (b & 0x0f) != 0 || chunk[3] == b'=' && (c & 0x03) != 0 {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_STDIN_INVALID",
                "terminal stdin base64 is non-canonical",
            ));
        }
        output.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            output.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            output.push((c << 6) | d);
        }
        if output.len() > max_bytes {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_STDIN_INVALID",
                "terminal stdin base64 is invalid or too large",
            ));
        }
    }
    Ok(output)
}

fn encode_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        output.push(ALPHABET[(a >> 2) as usize] as char);
        output.push(ALPHABET[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            ALPHABET[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            ALPHABET[(c & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    output
}

#[derive(Clone)]
struct TerminalEmitter {
    output: Arc<Mutex<BufWriter<io::Stdout>>>,
    event_sequence: Arc<AtomicU64>,
    runtime_generation: String,
    session_id: String,
    container_id: String,
    max_frame_bytes: usize,
}

impl TerminalEmitter {
    fn new(plan: &TerminalPlan) -> Self {
        Self {
            output: Arc::new(Mutex::new(BufWriter::new(io::stdout()))),
            event_sequence: Arc::new(AtomicU64::new(1)),
            runtime_generation: plan.runtime_generation.clone(),
            session_id: plan.session_id.clone(),
            container_id: plan.container_id.clone(),
            max_frame_bytes: plan.max_frame_bytes as usize,
        }
    }

    fn next_sequence(&self) -> u64 {
        self.event_sequence.fetch_add(1, Ordering::Relaxed)
    }

    fn emit(&self, mut event: Value) -> Result<(), WorkerError> {
        let object = event.as_object_mut().ok_or_else(|| {
            WorkerError::new(
                "SANDSHIM_TERMINAL_EVENT_INVALID",
                "terminal output event is invalid",
            )
        })?;
        object.insert("schema".into(), Value::String(TERMINAL_EVENT_SCHEMA.into()));
        object.insert(
            "runtimeGeneration".into(),
            Value::String(self.runtime_generation.clone()),
        );
        object.insert("sessionId".into(), Value::String(self.session_id.clone()));
        object.insert(
            "containerId".into(),
            Value::String(self.container_id.clone()),
        );
        let mut output = self.output.lock().map_err(|_| {
            WorkerError::new(
                "SANDSHIM_TERMINAL_OUTPUT_FAILED",
                "terminal output lock failed",
            )
        })?;
        if !object.contains_key("sequence") {
            object.insert("sequence".into(), Value::from(self.next_sequence()));
        }
        let mut encoded = serde_json::to_vec(&event).map_err(|_| {
            WorkerError::new(
                "SANDSHIM_TERMINAL_EVENT_INVALID",
                "terminal output event encoding failed",
            )
        })?;
        if encoded.len() + 1 > self.max_frame_bytes {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_EVENT_TOO_LARGE",
                "terminal output event exceeds the frame limit",
            ));
        }
        encoded.push(b'\n');
        output.write_all(&encoded)?;
        output.flush()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn emit_ready(
        &self,
        container_pid: u32,
        worker_start_identity: Option<&str>,
    ) -> Result<(), WorkerError> {
        self.emit(json!({
            "type": "ready",
            "sequence": 0,
            "receivedFd": true,
            "isTty": true,
            "streamId": self.session_id,
            "containerPid": container_pid,
            "workerPid": std::process::id(),
            "workerStartIdentity": worker_start_identity,
        }))
    }

    #[cfg(target_os = "linux")]
    fn emit_stdout(&self, data: &[u8]) -> Result<(), WorkerError> {
        self.emit(json!({
            "type": "stdout",
            "data": encode_base64(data),
        }))
    }

    #[cfg(target_os = "linux")]
    fn emit_resize_ack(&self, sequence: u64, size: ConsoleSize) -> Result<(), WorkerError> {
        self.emit(json!({
            "type": "resize-ack",
            "requestSequence": sequence,
            "consoleSize": size,
        }))
    }

    fn emit_exit(
        &self,
        status: &ExitStatus,
        close_sequence: Option<u64>,
        cleanup: &TerminalCleanup,
    ) -> Result<(), WorkerError> {
        self.emit(json!({
            "type": "exit",
            "closeSequence": close_sequence,
            "exitCode": status.code(),
            "signal": status_signal(status),
            "cleanup": cleanup,
        }))
    }

    fn emit_error(&self, code: &str) -> Result<(), WorkerError> {
        self.emit(json!({
            "type": "error",
            "code": code,
        }))
    }

    #[cfg(target_os = "linux")]
    fn stdout_chunk_bytes(&self) -> usize {
        (((self.max_frame_bytes.saturating_sub(1024)) / 4) * 3).clamp(1, 16 * 1024)
    }
}

fn read_bounded_terminal_line<R: BufRead>(
    input: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<Vec<u8>>, WorkerError> {
    let mut line = Vec::new();
    let read = input
        .take((max_frame_bytes + 1) as u64)
        .read_until(b'\n', &mut line)?;
    if read == 0 {
        return Ok(None);
    }
    if line.len() > max_frame_bytes || line.last() != Some(&b'\n') {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_FRAME_TOO_LARGE",
            "terminal input frame exceeds the limit",
        ));
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err(WorkerError::new(
            "SANDSHIM_TERMINAL_FRAME_INVALID",
            "terminal input frame is empty",
        ));
    }
    Ok(Some(line))
}

#[cfg(target_os = "linux")]
fn terminal_input_loop(sender: SyncSender<PtyCommand>, max_frame_bytes: usize) {
    let stdin = io::stdin();
    let mut input = BufReader::new(stdin.lock());
    let mut last_sequence = None;
    loop {
        let command = (|| -> Result<Option<TerminalCommand>, WorkerError> {
            let Some(line) = read_bounded_terminal_line(&mut input, max_frame_bytes)? else {
                return Ok(None);
            };
            let command: TerminalCommand = serde_json::from_slice(&line).map_err(|_| {
                WorkerError::new(
                    "SANDSHIM_TERMINAL_FRAME_INVALID",
                    "terminal input frame is invalid",
                )
            })?;
            if last_sequence.is_some_and(|previous| command.sequence() <= previous) {
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_SEQUENCE_INVALID",
                    "terminal input sequence is not strictly monotonic",
                ));
            }
            last_sequence = Some(command.sequence());
            Ok(Some(command))
        })();
        let outbound = match command {
            Ok(Some(TerminalCommand::Stdin { data, .. })) => {
                match decode_base64(&data, MAX_TERMINAL_STDIN_BYTES) {
                    Ok(data) => PtyCommand::Stdin(data),
                    Err(error) => PtyCommand::Invalid(error),
                }
            }
            Ok(Some(TerminalCommand::Resize {
                sequence,
                console_size,
            })) => match validate_console_size(console_size) {
                Ok(()) => PtyCommand::Resize {
                    sequence,
                    size: console_size,
                },
                Err(error) => PtyCommand::Invalid(error),
            },
            Ok(Some(TerminalCommand::Close { sequence })) => PtyCommand::Close {
                sequence: Some(sequence),
            },
            Ok(None) => PtyCommand::Close { sequence: None },
            Err(error) => PtyCommand::Invalid(error),
        };
        let terminal = matches!(outbound, PtyCommand::Close { .. } | PtyCommand::Invalid(_));
        if sender.send(outbound).is_err() || terminal {
            return;
        }
    }
}

#[cfg(target_os = "linux")]
mod terminal_linux {
    use super::*;
    use std::ffi::c_void;
    use std::mem::{align_of, size_of};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::raw::{c_int, c_ulong};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::ptr;

    const SOL_SOCKET: c_int = 1;
    const SCM_RIGHTS: c_int = 1;
    const MSG_CTRUNC: c_int = 0x08;
    const MSG_TRUNC: c_int = 0x20;
    const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const O_NONBLOCK: c_int = 0x800;
    const TIOCSWINSZ: c_ulong = 0x5414;

    #[repr(C)]
    struct IoVec {
        base: *mut c_void,
        length: usize,
    }

    #[repr(C)]
    struct MessageHeader {
        name: *mut c_void,
        name_length: u32,
        iov: *mut IoVec,
        iov_length: usize,
        control: *mut c_void,
        control_length: usize,
        flags: c_int,
    }

    #[derive(Clone, Copy)]
    #[repr(C)]
    struct ControlHeader {
        length: usize,
        level: c_int,
        kind: c_int,
    }

    #[repr(C)]
    struct WinSize {
        rows: u16,
        columns: u16,
        x_pixels: u16,
        y_pixels: u16,
    }

    unsafe extern "C" {
        fn recvmsg(socket: c_int, message: *mut MessageHeader, flags: c_int) -> isize;
        fn isatty(fd: c_int) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn fcntl(fd: c_int, command: c_int, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    fn align(value: usize) -> usize {
        let alignment = align_of::<usize>();
        (value + alignment - 1) & !(alignment - 1)
    }

    fn close_fds(fds: &[RawFd]) {
        for fd in fds {
            // SAFETY: Each descriptor came from SCM_RIGHTS and ownership has not
            // been transferred to a File on the error paths that call this.
            unsafe {
                close(*fd);
            }
        }
    }

    fn receive_pty_master(stream: &UnixStream) -> Result<File, WorkerError> {
        let mut payload = [0_u8; 8];
        let mut control = [0_usize; 8];
        let mut iov = IoVec {
            base: payload.as_mut_ptr().cast(),
            length: payload.len(),
        };
        let mut message = MessageHeader {
            name: ptr::null_mut(),
            name_length: 0,
            iov: &mut iov,
            iov_length: 1,
            control: control.as_mut_ptr().cast(),
            control_length: size_of_val(&control),
            flags: 0,
        };
        // SAFETY: message points to live, correctly laid-out buffers for the
        // duration of this blocking recvmsg call. MSG_CMSG_CLOEXEC prevents the
        // received descriptor from leaking into any later exec.
        let received = unsafe { recvmsg(stream.as_raw_fd(), &mut message, MSG_CMSG_CLOEXEC) };
        if received != 1 || message.flags & (MSG_CTRUNC | MSG_TRUNC) != 0 {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_FD_MESSAGE_INVALID",
                "terminal console descriptor message is invalid or truncated",
            ));
        }
        let total = message.control_length.min(size_of_val(&control));
        let header_bytes = align(size_of::<ControlHeader>());
        let base = control.as_ptr().cast::<u8>();
        let mut offset = 0_usize;
        let mut rights = Vec::new();
        while offset + size_of::<ControlHeader>() <= total {
            // SAFETY: Bounds are checked before reading, and read_unaligned is
            // used because ancillary records are byte-addressed.
            let header = unsafe { ptr::read_unaligned(base.add(offset).cast::<ControlHeader>()) };
            if header.length < header_bytes || offset + header.length > total {
                close_fds(&rights);
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_FD_MESSAGE_INVALID",
                    "terminal ancillary descriptor header is invalid",
                ));
            }
            if header.level != SOL_SOCKET || header.kind != SCM_RIGHTS {
                close_fds(&rights);
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_FD_MESSAGE_INVALID",
                    "terminal ancillary message type is denied",
                ));
            }
            let data_length = header.length - header_bytes;
            if data_length == 0 || data_length % size_of::<RawFd>() != 0 {
                close_fds(&rights);
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_FD_MESSAGE_INVALID",
                    "terminal ancillary descriptor payload is invalid",
                ));
            }
            let descriptor_count = data_length / size_of::<RawFd>();
            for index in 0..descriptor_count {
                // SAFETY: The cmsg length and descriptor count were checked
                // against the received control buffer above.
                let descriptor = unsafe {
                    ptr::read_unaligned(
                        base.add(offset + header_bytes + index * size_of::<RawFd>())
                            .cast::<RawFd>(),
                    )
                };
                rights.push(descriptor);
            }
            let next = align(header.length);
            if next == 0 {
                break;
            }
            offset = offset.saturating_add(next);
        }
        if rights.len() != 1 || rights[0] <= 2 {
            close_fds(&rights);
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_FD_COUNT_INVALID",
                "terminal console must provide exactly one non-stdio descriptor",
            ));
        }
        let descriptor = rights[0];
        // SAFETY: descriptor is the sole SCM_RIGHTS descriptor and is valid
        // until transferred into File immediately below.
        if unsafe { isatty(descriptor) } != 1 {
            close_fds(&rights);
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_FD_NOT_TTY",
                "terminal console descriptor is not a TTY",
            ));
        }
        // SAFETY: Ownership of the one received descriptor transfers to File.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }

    fn make_nonblocking(file: &File) -> Result<(), WorkerError> {
        // SAFETY: fcntl operates on a live File descriptor and does not retain
        // pointers or references.
        let flags = unsafe { fcntl(file.as_raw_fd(), F_GETFL) };
        if flags < 0 || unsafe { fcntl(file.as_raw_fd(), F_SETFL, flags | O_NONBLOCK) } < 0 {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_FD_CONFIG_FAILED",
                "terminal console descriptor could not be made nonblocking",
            ));
        }
        Ok(())
    }

    fn set_console_size(file: &File, size: ConsoleSize) -> Result<(), WorkerError> {
        validate_console_size(size)?;
        let value = WinSize {
            rows: size.height,
            columns: size.width,
            x_pixels: 0,
            y_pixels: 0,
        };
        // SAFETY: ioctl reads a correctly laid-out winsize for the duration of
        // the call and the descriptor was verified with isatty.
        if unsafe { ioctl(file.as_raw_fd(), TIOCSWINSZ, &value) } != 0 {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_RESIZE_FAILED",
                "terminal console resize failed",
            ));
        }
        Ok(())
    }

    fn write_pty(file: &mut File, data: &[u8]) -> Result<(), WorkerError> {
        let deadline = Instant::now() + TERMINAL_CLOSE_TIMEOUT;
        let mut offset = 0;
        while offset < data.len() {
            match file.write(&data[offset..]) {
                Ok(0) => {
                    return Err(WorkerError::new(
                        "SANDSHIM_TERMINAL_PTY_CLOSED",
                        "terminal PTY closed while writing stdin",
                    ));
                }
                Ok(written) => offset += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(WorkerError::new(
                            "SANDSHIM_TERMINAL_STDIN_TIMEOUT",
                            "terminal stdin backpressure timed out",
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    return Err(WorkerError::new(
                        "SANDSHIM_TERMINAL_PTY_WRITE_FAILED",
                        "terminal PTY stdin write failed",
                    ));
                }
            }
        }
        Ok(())
    }

    fn spawn_pty_reader(
        mut file: File,
        emitter: TerminalEmitter,
        shutdown: Arc<AtomicBool>,
    ) -> JoinHandle<Result<(), WorkerError>> {
        thread::spawn(move || {
            let mut buffer = vec![0_u8; emitter.stdout_chunk_bytes()];
            loop {
                match file.read(&mut buffer) {
                    Ok(0) => return Ok(()),
                    Ok(read) => emitter.emit_stdout(&buffer[..read])?,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if shutdown.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.raw_os_error() == Some(5) => return Ok(()),
                    Err(_) => {
                        return Err(WorkerError::new(
                            "SANDSHIM_TERMINAL_PTY_READ_FAILED",
                            "terminal PTY output read failed",
                        ));
                    }
                }
            }
        })
    }

    struct ChildGuard {
        child: Child,
        reaped: bool,
    }

    impl ChildGuard {
        fn new(child: Child) -> Self {
            Self {
                child,
                reaped: false,
            }
        }

        fn try_wait(&mut self) -> Result<Option<ExitStatus>, WorkerError> {
            let status = self.child.try_wait()?;
            if status.is_some() {
                self.reaped = true;
            }
            Ok(status)
        }

        fn kill_and_wait(&mut self) -> Result<ExitStatus, WorkerError> {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            self.child.kill()?;
            let status = self.child.wait()?;
            self.reaped = true;
            Ok(status)
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if !self.reaped {
                let _ = self.child.kill();
                let _ = self.child.wait();
                self.reaped = true;
            }
        }
    }

    struct SocketGuard {
        path: PathBuf,
        device: u64,
        inode: u64,
        removed: bool,
    }

    impl SocketGuard {
        fn new(path: PathBuf) -> Result<Self, WorkerError> {
            let metadata = fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_socket() {
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_CONSOLE_BIND_FAILED",
                    "terminal console path is not the bound socket",
                ));
            }
            Ok(Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                removed: false,
            })
        }

        fn remove(&mut self) -> bool {
            if self.removed {
                return true;
            }
            let owned = fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
            });
            self.removed = owned && fs::remove_file(&self.path).is_ok();
            self.removed
        }
    }

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if !self.removed {
                self.remove();
            }
        }
    }

    fn accept_console(
        listener: &UnixListener,
        child: &mut ChildGuard,
    ) -> Result<UnixStream, WorkerError> {
        listener.set_nonblocking(true)?;
        let deadline = Instant::now() + TERMINAL_STARTUP_TIMEOUT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if child.try_wait()?.is_some() {
                        return Err(WorkerError::new(
                            "SANDSHIM_TERMINAL_CRUN_EXITED",
                            "crun exited before providing the terminal console",
                        ));
                    }
                    if Instant::now() >= deadline {
                        return Err(WorkerError::new(
                            "SANDSHIM_TERMINAL_CONSOLE_TIMEOUT",
                            "terminal console socket timed out",
                        ));
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    return Err(WorkerError::new(
                        "SANDSHIM_TERMINAL_CONSOLE_ACCEPT_FAILED",
                        "terminal console socket accept failed",
                    ));
                }
            }
        }
    }

    fn wait_container_pid(plan: &TerminalPlan, child: &mut ChildGuard) -> Result<u32, WorkerError> {
        let deadline = Instant::now() + TERMINAL_STARTUP_TIMEOUT;
        loop {
            if let Some(pid) = read_container_pid(&plan.pid_file) {
                return Ok(pid);
            }
            if child.try_wait()?.is_some() {
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_CRUN_EXITED",
                    "crun exited before publishing the exec PID",
                ));
            }
            if Instant::now() >= deadline {
                return Err(WorkerError::new(
                    "SANDSHIM_TERMINAL_PID_TIMEOUT",
                    "terminal exec PID file timed out",
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn drive_session(
        child: &mut ChildGuard,
        receiver: Receiver<PtyCommand>,
        pty_writer: File,
        emitter: &TerminalEmitter,
        shutdown: &Arc<AtomicBool>,
    ) -> Result<(ExitStatus, Option<u64>), WorkerError> {
        let mut close_deadline = None;
        let mut close_sequence = None;
        let mut pty_writer = Some(pty_writer);
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok((status, close_sequence));
            }
            if close_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Ok((child.kill_and_wait()?, close_sequence));
            }
            match receiver.recv_timeout(Duration::from_millis(25)) {
                Ok(PtyCommand::Stdin(data)) => {
                    let writer = pty_writer.as_mut().ok_or_else(|| {
                        WorkerError::new(
                            "SANDSHIM_TERMINAL_PTY_CLOSED",
                            "terminal stdin arrived after close",
                        )
                    })?;
                    write_pty(writer, &data)?;
                }
                Ok(PtyCommand::Resize { sequence, size }) => {
                    let writer = pty_writer.as_ref().ok_or_else(|| {
                        WorkerError::new(
                            "SANDSHIM_TERMINAL_PTY_CLOSED",
                            "terminal resize arrived after close",
                        )
                    })?;
                    set_console_size(writer, size)?;
                    emitter.emit_resize_ack(sequence, size)?;
                }
                Ok(PtyCommand::Close { sequence }) => {
                    // Publish shutdown before dropping the writer. The
                    // nonblocking reader clone observes the flag on its next
                    // WouldBlock and exits, so every PTY master reference is
                    // released before the bounded child-reap deadline.
                    shutdown.store(true, Ordering::Release);
                    pty_writer.take();
                    close_sequence = sequence;
                    close_deadline = Some(Instant::now() + TERMINAL_CLOSE_TIMEOUT);
                }
                Ok(PtyCommand::Invalid(error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    if close_deadline.is_some() {
                        // The controller may close the command pipe after its
                        // explicit close frame. At that point the close
                        // sequence is already durable; keep reaping the crun
                        // child within the existing bounded deadline.
                        continue;
                    }
                    return Err(WorkerError::new(
                        "SANDSHIM_TERMINAL_INPUT_FAILED",
                        "terminal input relay disconnected",
                    ));
                }
            }
        }
    }

    pub(super) fn run(
        plan: &TerminalPlan,
        emitter: &TerminalEmitter,
    ) -> Result<TerminalCompletion, WorkerError> {
        let listener = UnixListener::bind(&plan.console_socket).map_err(|_| {
            WorkerError::new(
                "SANDSHIM_TERMINAL_CONSOLE_BIND_FAILED",
                "terminal console socket bind failed",
            )
        })?;
        let mut socket_guard = SocketGuard::new(plan.console_socket.clone())?;
        let child = Command::new(&plan.crun_executable)
            .args(terminal_crun_arguments(plan))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut child = ChildGuard::new(child);
        let stream = accept_console(&listener, &mut child)?;
        stream.set_read_timeout(Some(TERMINAL_STARTUP_TIMEOUT))?;
        let pty = receive_pty_master(&stream)?;
        drop(stream);
        drop(listener);
        let console_socket_removed = socket_guard.remove();
        if !console_socket_removed {
            return Err(WorkerError::new(
                "SANDSHIM_TERMINAL_CONSOLE_CLEANUP_FAILED",
                "terminal console socket cleanup failed",
            ));
        }
        make_nonblocking(&pty)?;
        set_console_size(&pty, plan.initial_console_size)?;
        let container_pid = wait_container_pid(plan, &mut child)?;
        let worker_start_identity = process_start_identity(std::process::id());
        emitter.emit_ready(container_pid, worker_start_identity.as_deref())?;

        let reader = pty.try_clone()?;
        let received_fd = pty.as_raw_fd();
        let shutdown = Arc::new(AtomicBool::new(false));
        let reader_thread = spawn_pty_reader(reader, emitter.clone(), shutdown.clone());
        let (sender, receiver) = mpsc::sync_channel(TERMINAL_CHANNEL_DEPTH);
        let max_frame_bytes = plan.max_frame_bytes as usize;
        thread::spawn(move || terminal_input_loop(sender, max_frame_bytes));

        let driven = drive_session(&mut child, receiver, pty, emitter, &shutdown);
        shutdown.store(true, Ordering::Release);
        let reader_result = reader_thread.join().map_err(|_| {
            WorkerError::new(
                "SANDSHIM_TERMINAL_PTY_READ_FAILED",
                "terminal PTY output relay panicked",
            )
        })?;
        let (status, close_sequence) = driven?;
        reader_result?;
        Ok(TerminalCompletion {
            status,
            container_pid,
            received_fd,
            close_sequence,
            cleanup: TerminalCleanup {
                console_socket_removed,
                pty_closed: true,
                child_reaped: child.reaped,
            },
        })
    }
}

#[cfg(not(target_os = "linux"))]
fn run_terminal_platform(
    _: &TerminalPlan,
    _: &TerminalEmitter,
) -> Result<TerminalCompletion, WorkerError> {
    Err(WorkerError::new(
        "SANDSHIM_TERMINAL_PLATFORM_UNSUPPORTED",
        "terminal worker is supported only on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn run_terminal_platform(
    plan: &TerminalPlan,
    emitter: &TerminalEmitter,
) -> Result<TerminalCompletion, WorkerError> {
    terminal_linux::run(plan, emitter)
}

#[cfg(target_os = "linux")]
fn process_start_identity(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let command_end = stat.rfind(')')?;
    let start_time = stat[command_end + 1..].split_ascii_whitespace().nth(19)?;
    start_time
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| format!("linux-proc-starttime:{start_time}"))
}

#[cfg(not(target_os = "linux"))]
fn process_start_identity(_: u32) -> Option<String> {
    None
}

fn safe_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
}

fn require_safe_absolute(path: &Path, code: &'static str) -> Result<(), WorkerError> {
    if !safe_absolute(path) {
        return Err(WorkerError::new(
            code,
            "worker path is not a safe absolute path",
        ));
    }
    Ok(())
}

fn ensure_output_path(
    path: &Path,
    state_root: &Path,
    canonical_state_root: &Path,
) -> Result<(), WorkerError> {
    require_safe_absolute(path, "SANDSHIM_WORKER_OUTPUT_PATH_INVALID")?;
    if !path.starts_with(state_root) {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_OUTPUT_PATH_ESCAPE",
            "worker output path escapes the state root",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        WorkerError::new(
            "SANDSHIM_WORKER_OUTPUT_PATH_INVALID",
            "output parent is missing",
        )
    })?;
    fs::create_dir_all(parent)?;
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(canonical_state_root) {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_OUTPUT_PATH_ESCAPE",
            "worker output parent escapes the state root",
        ));
    }
    Ok(())
}

fn crun_name(path: &Path) -> bool {
    path.file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("crun") || name.eq_ignore_ascii_case("crun.exe")
        })
}

fn validate_plan(plan: &WorkerPlan) -> Result<(), WorkerError> {
    if plan.schema != PLAN_SCHEMA {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_PLAN_SCHEMA_INVALID",
            "worker plan schema is unsupported",
        ));
    }
    validate_container_id(&plan.container_id)?;
    validate_runtime_generation(&plan.runtime_generation)?;
    if plan.max_log_bytes < MIN_LOG_BYTES || plan.max_log_bytes > MAX_LOG_BYTES {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_LOG_LIMIT_INVALID",
            "worker log limit is invalid",
        ));
    }
    for candidate in [
        &plan.state_root,
        &plan.crun_executable,
        &plan.runtime_root,
        &plan.bundle_path,
    ] {
        require_safe_absolute(candidate, "SANDSHIM_WORKER_PLAN_PATH_INVALID")?;
    }
    if !crun_name(&plan.crun_executable) {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_EXECUTABLE_DENIED",
            "worker executable must be crun",
        ));
    }
    let executable = fs::metadata(&plan.crun_executable)?;
    if !executable.is_file() {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_EXECUTABLE_INVALID",
            "crun executable is not a regular file",
        ));
    }
    fs::create_dir_all(&plan.state_root)?;
    fs::create_dir_all(&plan.runtime_root)?;
    let canonical_state_root = fs::canonicalize(&plan.state_root)?;
    let canonical_bundle = fs::canonicalize(&plan.bundle_path)?;
    if !canonical_bundle.join("config.json").is_file() {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_BUNDLE_INVALID",
            "OCI bundle config is missing",
        ));
    }
    for output in [
        &plan.pid_file,
        &plan.state_path,
        &plan.result_path,
        &plan.stdout_path,
        &plan.stderr_path,
    ] {
        ensure_output_path(output, &plan.state_root, &canonical_state_root)?;
    }
    Ok(())
}

fn read_plan(path: &Path) -> Result<WorkerPlan, WorkerError> {
    require_safe_absolute(path, "SANDSHIM_WORKER_PLAN_PATH_INVALID")?;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_PLAN_BYTES {
        return Err(WorkerError::new(
            "SANDSHIM_WORKER_PLAN_LIMIT",
            "worker plan is missing or too large",
        ));
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|_| {
        WorkerError::new(
            "SANDSHIM_WORKER_PLAN_INVALID",
            "worker plan JSON is invalid",
        )
    })
}

fn atomic_json<T: Serialize>(path: &Path, value: &T) -> Result<(), WorkerError> {
    let parent = path.parent().ok_or_else(|| {
        WorkerError::new(
            "SANDSHIM_WORKER_OUTPUT_PATH_INVALID",
            "output parent is missing",
        )
    })?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".sandshim-{}-{}.tmp",
        std::process::id(),
        unix_ms()
    ));
    let bytes = serde_json::to_vec_pretty(value).map_err(|_| {
        WorkerError::new("SANDSHIM_WORKER_JSON_FAILED", "worker JSON encoding failed")
    })?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    fs::rename(temporary, path)?;
    Ok(())
}

fn rotate_log(path: &Path) -> io::Result<()> {
    let rotated = path.with_extension(match path.extension().and_then(OsStr::to_str) {
        Some(extension) => format!("{extension}.1"),
        None => String::from("1"),
    });
    if rotated.exists() {
        fs::remove_file(&rotated)?;
    }
    if path.exists() {
        fs::rename(path, rotated)?;
    }
    Ok(())
}

fn copy_rotating<R: Read>(mut reader: R, path: PathBuf, limit: u64) -> io::Result<u64> {
    let mut total = 0_u64;
    let mut current = fs::metadata(&path).map(|state| state.len()).unwrap_or(0);
    let mut output = OpenOptions::new().create(true).append(true).open(&path)?;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let mut offset = 0;
        while offset < read {
            if current >= limit {
                drop(output);
                rotate_log(&path)?;
                output = OpenOptions::new().create(true).append(true).open(&path)?;
                current = 0;
            }
            let available = (limit - current) as usize;
            let length = available.min(read - offset);
            output.write_all(&buffer[offset..offset + length])?;
            current += length as u64;
            total += length as u64;
            offset += length;
        }
    }
    output.flush()?;
    Ok(total)
}

#[cfg(unix)]
fn status_signal(status: &ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn status_signal(_: &ExitStatus) -> Option<i32> {
    None
}

fn parse_memory_events(input: &str) -> Option<MemoryEvents> {
    let mut events = MemoryEvents::default();
    let mut saw_oom_kill = false;
    for line in input.lines() {
        let mut fields = line.split_ascii_whitespace();
        let name = fields.next()?;
        let value = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() {
            return None;
        }
        match name {
            "oom" => events.oom = value,
            "oom_kill" => {
                events.oom_kill = value;
                saw_oom_kill = true;
            }
            "oom_group_kill" => events.oom_group_kill = value,
            _ => {}
        }
    }
    saw_oom_kill.then_some(events)
}

fn unified_cgroup_path(input: &str) -> Option<PathBuf> {
    let mut unified = None;
    for line in input.lines() {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let raw = fields.next()?;
        if hierarchy != "0" || !controllers.is_empty() {
            continue;
        }
        if unified.is_some()
            || !raw.starts_with('/')
            || raw.contains('\0')
            || raw.split('/').any(|segment| matches!(segment, "." | ".."))
        {
            return None;
        }
        unified = Some(PathBuf::from(raw));
    }
    unified
}

fn read_limited_utf8<R: Read>(reader: &mut R, limit: u64) -> Option<String> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > limit {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn read_bounded_utf8(path: impl AsRef<Path>) -> Option<String> {
    let mut file = OpenOptions::new().read(true).open(path).ok()?;
    read_limited_utf8(&mut file, MAX_CGROUP_FILE_BYTES)
}

fn cgroup_directory_for_pid(pid: u32) -> Option<PathBuf> {
    if !cfg!(target_os = "linux") || pid == 0 {
        return None;
    }
    let membership = read_bounded_utf8(format!("/proc/{pid}/cgroup"))?;
    let cgroup = unified_cgroup_path(&membership)?;
    let worker_membership = read_bounded_utf8("/proc/self/cgroup")?;
    if unified_cgroup_path(&worker_membership).as_ref() == Some(&cgroup) {
        // Shared worker/host counters cannot be attributed to the container.
        return None;
    }
    let root = fs::canonicalize("/sys/fs/cgroup").ok()?;
    let relative = cgroup.strip_prefix(Path::new("/")).ok()?;
    let directory = fs::canonicalize(root.join(relative)).ok()?;
    if directory == root || !directory.starts_with(&root) {
        return None;
    }
    Some(directory)
}

fn read_memory_events(file: &mut File) -> Option<MemoryEvents> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let content = read_limited_utf8(file, MAX_CGROUP_FILE_BYTES)?;
    parse_memory_events(&content)
}

impl CgroupMemoryMonitor {
    fn open_for_pid(pid: u32) -> Option<Self> {
        let directory = cgroup_directory_for_pid(pid)?;
        let mut events = OpenOptions::new()
            .read(true)
            .open(directory.join("memory.events"))
            .ok()?;
        let before = read_memory_events(&mut events)?;
        Some(Self { events, before })
    }

    fn finish(mut self, exit_code: Option<i32>, signal: Option<i32>) -> (bool, OomEvidence) {
        let kill_compatible = exit_code == Some(137) || signal == Some(9);
        let Some(after) = read_memory_events(&mut self.events) else {
            return (
                false,
                OomEvidence::unavailable("final-read-unavailable", kill_compatible),
            );
        };
        classify_oom(self.before, after, exit_code, signal)
    }
}

fn classify_oom(
    before: MemoryEvents,
    after: MemoryEvents,
    exit_code: Option<i32>,
    signal: Option<i32>,
) -> (bool, OomEvidence) {
    let oom_kill_delta = after.oom_kill.saturating_sub(before.oom_kill);
    let oom_group_kill_delta = after.oom_group_kill.saturating_sub(before.oom_group_kill);
    let kill_compatible = exit_code == Some(137) || signal == Some(9);
    let killed = kill_compatible && (oom_kill_delta > 0 || oom_group_kill_delta > 0);
    (
        killed,
        OomEvidence {
            source: "cgroup-v2-memory.events",
            status: "observed",
            before: Some(before),
            after: Some(after),
            oom_kill_delta: Some(oom_kill_delta),
            oom_group_kill_delta: Some(oom_group_kill_delta),
            exit_was_kill_compatible: kill_compatible,
        },
    )
}

fn unavailable_oom_evidence(exit_code: Option<i32>, signal: Option<i32>) -> OomEvidence {
    OomEvidence::unavailable(
        if cfg!(target_os = "linux") {
            "cgroup-unavailable"
        } else {
            "platform-unsupported"
        },
        exit_code == Some(137) || signal == Some(9),
    )
}

fn read_container_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 0)
}

struct CapturePaths<'a> {
    stdout: &'a Path,
    stderr: &'a Path,
    max_log_bytes: u64,
}

struct CapturedCommand {
    child: Child,
    stdout_thread: JoinHandle<io::Result<u64>>,
    stderr_thread: JoinHandle<io::Result<u64>>,
}

fn spawn_captured(
    command: &mut Command,
    paths: CapturePaths<'_>,
) -> Result<CapturedCommand, WorkerError> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or_else(|| {
        WorkerError::new("SANDSHIM_WORKER_STDIO_FAILED", "stdout pipe is unavailable")
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        WorkerError::new("SANDSHIM_WORKER_STDIO_FAILED", "stderr pipe is unavailable")
    })?;
    let stdout_path = paths.stdout.to_path_buf();
    let stderr_path = paths.stderr.to_path_buf();
    let limit = paths.max_log_bytes;
    let stdout_thread = thread::spawn(move || copy_rotating(stdout, stdout_path, limit));
    let stderr_thread = thread::spawn(move || copy_rotating(stderr, stderr_path, limit));
    Ok(CapturedCommand {
        child,
        stdout_thread,
        stderr_thread,
    })
}

fn wait_captured(mut captured: CapturedCommand) -> Result<(ExitStatus, u64, u64), WorkerError> {
    let status = captured.child.wait()?;
    let stdout_bytes = captured.stdout_thread.join().map_err(|_| {
        WorkerError::new("SANDSHIM_WORKER_STDIO_FAILED", "stdout collector failed")
    })??;
    let stderr_bytes = captured.stderr_thread.join().map_err(|_| {
        WorkerError::new("SANDSHIM_WORKER_STDIO_FAILED", "stderr collector failed")
    })??;
    Ok((status, stdout_bytes, stderr_bytes))
}

fn capture_command(
    command: &mut Command,
    paths: CapturePaths<'_>,
) -> Result<(ExitStatus, u64, u64), WorkerError> {
    wait_captured(spawn_captured(command, paths)?)
}

fn run_terminal_plan(plan_path: &Path) -> Result<(), WorkerError> {
    let plan = read_terminal_plan(plan_path)?;
    let result_path = validate_terminal_plan(&plan)?;
    let started_at = unix_ms();
    let worker_pid = std::process::id();
    let worker_start_identity = process_start_identity(worker_pid);
    let emitter = TerminalEmitter::new(&plan);
    match run_terminal_platform(&plan, &emitter) {
        Ok(completion) => {
            let result = TerminalResult {
                schema: TERMINAL_RESULT_SCHEMA,
                runtime_generation: &plan.runtime_generation,
                session_id: &plan.session_id,
                stream_id: &plan.session_id,
                container_id: &plan.container_id,
                status: "exited",
                exit_code: completion.status.code(),
                signal: status_signal(&completion.status),
                error_code: None,
                close_sequence: completion.close_sequence,
                worker_pid,
                worker_start_identity: worker_start_identity.as_deref(),
                container_pid: Some(completion.container_pid),
                received_fd: completion.received_fd > 2,
                is_tty: true,
                cleanup: completion.cleanup,
                started_at_unix_ms: started_at,
                finished_at_unix_ms: unix_ms(),
            };
            atomic_json(&result_path, &result)?;
            emitter.emit_exit(
                &completion.status,
                completion.close_sequence,
                &result.cleanup,
            )?;
            Ok(())
        }
        Err(error) => {
            let _ = emitter.emit_error(error.code);
            let result = TerminalResult {
                schema: TERMINAL_RESULT_SCHEMA,
                runtime_generation: &plan.runtime_generation,
                session_id: &plan.session_id,
                stream_id: &plan.session_id,
                container_id: &plan.container_id,
                status: "failed",
                exit_code: None,
                signal: None,
                error_code: Some(error.code),
                close_sequence: None,
                worker_pid,
                worker_start_identity: worker_start_identity.as_deref(),
                container_pid: read_container_pid(&plan.pid_file),
                received_fd: false,
                is_tty: false,
                cleanup: TerminalCleanup {
                    console_socket_removed: !plan.console_socket.exists(),
                    pty_closed: true,
                    child_reaped: false,
                },
                started_at_unix_ms: started_at,
                finished_at_unix_ms: unix_ms(),
            };
            let _ = atomic_json(&result_path, &result);
            Err(error)
        }
    }
}

// Separate readiness observation from process creation so its liveness contract
// can be tested without conflating OS launch latency with delayed PID publication.
fn observe_container_pid(
    mut read_pid: impl FnMut() -> Option<u32>,
    mut child_exited: impl FnMut() -> io::Result<bool>,
    mut pause: impl FnMut(),
) -> io::Result<Option<u32>> {
    loop {
        if let Some(pid) = read_pid() {
            return Ok(Some(pid));
        }
        if child_exited()? {
            return Ok(None);
        }
        pause();
    }
}

fn run_plan(plan_path: &Path) -> Result<(), WorkerError> {
    let plan = read_plan(plan_path)?;
    validate_plan(&plan)?;
    let started_at = unix_ms();
    let worker_pid = std::process::id();
    let worker_start_identity = process_start_identity(worker_pid);
    atomic_json(
        &plan.state_path,
        &WorkerState {
            schema: STATE_SCHEMA,
            container_id: &plan.container_id,
            runtime_generation: &plan.runtime_generation,
            status: "starting",
            worker_pid,
            worker_start_identity: worker_start_identity.as_deref(),
            container_pid: None,
            updated_at_unix_ms: started_at,
        },
    )?;

    let mut command = Command::new(&plan.crun_executable);
    command.args([
        OsStr::new("--root"),
        plan.runtime_root.as_os_str(),
        OsStr::new("run"),
        OsStr::new("--bundle"),
        plan.bundle_path.as_os_str(),
        OsStr::new("--pid-file"),
        plan.pid_file.as_os_str(),
        OsStr::new(&plan.container_id),
    ]);
    let mut captured = spawn_captured(
        &mut command,
        CapturePaths {
            stdout: &plan.stdout_path,
            stderr: &plan.stderr_path,
            max_log_bytes: plan.max_log_bytes,
        },
    )?;
    // Keep observing readiness until the child publishes its PID or exits.
    // Stopping after a fixed poll count left a live late-starting child stuck
    // in "starting" while wait_captured waited for its eventual exit. The
    // launcher remains responsible for its unchanged bounded startup deadline.
    let mut container_pid = observe_container_pid(
        || read_container_pid(&plan.pid_file),
        || captured.child.try_wait().map(|status| status.is_some()),
        || thread::sleep(Duration::from_millis(10)),
    )?;
    let cgroup_monitor = container_pid.and_then(CgroupMemoryMonitor::open_for_pid);
    if container_pid.is_some() {
        atomic_json(
            &plan.state_path,
            &WorkerState {
                schema: STATE_SCHEMA,
                container_id: &plan.container_id,
                runtime_generation: &plan.runtime_generation,
                status: "running",
                worker_pid,
                worker_start_identity: worker_start_identity.as_deref(),
                container_pid,
                updated_at_unix_ms: unix_ms(),
            },
        )?;
    }
    let (status, stdout_bytes, stderr_bytes) = wait_captured(captured)?;
    container_pid = container_pid.or_else(|| read_container_pid(&plan.pid_file));
    let finished_at = unix_ms();
    let exit_code = status.code();
    let signal = status_signal(&status);
    let (oom_killed, oom_evidence) = cgroup_monitor
        .map(|monitor| monitor.finish(exit_code, signal))
        .unwrap_or_else(|| (false, unavailable_oom_evidence(exit_code, signal)));
    let result = WorkerResult {
        schema: RESULT_SCHEMA,
        container_id: &plan.container_id,
        runtime_generation: &plan.runtime_generation,
        status: "exited",
        exit_code,
        signal,
        oom_killed,
        oom_evidence,
        worker_pid,
        worker_start_identity: worker_start_identity.as_deref(),
        container_pid,
        stdout_bytes,
        stderr_bytes,
        started_at_unix_ms: started_at,
        finished_at_unix_ms: finished_at,
    };
    atomic_json(&plan.result_path, &result)?;
    atomic_json(
        &plan.state_path,
        &WorkerState {
            schema: STATE_SCHEMA,
            container_id: &plan.container_id,
            runtime_generation: &plan.runtime_generation,
            status: "exited",
            worker_pid,
            worker_start_identity: worker_start_identity.as_deref(),
            container_pid,
            updated_at_unix_ms: finished_at,
        },
    )?;
    Ok(())
}

fn self_test(output_root: &Path) -> Result<(), WorkerError> {
    require_safe_absolute(output_root, "SANDSHIM_WORKER_SELF_TEST_PATH_INVALID")?;
    fs::create_dir_all(output_root)?;
    let stdout_path = output_root.join("stdout.log");
    let stderr_path = output_root.join("stderr.log");
    let result_path = output_root.join("result.json");
    let started_at = unix_ms();
    let worker_pid = std::process::id();
    let worker_start_identity = process_start_identity(worker_pid);
    let executable = env::current_exe()?;
    let mut command = Command::new(executable);
    command.arg("fixture-child");
    let (status, stdout_bytes, stderr_bytes) = capture_command(
        &mut command,
        CapturePaths {
            stdout: &stdout_path,
            stderr: &stderr_path,
            max_log_bytes: MIN_LOG_BYTES,
        },
    )?;
    let exit_code = status.code();
    let signal = status_signal(&status);
    atomic_json(
        &result_path,
        &WorkerResult {
            schema: RESULT_SCHEMA,
            container_id: "self-test",
            runtime_generation: "self-test",
            status: "exited",
            exit_code,
            signal,
            oom_killed: false,
            oom_evidence: OomEvidence::unavailable(
                "self-test-not-observed",
                exit_code == Some(137) || signal == Some(9),
            ),
            worker_pid,
            worker_start_identity: worker_start_identity.as_deref(),
            container_pid: None,
            stdout_bytes,
            stderr_bytes,
            started_at_unix_ms: started_at,
            finished_at_unix_ms: unix_ms(),
        },
    )?;
    Ok(())
}

fn execute() -> Result<(), WorkerError> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.as_slice() {
        [command] if command == "fixture-child" => {
            println!("sandshim-worker-stdout");
            eprintln!("sandshim-worker-stderr");
            std::process::exit(17);
        }
        [command, option, value] if command == "self-test" && option == "--output-root" => {
            self_test(Path::new(value))
        }
        [command, option, value] if command == "run" && option == "--plan" => {
            run_plan(Path::new(value))
        }
        [command, option, value] if command == "terminal" && option == "--plan" => {
            run_terminal_plan(Path::new(value))
        }
        _ => Err(WorkerError::new(
            "SANDSHIM_WORKER_ARGUMENT_INVALID",
            "worker arguments are invalid",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_readiness_observes_publication_after_600_empty_polls() {
        // Logical observations, not wall time: OS process-entry delay cannot
        // consume a real launch deadline here. A 500-poll cap must fail this.
        let polls = std::cell::Cell::new(0);
        let mut exit_checks = 0;
        let mut pauses = 0;
        let pid = observe_container_pid(
            || {
                polls.set(polls.get() + 1);
                (polls.get() == 601).then_some(42)
            },
            || {
                exit_checks += 1;
                Ok(false)
            },
            || {
                pauses += 1;
                assert!(pauses <= 600, "PID publication was ignored");
            },
        )
        .unwrap();
        assert_eq!(pid, Some(42));
        assert_eq!(polls.get(), 601);
        assert_eq!(exit_checks, 600);
        assert_eq!(pauses, 600);
    }

    #[test]
    fn pid_readiness_stops_on_child_exit_without_a_pid() {
        let mut exit_checks = 0;
        let mut pauses = 0;
        assert_eq!(
            observe_container_pid(
                || None,
                || {
                    exit_checks += 1;
                    Ok(exit_checks == 601)
                },
                || {
                    pauses += 1;
                    assert!(pauses <= 600, "child exit was ignored");
                },
            )
            .unwrap(),
            None
        );
        assert_eq!(exit_checks, 601);
        assert_eq!(pauses, 600);
    }

    #[test]
    fn pid_readiness_prioritizes_published_pid_without_waiting() {
        assert_eq!(
            observe_container_pid(
                || Some(42),
                || panic!("published PID must be observed first"),
                || panic!("already ready child must not sleep"),
            )
            .unwrap(),
            Some(42)
        );
    }

    #[test]
    fn pid_readiness_propagates_child_observation_errors() {
        let error = observe_container_pid(
            || None,
            || Err(io::Error::new(io::ErrorKind::PermissionDenied, "fixture")),
            || panic!("failed child observation must not sleep"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    fn events(oom: u64, oom_kill: u64, oom_group_kill: u64) -> MemoryEvents {
        MemoryEvents {
            oom,
            oom_kill,
            oom_group_kill,
        }
    }

    #[test]
    fn validates_runtime_generation_identifiers() {
        for value in [
            "550e8400-e29b-41d4-a716-446655440000",
            "stable:1",
            "A_B.C-2",
        ] {
            assert!(validate_runtime_generation(value).is_ok());
        }
        for value in ["", " leading", "/escape", "has space"] {
            assert!(validate_runtime_generation(value).is_err());
        }
        assert!(validate_runtime_generation(&"a".repeat(129)).is_err());
    }

    #[test]
    fn terminal_base64_is_strict_bounded_and_canonical() {
        for value in [b"".as_slice(), b"f", b"fo", b"foo", b"\0\xffterminal"] {
            let encoded = encode_base64(value);
            assert_eq!(
                decode_base64(&encoded, value.len()).expect("canonical base64"),
                value
            );
        }
        for invalid in ["=AAA", "A===", "Zm=8", "Zh==", "Zm9="] {
            assert!(decode_base64(invalid, 64).is_err());
        }
        assert!(decode_base64("Zm9v", 2).is_err());
    }

    #[test]
    fn terminal_ndjson_reader_rejects_oversize_and_unterminated_frames() {
        let mut valid = io::Cursor::new(b"{\"type\":\"close\",\"sequence\":1}\n".to_vec());
        assert!(
            read_bounded_terminal_line(&mut valid, 64)
                .expect("valid line")
                .is_some()
        );
        let mut oversized = io::Cursor::new(vec![b'x'; 65]);
        assert!(read_bounded_terminal_line(&mut oversized, 64).is_err());
        let mut unterminated = io::Cursor::new(b"{}".to_vec());
        assert!(read_bounded_terminal_line(&mut unterminated, 64).is_err());
    }

    #[test]
    fn terminal_commands_are_closed_and_sequence_bearing() {
        let stdin: TerminalCommand =
            serde_json::from_str(r#"{"type":"stdin","sequence":7,"data":"Zm9v"}"#)
                .expect("stdin command");
        let resize: TerminalCommand = serde_json::from_str(
            r#"{"type":"resize","sequence":8,"consoleSize":{"height":24,"width":80}}"#,
        )
        .expect("resize command");
        assert_eq!(stdin.sequence(), 7);
        assert_eq!(resize.sequence(), 8);
        assert!(matches!(stdin, TerminalCommand::Stdin { data, .. } if data == "Zm9v"));
        assert!(matches!(
            resize,
            TerminalCommand::Resize {
                console_size: ConsoleSize {
                    height: 24,
                    width: 80
                },
                ..
            }
        ));
        assert!(
            serde_json::from_str::<TerminalCommand>(
                r#"{"type":"close","sequence":9,"extra":true}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn terminal_crun_arguments_are_fixed_and_ordered() {
        let plan = TerminalPlan {
            schema: TERMINAL_PLAN_SCHEMA.into(),
            runtime_generation: "generation-001".into(),
            session_id: "session-001".into(),
            container_id: "container-001".into(),
            crun_executable: PathBuf::from("/usr/bin/crun"),
            runtime_root: PathBuf::from("/run/sandbox/crun"),
            process_path: PathBuf::from("/run/sandbox/session/process.json"),
            pid_file: PathBuf::from("/run/sandbox/session/exec.pid"),
            console_socket: PathBuf::from("/run/sandbox/session/console.sock"),
            initial_console_size: ConsoleSize {
                height: 24,
                width: 80,
            },
            max_frame_bytes: 64 * 1024,
        };
        assert_eq!(
            terminal_crun_arguments(&plan)
                .into_iter()
                .map(|value| value.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            [
                "--root",
                "/run/sandbox/crun",
                "exec",
                "--process",
                "/run/sandbox/session/process.json",
                "--pid-file",
                "/run/sandbox/session/exec.pid",
                "--console-socket",
                "/run/sandbox/session/console.sock",
                "container-001",
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn captures_linux_process_start_identity() {
        let identity = process_start_identity(std::process::id())
            .expect("the current Linux process must have a proc start identity");
        assert!(identity.starts_with("linux-proc-starttime:"));
    }

    #[test]
    fn parses_cgroup_v2_memory_events() {
        assert_eq!(
            parse_memory_events("low 0\nhigh 1\nmax 2\noom 3\noom_kill 4\noom_group_kill 5\n"),
            Some(events(3, 4, 5))
        );
        assert_eq!(parse_memory_events("oom 1\n"), None);
        assert_eq!(parse_memory_events("oom_kill invalid\n"), None);
    }

    #[test]
    fn accepts_only_the_unified_cgroup_membership() {
        assert_eq!(
            unified_cgroup_path("8:memory:/legacy\n0::/sandbox/workload-1\n"),
            Some(PathBuf::from("/sandbox/workload-1"))
        );
        assert_eq!(unified_cgroup_path("8:memory:/legacy\n"), None);
        assert_eq!(unified_cgroup_path("0::/sandbox/../escape\n"), None);
        assert_eq!(
            unified_cgroup_path("0::/sandbox/one\n0::/sandbox/two\n"),
            None
        );
    }

    #[test]
    fn cgroup_reads_are_bounded_and_require_utf8() {
        let mut valid = io::Cursor::new(b"0::/sandbox/workload-1\n".to_vec());
        assert_eq!(
            read_limited_utf8(&mut valid, 64),
            Some(String::from("0::/sandbox/workload-1\n"))
        );
        let mut oversized = io::Cursor::new(vec![b'x'; 65]);
        assert_eq!(read_limited_utf8(&mut oversized, 64), None);
        let mut invalid_utf8 = io::Cursor::new(vec![0xff]);
        assert_eq!(read_limited_utf8(&mut invalid_utf8, 64), None);
    }

    #[test]
    fn requires_kernel_counter_delta_and_kill_exit_for_oom() {
        let (killed, evidence) = classify_oom(events(0, 10, 0), events(1, 11, 0), Some(137), None);
        assert!(killed);
        assert_eq!(evidence.status, "observed");
        assert_eq!(evidence.oom_kill_delta, Some(1));
        assert!(evidence.exit_was_kill_compatible);
    }

    #[test]
    fn refuses_uncorrelated_oom_and_sigkill_false_positives() {
        let (counter_only, _) = classify_oom(events(0, 2, 0), events(1, 3, 0), Some(0), None);
        let (signal_only, evidence) = classify_oom(events(0, 2, 0), events(0, 2, 0), None, Some(9));
        assert!(!counter_only);
        assert!(!signal_only);
        assert_eq!(evidence.oom_kill_delta, Some(0));
        assert!(evidence.exit_was_kill_compatible);
    }
}

fn main() {
    if let Err(error) = execute() {
        eprintln!("{}", error.code);
        std::process::exit(70);
    }
}
