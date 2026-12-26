use serde::Serialize;

// Wasmtime reserves a little over 4 GiB of virtual address space for a
// component even when the guest's committed-memory limit is much smaller.
// Keep RLIMIT_AS bounded, but leave enough reservation headroom while the
// delegated cgroup continues to enforce the tighter physical-memory ceiling.
const ADDRESS_SPACE_OVERHEAD_BYTES: usize = 5 * 1024 * 1024 * 1024;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainmentReport {
    pub schema: &'static str,
    pub platform: &'static str,
    pub status: &'static str,
    pub applied: bool,
    pub controls: Vec<&'static str>,
    pub unavailable_controls: Vec<&'static str>,
    pub process_memory_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
}

fn process_memory_limit(guest_memory_bytes: usize) -> usize {
    guest_memory_bytes.saturating_add(ADDRESS_SPACE_OVERHEAD_BYTES)
}

fn failed(
    platform: &'static str,
    controls: Vec<&'static str>,
    process_memory_bytes: Option<usize>,
    failure: String,
) -> ContainmentReport {
    ContainmentReport {
        schema: "sandbox.wasm.containment/v1",
        platform,
        status: "failed",
        applied: false,
        controls,
        unavailable_controls: Vec::new(),
        process_memory_bytes,
        failure: Some(failure),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_unified_cgroup(input: &str) -> Option<String> {
    let mut selected = None;
    for line in input.lines().filter(|line| !line.is_empty()) {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let membership = fields.next()?;
        if hierarchy != "0" || !controllers.is_empty() || !membership.starts_with('/') {
            continue;
        }
        if selected.is_some()
            || membership.contains('\0')
            || membership
                .split('/')
                .any(|segment| segment == "." || segment == "..")
        {
            return None;
        }
        selected = Some(membership.to_string());
    }
    selected
}

#[cfg(any(target_os = "linux", test))]
fn parse_finite_cgroup_limit(input: &str) -> Option<u64> {
    let value = input.trim();
    if value.is_empty() || value == "max" || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(any(target_os = "linux", test))]
fn parse_effective_uid(input: &str) -> Option<u32> {
    let values = input
        .lines()
        .find_map(|line| line.strip_prefix("Uid:\t"))?
        .split_ascii_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (values.len() == 4).then_some(values[1])
}

#[cfg(windows)]
const RESTRICTED_CHILD_MARKER: &str = "--sandbox-restricted-child";

#[cfg(windows)]
pub fn is_restricted_child(args: &[String]) -> bool {
    args.first()
        .is_some_and(|value| value == RESTRICTED_CHILD_MARKER)
}

#[cfg(windows)]
fn quote_windows_argument(value: &str) -> String {
    if !value.is_empty()
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character == '"')
    {
        return value.to_string();
    }
    let mut result = String::from("\"");
    let mut backslashes = 0usize;
    for character in value.chars() {
        if character == '\\' {
            backslashes += 1;
        } else if character == '"' {
            result.push_str(&"\\".repeat(backslashes * 2 + 1));
            result.push('"');
            backslashes = 0;
        } else {
            result.push_str(&"\\".repeat(backslashes));
            backslashes = 0;
            result.push(character);
        }
    }
    result.push_str(&"\\".repeat(backslashes * 2));
    result.push('"');
    result
}

#[cfg(windows)]
pub fn launch_restricted_child(args: &[String]) -> Result<u32, String> {
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetTokenInformation, IsTokenRestricted,
        LUA_TOKEN, SID_AND_ATTRIBUTES, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
        TOKEN_USER, TokenUser, WRITE_RESTRICTED,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess,
        INFINITE, OpenProcessToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
        WaitForSingleObject,
    };

    fn last_error(operation: &str) -> String {
        format!("{operation} failed: {}", std::io::Error::last_os_error())
    }

    unsafe fn duplicate_inheritable(handle: HANDLE) -> Result<HANDLE, String> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err("worker standard handle is unavailable".into());
        }
        let process = unsafe { GetCurrentProcess() };
        let mut duplicate = null_mut();
        // SAFETY: source and target are the current process and the output
        // pointer remains valid for the duration of DuplicateHandle.
        if unsafe {
            DuplicateHandle(
                process,
                handle,
                process,
                &raw mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(last_error("DuplicateHandle"));
        }
        Ok(duplicate)
    }

    if is_restricted_child(args) {
        return Err("refusing to recursively launch a restricted worker child".into());
    }
    let executable = std::env::current_exe()
        .map_err(|error| format!("current worker executable could not be resolved: {error}"))?;
    let executable_string = executable.to_string_lossy().into_owned();
    let mut command = vec![
        quote_windows_argument(&executable_string),
        RESTRICTED_CHILD_MARKER.to_string(),
    ];
    command.extend(args.iter().map(|argument| quote_windows_argument(argument)));
    let mut command_line: Vec<u16> = command.join(" ").encode_utf16().chain([0]).collect();
    let application: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
    // A Unicode environment block is a sequence of NUL-terminated entries plus
    // a final NUL. Two NULs therefore represent an explicitly empty block.
    let empty_environment = [0u16, 0u16];

    // SAFETY: all Win32 buffers and structures remain live until the process is
    // created. Handles are closed on every completed/error path.
    unsafe {
        let process = GetCurrentProcess();
        let mut process_token = null_mut();
        let access = TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY;
        if OpenProcessToken(process, access, &raw mut process_token) == 0 {
            return Err(last_error("OpenProcessToken"));
        }

        let mut token_user_bytes = 0u32;
        let _ = GetTokenInformation(
            process_token,
            TokenUser,
            null_mut(),
            0,
            &raw mut token_user_bytes,
        );
        if token_user_bytes < size_of::<TOKEN_USER>() as u32 {
            CloseHandle(process_token);
            return Err(last_error("GetTokenInformation(TokenUser size)"));
        }
        let mut token_user_buffer = vec![0u8; token_user_bytes as usize];
        if GetTokenInformation(
            process_token,
            TokenUser,
            token_user_buffer.as_mut_ptr().cast(),
            token_user_bytes,
            &raw mut token_user_bytes,
        ) == 0
        {
            let error = last_error("GetTokenInformation(TokenUser)");
            CloseHandle(process_token);
            return Err(error);
        }
        let token_user = &*token_user_buffer.as_ptr().cast::<TOKEN_USER>();
        let restricting_sid = SID_AND_ATTRIBUTES {
            Sid: token_user.User.Sid,
            Attributes: 0,
        };
        let mut restricted_token = null_mut();
        if CreateRestrictedToken(
            process_token,
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED,
            0,
            null(),
            0,
            null(),
            1,
            &raw const restricting_sid,
            &raw mut restricted_token,
        ) == 0
        {
            let error = last_error("CreateRestrictedToken");
            CloseHandle(process_token);
            return Err(error);
        }
        CloseHandle(process_token);
        if IsTokenRestricted(restricted_token) == 0 {
            CloseHandle(restricted_token);
            return Err("CreateRestrictedToken returned a token without restricting SIDs".into());
        }

        let stdin_handle = match duplicate_inheritable(GetStdHandle(STD_INPUT_HANDLE)) {
            Ok(handle) => handle,
            Err(error) => {
                CloseHandle(restricted_token);
                return Err(error);
            }
        };
        let stdout_handle = match duplicate_inheritable(GetStdHandle(STD_OUTPUT_HANDLE)) {
            Ok(handle) => handle,
            Err(error) => {
                CloseHandle(stdin_handle);
                CloseHandle(restricted_token);
                return Err(error);
            }
        };
        let stderr_handle = match duplicate_inheritable(GetStdHandle(STD_ERROR_HANDLE)) {
            Ok(handle) => handle,
            Err(error) => {
                CloseHandle(stdout_handle);
                CloseHandle(stdin_handle);
                CloseHandle(restricted_token);
                return Err(error);
            }
        };
        let mut startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: stdin_handle,
            hStdOutput: stdout_handle,
            hStdError: stderr_handle,
            ..Default::default()
        };
        let mut child = PROCESS_INFORMATION::default();
        let created = CreateProcessAsUserW(
            restricted_token,
            application.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_UNICODE_ENVIRONMENT,
            empty_environment.as_ptr().cast(),
            null(),
            &raw mut startup,
            &raw mut child,
        );
        CloseHandle(stderr_handle);
        CloseHandle(stdout_handle);
        CloseHandle(stdin_handle);
        CloseHandle(restricted_token);
        if created == 0 {
            return Err(last_error("CreateProcessAsUserW(restricted worker)"));
        }
        CloseHandle(child.hThread);
        if WaitForSingleObject(child.hProcess, INFINITE) != WAIT_OBJECT_0 {
            let error = last_error("WaitForSingleObject(restricted worker)");
            CloseHandle(child.hProcess);
            return Err(error);
        }
        let mut exit_code = 0u32;
        if GetExitCodeProcess(child.hProcess, &raw mut exit_code) == 0 {
            let error = last_error("GetExitCodeProcess(restricted worker)");
            CloseHandle(child.hProcess);
            return Err(error);
        }
        CloseHandle(child.hProcess);
        Ok(exit_code)
    }
}

#[cfg(windows)]
pub fn apply(guest_memory_bytes: usize) -> ContainmentReport {
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{IsTokenRestricted, TOKEN_QUERY};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
        JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, OpenProcessToken,
        ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
    };

    const EXTENSION_POINT_DISABLE: u32 = 0x1;
    const IMAGE_LOAD_POLICY: u32 = 0x1 | 0x2 | 0x4;
    const UI_RESTRICTIONS: u32 = JOB_OBJECT_UILIMIT_HANDLES
        | JOB_OBJECT_UILIMIT_READCLIPBOARD
        | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
        | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
        | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
        | JOB_OBJECT_UILIMIT_GLOBALATOMS
        | JOB_OBJECT_UILIMIT_DESKTOP
        | JOB_OBJECT_UILIMIT_EXITWINDOWS;

    static JOB_HANDLE: OnceLock<isize> = OnceLock::new();
    let mut controls = Vec::new();
    let memory_limit = if std::env::args().any(|arg|arg=="plugin-isolated") {
        512 * 1024 * 1024
    } else { process_memory_limit(guest_memory_bytes) };
    if JOB_HANDLE.get().is_some() {
        return failed(
            "windows",
            controls,
            Some(memory_limit),
            "worker containment may be initialized only once".into(),
        );
    }

    // SAFETY: structures are initialized and remain live for each Win32 call.
    // Every handle and query result is checked. The Job handle is retained until
    // process exit so JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE remains meaningful.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!(
                    "OpenProcessToken failed: {}",
                    std::io::Error::last_os_error()
                ),
            );
        }
        let restricted = IsTokenRestricted(token) != 0;
        CloseHandle(token);
        if !restricted {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "worker primary token is not restricted".into(),
            );
        }
        controls.push("restricted-primary-token-verified");
        if std::env::vars_os().next().is_some() {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "worker child environment is not empty".into(),
            );
        }
        controls.push("empty-process-environment-verified");

        let extension_policy = EXTENSION_POINT_DISABLE;
        if SetProcessMitigationPolicy(
            ProcessExtensionPointDisablePolicy,
            (&raw const extension_policy).cast(),
            size_of::<u32>(),
        ) == 0
        {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!(
                    "SetProcessMitigationPolicy(extension points) failed: {}",
                    std::io::Error::last_os_error()
                ),
            );
        }
        let mut observed_extension_policy = 0u32;
        if GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessExtensionPointDisablePolicy,
            (&raw mut observed_extension_policy).cast(),
            size_of::<u32>(),
        ) == 0
            || observed_extension_policy & EXTENSION_POINT_DISABLE != EXTENSION_POINT_DISABLE
        {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "extension-point mitigation could not be verified".into(),
            );
        }
        controls.push("extension-points-disabled-verified");

        let image_policy = IMAGE_LOAD_POLICY;
        if SetProcessMitigationPolicy(
            ProcessImageLoadPolicy,
            (&raw const image_policy).cast(),
            size_of::<u32>(),
        ) == 0
        {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!(
                    "SetProcessMitigationPolicy(image load) failed: {}",
                    std::io::Error::last_os_error()
                ),
            );
        }
        let mut observed_image_policy = 0u32;
        if GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessImageLoadPolicy,
            (&raw mut observed_image_policy).cast(),
            size_of::<u32>(),
        ) == 0
            || observed_image_policy & IMAGE_LOAD_POLICY != IMAGE_LOAD_POLICY
        {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "image-load mitigation could not be verified".into(),
            );
        }
        controls.extend([
            "remote-image-load-disabled-verified",
            "low-integrity-image-load-disabled-verified",
            "system32-image-preferred-verified",
        ]);

        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                ),
            );
        }
        let mut information = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_JOB_MEMORY;
        information.BasicLimitInformation.ActiveProcessLimit = 1;
        information.ProcessMemoryLimit = memory_limit;
        information.JobMemoryLimit = memory_limit;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const information).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
        {
            let error = std::io::Error::last_os_error();
            CloseHandle(job);
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!("SetInformationJobObject(limits) failed: {error}"),
            );
        }
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: UI_RESTRICTIONS,
        };
        if SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        ) == 0
        {
            let error = std::io::Error::last_os_error();
            CloseHandle(job);
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!("SetInformationJobObject(UI restrictions) failed: {error}"),
            );
        }
        if AssignProcessToJobObject(job, GetCurrentProcess()) == 0 {
            let error = std::io::Error::last_os_error();
            CloseHandle(job);
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                format!("AssignProcessToJobObject failed: {error}"),
            );
        }

        let mut in_job = 0;
        let mut observed_limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut observed_ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        let limits_ok = QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw mut observed_limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        ) != 0;
        let ui_ok = QueryInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&raw mut observed_ui).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            null_mut(),
        ) != 0;
        let membership_ok = IsProcessInJob(GetCurrentProcess(), job, &raw mut in_job) != 0;
        let required_flags = information.BasicLimitInformation.LimitFlags;
        if !limits_ok
            || !ui_ok
            || !membership_ok
            || in_job == 0
            || observed_limits.BasicLimitInformation.LimitFlags & required_flags != required_flags
            || observed_limits.BasicLimitInformation.ActiveProcessLimit != 1
            || observed_limits.ProcessMemoryLimit != memory_limit
            || observed_limits.JobMemoryLimit != memory_limit
            || observed_ui.UIRestrictionsClass & UI_RESTRICTIONS != UI_RESTRICTIONS
        {
            CloseHandle(job);
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "Job Object controls could not be verified after assignment".into(),
            );
        }
        controls.extend([
            "job-membership-verified",
            "active-process-limit-verified",
            "process-memory-limit-verified",
            "job-memory-limit-verified",
            "die-on-unhandled-exception-verified",
            "kill-on-job-close-verified",
            "job-ui-restrictions-verified",
        ]);
        if JOB_HANDLE.set(job as isize).is_err() {
            CloseHandle(job);
            return failed(
                "windows",
                controls,
                Some(memory_limit),
                "worker containment handle initialization raced".into(),
            );
        }

        ContainmentReport {
            schema: "sandbox.wasm.containment/v1",
            platform: "windows",
            status: "enforced",
            applied: true,
            controls,
            unavailable_controls: Vec::new(),
            process_memory_bytes: Some(memory_limit),
            failure: None,
        }
    }
}

#[cfg(target_os = "linux")]
fn read_bounded_utf8(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;

    const MAX_BYTES: u64 = 64 * 1024;
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| format!("{} metadata failed: {error}", path.display()))?;
    if metadata.file_type().is_symlink() {
        return Err(format!("{} must not be a symbolic link", path.display()));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("{} open failed: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{} read failed: {error}", path.display()))?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(format!("{} exceeds the read bound", path.display()));
    }
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))
}

#[cfg(target_os = "linux")]
fn has_verified_delegated_cgroup(memory_limit: usize) -> bool {
    use std::path::{Path, PathBuf};

    let self_membership = read_bounded_utf8(Path::new("/proc/self/cgroup"))
        .ok()
        .and_then(|value| parse_unified_cgroup(&value));
    // SAFETY: getppid has no memory-safety preconditions.
    let parent = unsafe { libc::getppid() };
    let parent_membership = read_bounded_utf8(&PathBuf::from(format!("/proc/{parent}/cgroup")))
        .ok()
        .and_then(|value| parse_unified_cgroup(&value));
    let Some(membership) = self_membership else {
        return false;
    };
    if membership == "/" || parent_membership.as_deref() == Some(&membership) {
        return false;
    }

    let root = match std::fs::canonicalize("/sys/fs/cgroup") {
        Ok(value) => value,
        Err(_) => return false,
    };
    let relative = membership.trim_start_matches('/');
    let directory = match std::fs::canonicalize(root.join(relative)) {
        Ok(value) if value.starts_with(&root) => value,
        _ => return false,
    };
    let memory = read_bounded_utf8(&directory.join("memory.max"))
        .ok()
        .and_then(|value| parse_finite_cgroup_limit(&value));
    let pids = read_bounded_utf8(&directory.join("pids.max"))
        .ok()
        .and_then(|value| parse_finite_cgroup_limit(&value));
    matches!(memory, Some(value) if value <= memory_limit as u64)
        && matches!(pids, Some(value) if value <= 64)
}

// The socket service snapshots PID 1's namespace IDs before starting its
// private root. Non-root processes cannot normally stat /proc/1/ns/mnt.
#[cfg(target_os = "linux")]
fn verified_service_root() -> bool {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    let check = || -> Option<()> {
        let marker = Path::new("/host-namespaces");
        let stat = fs::symlink_metadata(marker).ok()?;
        if !stat.is_file() || stat.uid()!=0 || stat.mode() & 0o022 != 0 || stat.len()>128 {
            return None;
        }
        let original=read_bounded_utf8(marker).ok()?;
        let mut parts=original.split_whitespace();
        for name in ["mnt","net"] {
            let other=parts.next()?.parse::<u64>().ok()?;
            let current=fs::metadata(format!("/proc/self/ns/{name}")).ok()?.ino();
            if other==0 || current==other { return None; }
        }
        if parts.next().is_some(){return None;}
        let mounts=read_bounded_utf8(Path::new("/proc/self/mountinfo")).ok()?;
        let mut root=false;
        for line in mounts.lines(){
            let mut fields=line.split_ascii_whitespace();
            let source=fields.nth(3)?;
            let dest=fields.next()?;
            let ro=fields.next()?.split(',').any(|x|x=="ro");
            if dest=="/" {
                if !ro || !source.ends_with("/sandbox-wasi/root"){return None;}
                root=true;
            } else if matches!(dest, "/tmp"|"/var/tmp"|"/home"|"/root") {
                if !ro || !source.ends_with("/inaccessible/dir") {return None;}
            } else if !["/sys","/proc","/dev","/run"].iter().any(|p|dest==*p||dest.starts_with(&format!("{p}/"))) {
                return None;
            }
        }
        if !root{return None;}
        for item in fs::read_dir("/").ok()? {
            let entry=item.ok()?;
            let name=entry.file_name();
            if !matches!(name.to_str()?, "worker"|"env"|"host-namespaces"|"lib64"|"lib"|"usr"|"proc"|"dev"|"sys"|"run"|"etc"|"tmp"|"var"|"root"|"home") {return None;}
        }
        for name in ["/worker","/env"]{
            let meta=fs::symlink_metadata(name).ok()?;
            if !meta.is_file() || meta.uid()!=0 || meta.mode() & 0o022!=0{return None;}
        }
        let status=read_bounded_utf8(Path::new("/proc/self/status")).ok()?;
        for field in ["CapEff:","CapBnd:","CapPrm:","CapAmb:"] {
            let bits=status.lines().find_map(|l|l.strip_prefix(field))?.trim();
            if u64::from_str_radix(bits,16).ok()? != 0 {return None;}
        }
        Some(())
    };
    check().is_some()
}

#[cfg(target_os = "linux")]
fn has_parent_separated_mount_namespace() -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let self_namespace = match std::fs::metadata("/proc/self/ns/mnt") {
        Ok(value) => value,
        Err(_) => return false,
    };
    // SAFETY: getppid has no memory-safety preconditions.
    let parent = unsafe { libc::getppid() };
    let parent_namespace = match std::fs::metadata(PathBuf::from(format!("/proc/{parent}/ns/mnt")))
    {
        Ok(value) => value,
        Err(_) => return false,
    };
    self_namespace.dev() != parent_namespace.dev() || self_namespace.ino() != parent_namespace.ino()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn seccomp_audit_arch() -> u32 {
    0xc000_003e
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn blocked_syscalls() -> Vec<libc::c_long> {
    let mut calls = vec![
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_open_by_handle_at,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_process_vm_writev,
        libc::SYS_process_vm_readv,
        libc::SYS_pidfd_getfd,
        libc::SYS_kcmp,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_register,
        libc::SYS_io_uring_enter,
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendto,
        libc::SYS_sendmsg,
        libc::SYS_recvfrom,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_setuid,
        libc::SYS_setreuid,
        libc::SYS_setresuid,
        libc::SYS_setfsuid,
        libc::SYS_setgid,
        libc::SYS_setregid,
        libc::SYS_setresgid,
        libc::SYS_setfsgid,
        libc::SYS_capset,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_seccomp,
    ];
    calls.push(libc::SYS_open);
    calls.sort_unstable();
    calls.dedup();
    calls
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn install_seccomp_filter() -> Result<(), String> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;

    fn statement(code: u16, value: u32) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k: value,
        }
    }
    fn jump(code: u16, value: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt,
            jf,
            k: value,
        }
    }

    let architecture = seccomp_audit_arch();
    let mut filter = vec![
        statement(BPF_LD_W_ABS, 4),
        jump(BPF_JMP_JEQ_K, architecture, 1, 0),
        statement(BPF_RET_K, SECCOMP_RET_KILL_PROCESS),
        statement(BPF_LD_W_ABS, 0),
    ];
    const BPF_JMP_JGE_K: u16 = 0x35;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    filter.push(jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1));
    filter.push(statement(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    for syscall in blocked_syscalls() {
        let number = u32::try_from(syscall)
            .map_err(|_| "seccomp syscall number is not representable".to_string())?;
        filter.push(jump(BPF_JMP_JEQ_K, number, 0, 1));
        filter.push(statement(
            BPF_RET_K,
            SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        ));
    }
    filter.push(statement(BPF_RET_K, SECCOMP_RET_ALLOW));
    let length = u16::try_from(filter.len())
        .map_err(|_| "seccomp filter exceeds the kernel instruction bound".to_string())?;
    let program = libc::sock_fprog {
        len: length,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: the BPF program remains live throughout seccomp(2). It begins
    // with an architecture gate, contains only forward jumps, and terminates
    // in RET on every path. no_new_privs was set and queried before this
    // function runs. TSYNC makes installation fail rather than leaving any
    // pre-existing worker thread outside the filter.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            (&raw const program) as libc::c_ulong,
        )
    };
    if result != 0 {
        return Err(format!(
            "thread-synchronized seccomp filter installation failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: PR_GET_SECCOMP has no pointer arguments.
    if unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2 {
        return Err("PR_GET_SECCOMP did not report filter mode".into());
    }
    Ok(())
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn install_seccomp_filter() -> Result<(), String> {
    Err("seccomp filter has no audited program for this Linux architecture".into())
}

#[cfg(target_os = "linux")]
pub fn apply(guest_memory_bytes: usize) -> ContainmentReport {
    let mut controls = Vec::new();
    let memory_limit = process_memory_limit(guest_memory_bytes);
    let address_space = match libc::rlim_t::try_from(memory_limit) {
        Ok(value) => value,
        Err(_) => {
            return failed(
                "linux",
                controls,
                None,
                "process memory limit is not representable by rlim_t".into(),
            );
        }
    };

    // SAFETY: prctl/getrlimit/setrlimit receive fixed operation codes and
    // initialized values. Each control is queried again before it is reported.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
        {
            return failed(
                "linux",
                controls,
                Some(memory_limit),
                format!(
                    "PR_SET_NO_NEW_PRIVS failed: {}",
                    std::io::Error::last_os_error()
                ),
            );
        }
        controls.push("no-new-privileges-verified");

        let limits = [
            (libc::RLIMIT_CORE, 0, "core-dump-disabled-verified"),
            (libc::RLIMIT_NOFILE, 64, "file-descriptor-limit-verified"),
            (
                libc::RLIMIT_AS,
                address_space,
                "address-space-limit-verified",
            ),
            (libc::RLIMIT_MEMLOCK, 0, "locked-memory-disabled-verified"),
        ];
        for (resource, value, name) in limits {
            let requested = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            if libc::setrlimit(resource, &raw const requested) != 0 {
                return failed(
                    "linux",
                    controls,
                    Some(memory_limit),
                    format!(
                        "setrlimit({name}) failed: {}",
                        std::io::Error::last_os_error()
                    ),
                );
            }
            let mut observed = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(resource, &raw mut observed) != 0
                || observed.rlim_cur != value
                || observed.rlim_max != value
            {
                return failed(
                    "linux",
                    controls,
                    Some(memory_limit),
                    format!("getrlimit({name}) did not match the requested limit"),
                );
            }
            controls.push(name);
        }
    }

    let mut real_uid = 0;
    let mut effective_uid = 0;
    let mut saved_uid = 0;
    // SAFETY: getresuid writes to three valid uid_t locations.
    if unsafe {
        libc::getresuid(
            &raw mut real_uid,
            &raw mut effective_uid,
            &raw mut saved_uid,
        )
    } != 0
    {
        return failed(
            "linux",
            controls,
            Some(memory_limit),
            format!("getresuid failed: {}", std::io::Error::last_os_error()),
        );
    }
    if effective_uid == 0 {
        return failed(
            "linux",
            controls,
            Some(memory_limit),
            "the Wasm worker refuses to execute as root; launch it under a dedicated non-root UID"
                .into(),
        );
    }
    if real_uid != effective_uid || saved_uid != effective_uid {
        return failed(
            "linux",
            controls,
            Some(memory_limit),
            "the Wasm worker UID set retains a different real or saved identity".into(),
        );
    }
    controls.push("non-root-uid-set-verified");

    let mut unavailable_controls = Vec::new();
    // SAFETY: getppid has no memory-safety preconditions.
    let parent = unsafe { libc::getppid() };
    let parent_uid = read_bounded_utf8(&std::path::PathBuf::from(format!("/proc/{parent}/status")))
        .ok()
        .and_then(|value| parse_effective_uid(&value));
    if parent_uid.is_some_and(|value| value != effective_uid) {
        controls.push("dedicated-uid-separated-from-parent-verified");
    } else {
        unavailable_controls.push("dedicated-uid-launcher-separation");
    }

    if has_verified_delegated_cgroup(memory_limit) {
        controls.push("delegated-cgroup-v2-memory-and-pids-verified");
    } else {
        unavailable_controls.push("delegated-cgroup-v2-memory-and-pids");
    }
    if verified_service_root() {
        controls.push("read-only-service-root-verified");
        controls.push("private-mount-and-network-namespaces-verified");
        controls.push("capability-sets-empty-verified");
    } else if has_parent_separated_mount_namespace() {
        controls.push("mount-namespace-separated-from-parent-observed");
        unavailable_controls.push("empty-read-only-mount-tree");
    } else {
        unavailable_controls.push("mount-namespace");
    }

    if let Err(error) = install_seccomp_filter() {
        return failed("linux", controls, Some(memory_limit), error);
    }
    controls.push("seccomp-dangerous-syscalls-deny-filter-verified");

    if std::env::vars_os().next().is_none() {
        controls.push("empty-process-environment-observed");
    } else {
        unavailable_controls.push("empty-process-environment");
    }
    ContainmentReport {
        schema: "sandbox.wasm.containment/v1",
        platform: "linux",
        status: if unavailable_controls.is_empty() {
            "enforced"
        } else {
            "partial"
        },
        applied: true,
        controls,
        unavailable_controls,
        process_memory_bytes: Some(memory_limit),
        failure: None,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn apply(_guest_memory_bytes: usize) -> ContainmentReport {
    failed(
        "unsupported",
        Vec::new(),
        None,
        "the Wasm worker has no OS containment implementation for this platform".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_bound_has_fixed_runtime_overhead() {
        assert_eq!(process_memory_limit(64 * 1024 * 1024), 5184 * 1024 * 1024);
        assert_eq!(process_memory_limit(usize::MAX), usize::MAX);
    }

    #[test]
    fn failed_report_never_claims_application() {
        let report = failed(
            "test",
            vec!["verified-before-failure"],
            Some(10),
            "denied".into(),
        );
        assert!(!report.applied);
        assert_eq!(report.status, "failed");
        assert_eq!(report.controls, vec!["verified-before-failure"]);
        assert_eq!(report.failure.as_deref(), Some("denied"));
    }

    #[test]
    fn parses_only_one_safe_unified_cgroup_membership() {
        assert_eq!(
            parse_unified_cgroup("8:memory:/legacy\n0::/sandbox/worker-1\n"),
            Some("/sandbox/worker-1".to_string())
        );
        assert_eq!(parse_unified_cgroup("8:memory:/legacy\n"), None);
        assert_eq!(parse_unified_cgroup("0::/sandbox/../escape\n"), None);
        assert_eq!(
            parse_unified_cgroup("0::/sandbox/one\n0::/sandbox/two\n"),
            None
        );
    }

    #[test]
    fn cgroup_limits_must_be_finite_canonical_integers() {
        assert_eq!(
            parse_finite_cgroup_limit("1073741824\n"),
            Some(1_073_741_824)
        );
        assert_eq!(parse_finite_cgroup_limit("max\n"), None);
        assert_eq!(parse_finite_cgroup_limit("1.5\n"), None);
        assert_eq!(parse_finite_cgroup_limit(""), None);
    }

    #[test]
    fn reads_only_the_effective_uid_from_a_complete_proc_status_set() {
        assert_eq!(
            parse_effective_uid("Name:\tworker\nUid:\t1000\t1001\t1001\t1001\n"),
            Some(1001)
        );
        assert_eq!(parse_effective_uid("Uid:\t1000\t1001\n"), None);
        assert_eq!(parse_effective_uid("Uid:\troot\t1001\t1001\t1001\n"), None);
    }

    #[cfg(windows)]
    #[test]
    fn restricted_child_command_line_quotes_windows_arguments() {
        assert_eq!(quote_windows_argument("plain"), "plain");
        assert_eq!(quote_windows_argument(""), "\"\"");
        assert_eq!(
            quote_windows_argument(r"C:\a b\plan.json"),
            r#""C:\a b\plan.json""#
        );
        assert_eq!(quote_windows_argument("a\\\"b"), r#""a\\\"b""#);
        assert_eq!(quote_windows_argument("trailing \\"), r#""trailing \\""#);
    }
}
