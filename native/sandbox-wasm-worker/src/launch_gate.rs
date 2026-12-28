// Bound simultaneous restricted process creation. A permit is a local scheduling
// hint, never an authorization decision. It holds no plugin identity or data.
// The kernel abandons the permit when the parent exits unexpectedly.
use std::ptr::null;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, GetProcessAffinityMask, ReleaseMutex,
    WaitForMultipleObjects,
};

pub struct Slots {
    handles: Vec<HANDLE>,
    owned: Option<usize>,
}

impl Drop for Slots {
    fn drop(&mut self) {
        // SAFETY: acquire and drop run on the launching thread. All handles
        // were opened here, have no inheritance and are closed exactly once.
        unsafe {
            if let Some(i) = self.owned.take() {
                ReleaseMutex(self.handles[i]);
            }
            for h in self.handles.drain(..) { CloseHandle(h); }
        }
    }
}

pub fn acquire() -> Result<Option<Slots>, String> {
    let (mut cpus, mut system) = (0_usize, 0_usize);
    let mut slots = Slots { handles: Vec::new(), owned: None };
    // SAFETY: the mask outputs are writable, names are NUL-terminated, and
    // the vector is never modified while the OS is waiting on its handles.
    unsafe {
        if GetProcessAffinityMask(GetCurrentProcess(), &mut cpus, &mut system) == 0 || cpus == 0 {
            return Err("worker affinity unavailable".into());
        }
        let count = (cpus.count_ones() / 2).clamp(1, 4);
        for i in 0..count {
            let label = format!("Local\\SandboxWorkspace.Plugin.Launch.v1.{i}");
            let name: Vec<u16> = label.encode_utf16().chain([0]).collect();
            let handle = CreateMutexW(null(), 0, name.as_ptr());
            if handle.is_null() { return Err("worker capacity unavailable".into()); }
            slots.handles.push(handle);
        }
        let status = WaitForMultipleObjects(count, slots.handles.as_ptr(), 0, 3000);
        if status == WAIT_TIMEOUT { return Ok(None); }
        let index = if status >= WAIT_ABANDONED && status < WAIT_ABANDONED + count {
            status - WAIT_ABANDONED
        } else if status < WAIT_OBJECT_0 + count {
            status - WAIT_OBJECT_0
        } else {
            return Err("worker admission failure".into());
        };
        slots.owned = Some(index as usize);
    }
    Ok(Some(slots))
}
