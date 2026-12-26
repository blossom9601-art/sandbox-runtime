// Sandbox core Wasm ABI v1. Regenerate bindings if capabilities change.
#![allow(dead_code)]
#[derive(Copy, Clone)]
pub enum HostError { Rejected }
pub type HostResult = Result<(), HostError>;
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "event.read"] fn raw_event_read(value: i32) -> i32;
    #[link_name = "output.write"] fn raw_output_write(value: i32) -> i32;
}
pub fn event_code() -> Option<u32> {
    let n = unsafe { raw_event_read(0) };
    if n < 0 { None } else { Some(n as u32) }
}
pub fn sequence() -> Option<u32> {
    let n = unsafe { raw_event_read(1) };
    if n < 0 { None } else { Some(n as u32) }
}
pub fn exit_code() -> Option<u32> {
    let n = unsafe { raw_event_read(2) };
    if n < 0 { None } else { Some(n as u32) }
}
pub fn output_write(value: u16) -> HostResult {
    match unsafe { raw_output_write(value as i32) } {
        0 => Ok(()), _ => Err(HostError::Rejected),
    }
}
#[derive(Copy, Clone)]
#[repr(u16)]
pub enum Event {
    ContainerStart = 1,
    ContainerStop = 2,
    ContainerRestart = 3,
    ContainerFailure = 4,
    ContainerCreate = 5,
    ContainerDelete = 6,
    ContainerExit = 7,
    DeploymentValidate = 8,
    ContainerBeforeStart = 9,
    ScheduleTick = 10,
}
pub fn event() -> Option<Event> {
    match event_code()? {
        1 => Some(Event::ContainerStart),
        2 => Some(Event::ContainerStop),
        3 => Some(Event::ContainerRestart),
        4 => Some(Event::ContainerFailure),
        5 => Some(Event::ContainerCreate),
        6 => Some(Event::ContainerDelete),
        7 => Some(Event::ContainerExit),
        8 => Some(Event::DeploymentValidate),
        9 => Some(Event::ContainerBeforeStart),
        10 => Some(Event::ScheduleTick),
        _ => None,
    }
}
