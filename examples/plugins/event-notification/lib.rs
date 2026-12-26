#![no_std]
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "event.read"] fn event_read(arg: i32) -> i32;
    #[link_name = "event.emit"] fn event_emit(arg: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    unsafe { if event_read(0)==4 {event_emit(401)} else {0} }
}
