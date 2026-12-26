#![no_std]
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "event.read"] fn event_read(arg: i32) -> i32;
    #[link_name = "log.write"] fn log_write(arg: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    unsafe { log_write(event_read(0)) }
}
