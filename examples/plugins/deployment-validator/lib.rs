#![no_std]
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "event.read"] fn event_read(arg: i32) -> i32;
    #[link_name = "workload.info"] fn workload_info(arg: i32) -> i32;
    #[link_name = "config.read"] fn config_read(arg: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    unsafe { if event_read(0)==0 {return 0;} let mb=workload_info(1); if mb>0 && mb<=config_read(0) {0} else {1} }
}
