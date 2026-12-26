#![no_std]
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "workload.info"] fn workload_info(arg: i32) -> i32;
    #[link_name = "health.report"] fn health_report(arg: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    unsafe { health_report(match workload_info(0) {1=>0, 0=>1, _=>2}) }
}
