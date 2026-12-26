#![no_std]
#[link(wasm_import_module = "sandbox")]
extern "C" {
    #[link_name = "metrics.read"] fn metrics_read(arg: i32) -> i32;
    #[link_name = "output.write"] fn output_write(arg: i32) -> i32;
}

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    unsafe { let mib = metrics_read(0); output_write(if mib < 0 { 65535 } else { mib.min(65534) }) }
}
