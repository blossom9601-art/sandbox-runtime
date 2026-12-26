#![no_std]
mod sandbox;

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    // Never copy an exact failure code or a potentially large sequence into output.
    let Some(sandbox::Event::ContainerExit) = sandbox::event() else { return 0 };
    let class = match sandbox::exit_code() {
        Some(0) => 0,
        Some(_) => 1,
        None => u16::MAX,
    };
    match sandbox::output_write(class) { Ok(()) => 0, Err(_) => 1 }
}
