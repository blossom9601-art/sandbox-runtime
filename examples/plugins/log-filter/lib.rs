#![no_std]
mod sandbox;

#[no_mangle]
pub extern "C" fn handle() -> i32 {
    let code=match sandbox::event() {
        Some(sandbox::Event::ContainerFailure) => 401,
        Some(sandbox::Event::ContainerExit) => match sandbox::exit_code() {
            Some(n) if n != 0 => 402,
            _ => return 0,
        },
        _ => return 0,
    };
    match sandbox::log_write(code) { Ok(()) => 0, Err(_) => 1 }
}
