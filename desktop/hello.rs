fn main() {
    if std::env::var("SANDBOX_HOST_SECRET").is_ok() {
        eprintln!("host environment leaked into the guest");
        std::process::exit(7);
    }
    println!("sandbox-wasm-ok");
}
