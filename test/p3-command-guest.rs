wit_bindgen::generate!({path:"wit",world:"wasi:cli/command",generate_all});
struct Sum;
export!(Sum);
impl exports::wasi::cli::run::Guest for Sum {
    async fn run() -> Result<(),()> {
        let argv=wasi::cli::environment::get_arguments();
        if !wasi::cli::environment::get_environment().is_empty(){return Err(())}
        let mut sum=0u64;
        for value in argv.iter().skip(1) {
            sum=sum.checked_add(value.parse::<u64>().map_err(|_|())?).ok_or(())?;
        }
        println!("sum={sum}");
        Ok(())
    }
}
