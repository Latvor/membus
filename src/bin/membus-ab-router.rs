use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match membus::router::parse_router_args(args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    let result = membus::router::run_router_cli(command).await;
    if let Err(err) = &result {
        eprintln!("error: {err}");
    }
    ExitCode::from(membus::router::router_cli_exit_code(&result))
}
