use std::process::ExitCode;
use std::time::Duration;

const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match membus::cli::parse_args(args) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: failed to build async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let res = rt.block_on(membus::cli::execute(command));
    // Bound runtime teardown so timed-out spawn_blocking flushes during resident shutdown
    // cannot hang process exit past the documented termination grace period.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);

    if let Err(err) = res {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
