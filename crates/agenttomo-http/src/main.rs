use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    agenttomo_http::cli::run_from_env().await
}
