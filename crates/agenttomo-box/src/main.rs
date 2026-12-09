#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    agenttomo_box::run_cli(agenttomo_box::CliOptions::default())
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "agenttomo-box: Linux-only sandbox runtime (requires ptrace, seccomp, namespaces, and TPROXY)"
    );
    std::process::ExitCode::from(125)
}
