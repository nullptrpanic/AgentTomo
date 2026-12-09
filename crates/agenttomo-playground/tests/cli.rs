use std::{fs, path::PathBuf, process::Command};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("agenttomo-pg-cli-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn public_help_describes_playground_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_agenttomo-playground"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("agenttomo-playground:24.04"));
    assert!(help.contains("--image"));
    assert!(help.contains("--box-bin"));
}

#[test]
fn playground_config_flag_reads_config_json_from_the_working_directory() {
    let dir = TempDir::new();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_agenttomo-playground"))
            .arg("-c")
            .current_dir(&dir.0)
            .output()
            .unwrap()
    };
    let missing = run();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("config.json"));

    fs::write(
        dir.0.join("config.json"),
        r#"{"listen":"broken","agents":[]}"#,
    )
    .unwrap();
    let invalid = run();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("listen"));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_host_refuses_to_start_local_docker_sandboxes() {
    let dir = TempDir::new();
    fs::write(
        dir.0.join("config.json"),
        r#"{"listen":"127.0.0.1:0","agents":[]}"#,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_agenttomo-playground"))
        .arg("-c")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Linux host"),
        "expected Linux-host guard message, got: {stderr}"
    );
}
