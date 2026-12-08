//! Integration tests for the `eep-cli` binary (exit codes, hostile input, no panics).

use std::process::Command;

#[test]
fn help_exits_zero_and_describes_subcommands() {
    let output = Command::new(env!("CARGO_BIN_EXE_eep-cli"))
        .env_clear()
        .arg("--help")
        .output()
        .expect("spawn eep-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("status"));
    assert!(stdout.contains("quarantine"));
    assert!(stdout.contains("rules"));
}

#[test]
fn invalid_arguments_exit_code_2_without_panicking() {
    let output = Command::new(env!("CARGO_BIN_EXE_eep-cli"))
        .env_clear()
        .arg("--definitely-unknown-flag")
        .output()
        .expect("spawn eep-cli");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("panicked at"));
}

#[test]
fn unreachable_socket_returns_clean_error_without_panicking() {
    let output = Command::new(env!("CARGO_BIN_EXE_eep-cli"))
        .env_clear()
        .args(["--socket", "/tmp/eep-nonexistent-test.sock", "status"])
        .output()
        .expect("spawn eep-cli");

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("error:"));
    assert!(!stderr.contains("panicked at"));
}
