use std::process::Command;

const NOTICE: &str = "Using Undertext's notary or gateway means you accept the Undertext Capture terms: https://capture.undertext.sh/terms";

#[test]
fn terms_notice_is_shown_once_across_commands() {
    let config = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_undertext-capture"))
            .env("XDG_CONFIG_HOME", config.path())
            .args(args)
            .output()
            .unwrap()
    };

    // Help does not count as running a command.
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stderr).contains(NOTICE));

    // Invalid local files keep both commands offline while exercising startup.
    let first = run(&["seal", "invalid.txt", "--key-file", "unused.key"]);
    assert!(!first.status.success());
    let stderr = String::from_utf8(first.stderr).unwrap();
    assert_eq!(stderr.lines().filter(|line| *line == NOTICE).count(), 1);
    assert!(first.stdout.is_empty());

    let second = run(&["verify", "missing.llmtrace"]);
    assert!(!second.status.success());
    assert!(!String::from_utf8_lossy(&second.stderr).contains(NOTICE));
}

#[test]
fn an_unwritable_config_does_not_hide_the_notice_or_block_the_command() {
    let config = tempfile::NamedTempFile::new().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_undertext-capture"))
        .env("XDG_CONFIG_HOME", config.path())
        .args(["seal", "invalid.txt", "--key-file", "unused.key"])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains(NOTICE));
    assert!(stderr.contains("is not a .llmcapture"));
}
