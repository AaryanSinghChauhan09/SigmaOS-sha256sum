//! CLI-level tests for sigmaos-sha256sum (AAA).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sigmaos-sha256sum")
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sha256-{tag}-{}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn help_and_version() {
    assert!(Command::new(bin())
        .arg("--help")
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(bin())
        .arg("--version")
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn stdin_empty_vector() {
    let out = Command::new(bin())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  -"));
}

#[test]
fn file_hash_matches_known() {
    let d = tmpdir("file");
    let f = d.join("hello.txt");
    fs::write(&f, "hello world\n").unwrap();
    let out = Command::new(bin()).arg(&f).output().unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    // cross-check with system sha256sum
    let sys = Command::new("sha256sum").arg(&f).output().unwrap();
    assert_eq!(s.trim(), String::from_utf8_lossy(&sys.stdout).trim());
}

#[test]
fn tag_mode() {
    let d = tmpdir("tag");
    let f = d.join("a.bin");
    fs::write(&f, b"\x00\x01\x02").unwrap();
    let out = Command::new(bin())
        .args(["--tag", &f.to_string_lossy()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.starts_with("SHA256 ("), "got: {s}");
    assert!(s.contains(") = "));
}

#[test]
fn check_mode_ok_and_failed() {
    let d = tmpdir("check");
    let f = d.join("data.txt");
    fs::write(&f, "payload").unwrap();
    // generate checksum file with our own binary
    let hash_out = Command::new(bin()).arg(&f).output().unwrap();
    let line = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
    // rewrite path to absolute already is; chdir into dir for relative check
    let sumfile = d.join("sums.txt");
    fs::write(&sumfile, format!("{line}\n")).unwrap();

    let out = Command::new(bin())
        .args(["--check", sumfile.to_str().unwrap()])
        .current_dir(&d)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK"));

    // corrupt the file → FAILED + exit 1
    fs::write(&f, "tampered").unwrap();
    let out = Command::new(bin())
        .args(["-c", sumfile.to_str().unwrap()])
        .current_dir(&d)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAILED"));
}

#[test]
fn check_mode_missing_file_fails() {
    let d = tmpdir("missing");
    let sumfile = d.join("sums.txt");
    fs::write(&sumfile, format!("{}  nope.txt\n", "0".repeat(64))).unwrap();
    let out = Command::new(bin())
        .args(["-c", sumfile.to_str().unwrap()])
        .current_dir(&d)
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn invalid_option_fails() {
    let out = Command::new(bin()).arg("--bogus").output().unwrap();
    assert!(!out.status.success());
}
