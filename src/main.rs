//! sha256sum — thin CLI entry point.
//!
//! The library lives in `src/lib.rs`; this binary only wires argv/stdout.

#![forbid(unsafe_code)]

use sigmaos_sha256sum_lib::{hash_reader, parse_check_line, tag_format, to_hex};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "Usage: sigmaos-sha256sum [OPTION]... [FILE]...\n\
\n\
Print or check SHA-256 checksums.\n\
\n\
With no FILE, or when FILE is -, read standard input.\n\
\n\
\t-b, --binary         read in binary mode (default on Unix)\n\
\t-c, --check          read checksums from the FILEs and check them\n\
\t-t, --tag            create a BSD-style checksum\n\
\t-U, --universal      (accepted; same as --tag)\n\
\t\t\t\t--help        display this help and exit\n\
\t\t\t\t--version     output version information and exit\n";

fn main() -> ExitCode {
    let mut check = false;
    let mut tag = false;
    let mut files: Vec<String> = Vec::new();
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "-b" | "--binary" => {}
            "-c" | "--check" => check = true,
            "-t" | "--tag" | "-U" | "--universal" => tag = true,
            "--help" | "-h" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--version" | "-V" => {
                println!("sigmaos-sha256sum 0.1.0");
                return ExitCode::SUCCESS;
            }
            _ if a.starts_with('-') && a != "-" => {
                eprintln!(
                    "sha256sum: invalid option -- '{}'",
                    a.trim_start_matches('-')
                );
                return ExitCode::from(1);
            }
            _ => files.push(a),
        }
    }
    if check {
        return run_check(&files);
    }
    run_hash(&files, tag)
}

fn hash_one(path: &str, tag: bool) -> io::Result<String> {
    let display = if path == "-" { "-" } else { path };
    let digest = if path == "-" {
        hash_reader(io::stdin().lock())?
    } else {
        hash_reader(File::open(path)?)?
    };
    if tag {
        Ok(tag_format(display, &digest))
    } else {
        Ok(format!("{}  {}", to_hex(&digest), display))
    }
}

fn run_hash(files: &[String], tag: bool) -> ExitCode {
    let list: Vec<String> = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut failed = false;
    for f in &list {
        match hash_one(f, tag) {
            Ok(line) => println!("{line}"),
            Err(e) => {
                eprintln!("sha256sum: {}: {}", f, e);
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_check(files: &[String]) -> ExitCode {
    let list: Vec<String> = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut total = 0usize;
    let mut failed = 0usize;
    let mut bad_format = 0usize;
    for f in &list {
        let reader: Box<dyn BufRead> = if f == "-" {
            Box::new(io::stdin().lock())
        } else {
            match File::open(f) {
                Ok(fh) => Box::new(BufReader::new(fh)),
                Err(e) => {
                    eprintln!("sha256sum: {}: {}", f, e);
                    return ExitCode::from(1);
                }
            }
        };
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("sha256sum: read error: {e}");
                    return ExitCode::from(2);
                }
            };
            match parse_check_line(&line) {
                Ok(None) => {}
                Ok(Some(entry)) => {
                    total += 1;
                    match verify_entry(&entry) {
                        Ok(true) => println!("{}: OK", entry.path),
                        Ok(false) => {
                            println!("{}: FAILED", entry.path);
                            println!("sha256sum: WARNING: 1 computed checksum did NOT match");
                            failed += 1;
                        }
                        Err(e) => {
                            eprintln!("sha256sum: {}: {}", entry.path, e);
                            failed += 1;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("sha256sum: {}: {}", f, e);
                    bad_format += 1;
                }
            }
        }
    }
    if bad_format > 0 {
        eprintln!(
            "sha256sum: WARNING: {bad_format} line{} improperly formatted",
            if bad_format == 1 { "" } else { "s" }
        );
    }
    if failed > 0 {
        eprintln!(
            "sha256sum: WARNING: {failed} computed checksum{} did NOT match",
            if failed == 1 { "" } else { "s" }
        );
        ExitCode::from(1)
    } else if total == 0 {
        eprintln!("sha256sum: no properly formatted checksum lines found");
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn verify_entry(entry: &sigmaos_sha256sum_lib::CheckEntry) -> io::Result<bool> {
    let path = Path::new(&entry.path);
    if path.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    }
    // Checksum files record paths relative to the check file's dir;
    // GNU resolves relative to CWD — we do the same.
    let file = File::open(path)?;
    let digest = hash_reader(file)?;
    Ok(to_hex(&digest).eq_ignore_ascii_case(&entry.expected))
}
