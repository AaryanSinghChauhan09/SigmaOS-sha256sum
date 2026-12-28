//! sha256sum — thin CLI entry point.
//!
//! The library lives in `src/lib.rs`; this binary only wires argv/stdout.

use sha256sum_lib::{Component, ComponentLifecycle};

fn main() {
    let mut component = Component::new();
    if let Err(e) = component.init().and_then(|_| component.run()) {
        eprintln!("sha256sum: {e}");
        std::process::exit(1);
    }
    println!("sha256sum: ok");
}
