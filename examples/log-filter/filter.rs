//! Build with rustc --edition=2021 --target=wasm32-wasip2 -C opt-level=s -C panic=abort.
//! No filesystem, inherited environment, network, clock or external crates.
//! Input is a bounded UTF-8 frame. The first part is an administrator vocabulary.
//! Later parts are independent fields, never spliced across a role boundary.
use std::collections::BTreeSet;
use std::io::{self, Read, Write};

fn project(input: &str) -> Option<String> {
    let mut parts = input.split('\0');
    let terms = parts.next()?;
    let allowed: BTreeSet<&str> = terms.split(' ').collect();
    if allowed.is_empty() || allowed.len() > 8192 || allowed.iter().any(|term| {
        !(2..=48).contains(&term.chars().count()) || !term.chars().all(char::is_alphabetic)
    }) {
        return None;
    }
    let mut out = Vec::new();
    for field in parts {
        let mut kept = Vec::new();
        for item in field.split(|ch: char| !ch.is_alphabetic()) {
            if let Some(known) = allowed.get(item) {
                // Only the policy's own strings can be emitted, not substrings of a match.
                kept.push(*known);
            }
        }
        if kept.is_empty() || out.len() == 129 {
            return None;
        }
        out.push(kept.join(" "));
    }
    if out.is_empty() { None } else { Some(out.join("\0")) }
}

fn main() {
    let mut data = String::new();
    if io::stdin().take(65537).read_to_string(&mut data).is_err() || data.len() > 65536 {
        std::process::exit(2);
    }
    match project(&data) {
        Some(output) if output.len() <= 32768 => {
            if io::stdout().write_all(output.as_bytes()).is_err() {
                std::process::exit(3);
            }
        }
        _ => std::process::exit(2),
    }
}
