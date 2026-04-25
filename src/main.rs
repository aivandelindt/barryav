mod hash;
mod heuristics;
mod report;
mod scanner;
mod signatures;

use clap::Parser;
use std::path::PathBuf;
use std::process;

static SIGNATURES_JSON: &str = include_str!("../signatures/signatures.json");

#[derive(Parser, Debug)]
#[command(name = "rust-av")]
#[command(about = "Rust antivirus & trojan detector", long_about = None)]
struct Args {
    /// Directory or file to scan
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Show only HIGH severity detections
    #[arg(long)]
    high_only: bool,
}

fn main() {
    let args = Args::parse();

    let db = match signatures::SignatureDb::load(SIGNATURES_JSON) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("Failed to load signatures: {e}");
            process::exit(2);
        }
    };

    println!("Scanning: {}", args.path.display());

    let mut report = match scanner::scan(&args.path, &db) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Scan failed: {e}");
            process::exit(2);
        }
    };

    if args.high_only {
        report.detections.retain(|d| matches!(d.severity, report::Severity::High));
    }

    report.print();

    if report.has_threats() {
        process::exit(1);
    }
}
