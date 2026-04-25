use std::path::Path;

#[path = "../src/hash.rs"]
mod hash;
#[path = "../src/report.rs"]
mod report;
#[path = "../src/signatures.rs"]
mod signatures;
#[path = "../src/heuristics.rs"]
mod heuristics;
#[path = "../src/scanner.rs"]
mod scanner;

static SIGNATURES_JSON: &str = include_str!("../signatures/signatures.json");

#[test]
fn integration_clean_file_no_detections() {
    let db = signatures::SignatureDb::load(SIGNATURES_JSON).unwrap();
    let report = scanner::scan(Path::new("tests/fixtures/clean.txt"), &db).unwrap();
    assert_eq!(report.scanned, 1);
    assert!(!report.has_threats());
}

#[test]
fn integration_eicar_hash_detected() {
    let db = signatures::SignatureDb::load(SIGNATURES_JSON).unwrap();
    let report = scanner::scan(Path::new("tests/fixtures/eicar.txt"), &db).unwrap();
    assert!(report.has_threats(), "eicar.txt should trigger hash detection");
    assert!(
        report.detections.iter().any(|d| d.name == "EICAR-Test-File"),
        "expected EICAR-Test-File detection"
    );
}

#[test]
fn integration_suspicious_script_detected() {
    let db = signatures::SignatureDb::load(SIGNATURES_JSON).unwrap();
    let report = scanner::scan(Path::new("tests/fixtures/suspicious.sh"), &db).unwrap();
    assert!(report.has_threats(), "suspicious.sh should trigger detections");
    assert!(
        report.detections.iter().any(|d| d.name == "Bash-TCP-Shell"),
        "expected Bash-TCP-Shell"
    );
}

#[test]
fn integration_full_fixtures_dir() {
    let db = signatures::SignatureDb::load(SIGNATURES_JSON).unwrap();
    let report = scanner::scan(Path::new("tests/fixtures"), &db).unwrap();
    assert_eq!(report.scanned, 3, "expected 3 fixture files");
    assert!(report.has_threats(), "should detect threats in fixtures");
}
