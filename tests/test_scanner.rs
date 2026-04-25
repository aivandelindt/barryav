use std::fs;
use std::io::Write;
use tempfile::TempDir;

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

const SIG_JSON: &str = r#"
{
  "hashes": [
    {
      "hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "name": "EICAR-Test-File",
      "severity": "high",
      "description": "Standard antivirus test file"
    }
  ],
  "strings": []
}
"#;

#[test]
fn test_scan_clean_directory() {
    let dir = TempDir::new().unwrap();
    let mut f = fs::File::create(dir.path().join("clean.txt")).unwrap();
    writeln!(f, "hello world").unwrap();

    let db = signatures::SignatureDb::load(SIG_JSON).unwrap();
    let report = scanner::scan(dir.path(), &db).unwrap();
    assert_eq!(report.scanned, 1);
    assert!(!report.has_threats());
}

#[test]
fn test_scan_detects_eicar_hash() {
    let eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let dir = TempDir::new().unwrap();
    let mut f = fs::File::create(dir.path().join("eicar.com")).unwrap();
    write!(f, "{eicar}").unwrap();

    let db = signatures::SignatureDb::load(SIG_JSON).unwrap();
    let report = scanner::scan(dir.path(), &db).unwrap();
    assert!(report.has_threats(), "expected EICAR detection");
}

#[test]
fn test_scan_counts_all_files() {
    let dir = TempDir::new().unwrap();
    for i in 0..5 {
        fs::write(dir.path().join(format!("file{i}.txt")), b"content").unwrap();
    }

    let db = signatures::SignatureDb::load(SIG_JSON).unwrap();
    let report = scanner::scan(dir.path(), &db).unwrap();
    assert_eq!(report.scanned, 5);
}
