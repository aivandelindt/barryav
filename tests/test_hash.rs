use std::io::Write;
use tempfile::NamedTempFile;

#[path = "../src/hash.rs"]
mod hash;

#[test]
fn test_hash_known_content() {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(b"hello world").unwrap();
    let digest = hash::hash_file(f.path()).unwrap();
    // SHA-256 of "hello world"
    assert_eq!(digest, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
}

#[test]
fn test_hash_empty_file() {
    let f = NamedTempFile::new().unwrap();
    let digest = hash::hash_file(f.path()).unwrap();
    // SHA-256 of empty string
    assert_eq!(digest, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn test_hash_missing_file_errors() {
    let result = hash::hash_file(std::path::Path::new("/nonexistent/file.bin"));
    assert!(result.is_err());
}
