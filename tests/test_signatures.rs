#[path = "../src/signatures.rs"]
mod signatures;

const SAMPLE_JSON: &str = r#"
{
  "hashes": [
    {
      "hash": "abc123",
      "name": "TestMalware",
      "severity": "high",
      "description": "Test entry"
    }
  ],
  "strings": [
    {
      "pattern": "evil_string",
      "name": "EvilString",
      "severity": "medium",
      "description": "An evil string"
    }
  ]
}
"#;

#[test]
fn test_load_signatures() {
    let db = signatures::SignatureDb::load(SAMPLE_JSON).unwrap();
    assert_eq!(db.hash_map.len(), 1);
    assert_eq!(db.string_sigs.len(), 1);
}

#[test]
fn test_hash_lookup_found() {
    let db = signatures::SignatureDb::load(SAMPLE_JSON).unwrap();
    let hit = db.lookup_hash("abc123").unwrap();
    assert_eq!(hit.name, "TestMalware");
    assert_eq!(hit.severity, "high");
}

#[test]
fn test_hash_lookup_miss() {
    let db = signatures::SignatureDb::load(SAMPLE_JSON).unwrap();
    assert!(db.lookup_hash("notindb").is_none());
}

#[test]
fn test_string_sigs_accessible() {
    let db = signatures::SignatureDb::load(SAMPLE_JSON).unwrap();
    assert_eq!(db.string_sigs[0].pattern, "evil_string");
}
