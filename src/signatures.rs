use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Deserialize, Clone)]
pub struct HashSignature {
    pub hash: String,
    pub name: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct StringSignature {
    pub pattern: String,
    pub name: String,
    pub severity: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
struct RawDb {
    hashes: Vec<HashSignature>,
    strings: Vec<StringSignature>,
}

pub struct SignatureDb {
    pub hash_map: HashMap<String, HashSignature>,
    pub string_sigs: Vec<StringSignature>,
}

impl SignatureDb {
    pub fn load(json: &str) -> Result<Self, serde_json::Error> {
        let raw: RawDb = serde_json::from_str(json)?;
        let hash_map = raw
            .hashes
            .into_iter()
            .map(|h| (h.hash.clone(), h))
            .collect();
        Ok(SignatureDb {
            hash_map,
            string_sigs: raw.strings,
        })
    }

    pub fn lookup_hash(&self, hash: &str) -> Option<&HashSignature> {
        self.hash_map.get(hash)
    }
}
