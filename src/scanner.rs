use super::hash::hash_file;
use super::heuristics::{check_binary_strings, check_script_content, is_script};
use super::report::{Detection, DetectionType, ScanReport, Severity};
use super::signatures::SignatureDb;
use std::io;
use std::path::Path;
use walkdir::WalkDir;

static BINARY_EXTENSIONS: &[&str] = &["exe", "dll", "so", "dylib", "elf", "bin", "com"];

pub fn scan(root: &Path, db: &SignatureDb) -> io::Result<ScanReport> {
    let mut report = ScanReport::new();

    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        report.scanned += 1;

        // Hash check
        if let Ok(hash) = hash_file(path) {
            if let Some(sig) = db.lookup_hash(&hash) {
                report.detections.push(Detection {
                    path: path.to_path_buf(),
                    name: sig.name.clone(),
                    severity: Severity::from_str(&sig.severity),
                    description: sig.description.clone(),
                    detection_type: DetectionType::HashMatch,
                });
                continue;
            }
        }

        // Script content check
        if let Ok(mut hits) = check_script_content(path) {
            report.detections.append(&mut hits);
        }

        // Binary heuristics for executable file types
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();

        if BINARY_EXTENSIONS.contains(&ext.as_str()) {
            if let Ok(mut hits) = check_binary_strings(path) {
                report.detections.append(&mut hits);
            }
        }

        // Inline string scan using signature DB patterns (skip scripts — already handled above)
        if !is_script(path) {
        if let Ok(content) = std::fs::read_to_string(path) {
            for sig in &db.string_sigs {
                if content.contains(&sig.pattern) {
                    report.detections.push(Detection {
                        path: path.to_path_buf(),
                        name: sig.name.clone(),
                        severity: Severity::from_str(&sig.severity),
                        description: sig.description.clone(),
                        detection_type: DetectionType::StringMatch {
                            pattern: sig.pattern.clone(),
                        },
                    });
                }
            }
        }
        }
    }

    Ok(report)
}
