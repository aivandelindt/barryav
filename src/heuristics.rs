use super::report::{Detection, DetectionType, Severity};
use std::fs;
use std::io;
use std::path::Path;

static SCRIPT_EXTENSIONS: &[&str] = &["sh", "bash", "ps1", "bat", "cmd", "py", "rb", "pl"];

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts.iter().fold(0.0, |acc, &c| {
        if c == 0 {
            acc
        } else {
            let p = c as f64 / len;
            acc - p * p.log2()
        }
    })
}

pub fn is_high_entropy(data: &[u8]) -> bool {
    shannon_entropy(data) > 7.2
}

pub fn is_script(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| SCRIPT_EXTENSIONS.contains(&e.to_lowercase().as_str()))
        .unwrap_or(false)
}

pub fn check_script_content(path: &Path) -> io::Result<Vec<Detection>> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if !SCRIPT_EXTENSIONS.contains(&ext.as_str()) {
        return Ok(vec![]);
    }

    let content = fs::read_to_string(path).unwrap_or_default();
    let mut detections = vec![];

    let checks: &[(&str, &str, &str, &str)] = &[
        ("/dev/tcp/", "Bash-TCP-Shell", "high", "Bash reverse shell via /dev/tcp"),
        ("nc -e /bin/sh", "Netcat-Shell", "high", "Netcat bind/reverse shell"),
        ("powershell -nop -w hidden", "PS-Hidden-Window", "high", "Hidden PowerShell window"),
        ("powershell -enc", "PS-Encoded-Command", "medium", "Encoded PowerShell execution"),
        ("base64 -d |", "Base64-Decode-Pipe", "medium", "Base64 decode piped to shell"),
        ("chmod +s", "Setuid-Bit", "high", "Setting setuid bit"),
        ("cmd.exe /c del", "Self-Delete-Cmd", "medium", "Self-deletion via cmd.exe"),
        ("wget http", "Wget-HTTP-Download", "low", "HTTP download via wget"),
        ("curl -s http", "Silent-Curl-Download", "low", "Silent HTTP download via curl"),
    ];

    for (pattern, name, severity, description) in checks {
        if content.contains(pattern) {
            detections.push(Detection {
                path: path.to_path_buf(),
                name: name.to_string(),
                severity: Severity::from_str(severity),
                description: description.to_string(),
                detection_type: DetectionType::StringMatch {
                    pattern: pattern.to_string(),
                },
            });
        }
    }

    Ok(detections)
}

pub fn check_binary_strings(path: &Path) -> io::Result<Vec<Detection>> {
    let data = fs::read(path)?;
    let content = String::from_utf8_lossy(&data);
    let mut detections = vec![];

    let checks: &[(&str, &str, &str, &str)] = &[
        ("CreateRemoteThread", "CreateRemoteThread", "high", "Windows remote thread injection"),
        ("WriteProcessMemory", "WriteProcessMemory", "high", "Windows process memory write"),
        ("VirtualAlloc", "VirtualAlloc", "medium", "Windows shellcode allocation"),
    ];

    for (pattern, name, severity, description) in checks {
        if content.contains(pattern) {
            detections.push(Detection {
                path: path.to_path_buf(),
                name: name.to_string(),
                severity: Severity::from_str(severity),
                description: description.to_string(),
                detection_type: DetectionType::StringMatch {
                    pattern: pattern.to_string(),
                },
            });
        }
    }

    if is_high_entropy(&data) {
        detections.push(Detection {
            path: path.to_path_buf(),
            name: "HighEntropy".to_string(),
            severity: Severity::Medium,
            description: "File has suspiciously high entropy — may be packed or encrypted"
                .to_string(),
            detection_type: DetectionType::Heuristic {
                rule: "shannon_entropy > 7.2".to_string(),
            },
        });
    }

    Ok(detections)
}
