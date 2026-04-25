use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Low,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Detection {
    pub path: PathBuf,
    pub name: String,
    pub severity: Severity,
    pub description: String,
    pub detection_type: DetectionType,
}

#[derive(Debug, Clone)]
pub enum DetectionType {
    HashMatch,
    StringMatch { pattern: String },
    Heuristic { rule: String },
}

pub struct ScanReport {
    pub scanned: usize,
    pub detections: Vec<Detection>,
}

impl ScanReport {
    pub fn new() -> Self {
        ScanReport {
            scanned: 0,
            detections: vec![],
        }
    }

    pub fn print(&self) {
        println!("\n=== Rust-AV Scan Report ===");
        println!("Files scanned: {}", self.scanned);
        println!("Detections:    {}\n", self.detections.len());

        if self.detections.is_empty() {
            println!("No threats detected.");
            return;
        }

        for d in &self.detections {
            println!(
                "[{}] {} — {}",
                d.severity.label(),
                d.name,
                d.path.display()
            );
            println!("     Type:        {:?}", d.detection_type);
            println!("     Description: {}\n", d.description);
        }
    }

    pub fn has_threats(&self) -> bool {
        !self.detections.is_empty()
    }
}
