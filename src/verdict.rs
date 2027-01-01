use std::fmt;
use std::path::PathBuf;

use crate::trust::TrustStatus;
use crate::util::{findings_to_json, score_findings};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Clean,
    Suspicious,
    Malicious,
}

impl Severity {
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=29 => Severity::Clean,
            30..=69 => Severity::Suspicious,
            _ => Severity::Malicious,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Clean => "CLEAN",
            Severity::Suspicious => "SUSPICIOUS",
            Severity::Malicious => "MALICIOUS",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Category {
    Signature = 1,
    PeHeuristic = 2,
    ScriptHeuristic = 3,
    FileSpoof = 4,
    ArchiveGuard = 5,
    TrustCheck = 6,
    Behavior = 7,
    MemoryHeuristic = 8,
}

impl Category {
    pub fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::PeHeuristic,
            3 => Self::ScriptHeuristic,
            4 => Self::FileSpoof,
            5 => Self::ArchiveGuard,
            6 => Self::TrustCheck,
            7 => Self::Behavior,
            8 => Self::MemoryHeuristic,
            _ => Self::Signature,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Signature => "signature",
            Category::PeHeuristic => "pe_heuristic",
            Category::ScriptHeuristic => "script_heuristic",
            Category::FileSpoof => "file_spoof",
            Category::ArchiveGuard => "archive_guard",
            Category::TrustCheck => "trust_check",
            Category::Behavior => "behavior",
            Category::MemoryHeuristic => "memory_heuristic",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    Other = 0,
    Pe = 1,
    Script = 2,
    Zip = 3,
    Gzip = 4,
    Document = 5,
    Lnk = 6,
    Pdf = 7,
    Html = 8,
}

impl FileKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Pe,
            2 => Self::Script,
            3 => Self::Zip,
            4 => Self::Gzip,
            5 => Self::Document,
            6 => Self::Lnk,
            7 => Self::Pdf,
            8 => Self::Html,
            _ => Self::Other,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            FileKind::Pe => "PE",
            FileKind::Script => "SCRIPT",
            FileKind::Zip => "ZIP",
            FileKind::Gzip => "GZIP",
            FileKind::Document => "DOC",
            FileKind::Lnk => "LNK",
            FileKind::Pdf => "PDF",
            FileKind::Html => "HTML",
            FileKind::Other => "OTHER",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub category: Category,
    pub score: u32,
    pub detail: String,
    pub mitre: Option<String>,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        category: Category,
        score: u32,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            category,
            score,
            detail: detail.into(),
            mitre: None,
        }
    }

    pub fn with_mitre(mut self, technique: impl Into<String>) -> Self {
        self.mitre = Some(technique.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub path: PathBuf,
    pub file_size: u64,
    pub sha256: String,
    pub file_kind: FileKind,
    pub trust: TrustStatus,
    pub from_cache: bool,
    pub excluded: bool,
    pub score: u32,
    pub severity: Severity,
    pub findings: Vec<Finding>,
    pub elapsed_us: u64,
}

impl Verdict {
    pub fn from_findings(
        path: PathBuf,
        file_size: u64,
        sha256: String,
        file_kind: FileKind,
        findings: Vec<Finding>,
        elapsed_us: u64,
    ) -> Self {
        Self::from_findings_with_trust(
            path,
            file_size,
            sha256,
            file_kind,
            TrustStatus::Unknown,
            false,
            findings,
            elapsed_us,
        )
    }

    pub fn excluded_verdict(
        path: PathBuf,
        file_size: u64,
        sha256: String,
        file_kind: FileKind,
        elapsed_us: u64,
    ) -> Self {
        Self {
            path,
            file_size,
            sha256,
            file_kind,
            trust: TrustStatus::Unknown,
            from_cache: false,
            excluded: true,
            score: 0,
            severity: Severity::Clean,
            findings: Vec::new(),
            elapsed_us,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_findings_with_trust(
        path: PathBuf,
        file_size: u64,
        sha256: String,
        file_kind: FileKind,
        trust: TrustStatus,
        from_cache: bool,
        findings: Vec<Finding>,
        elapsed_us: u64,
    ) -> Self {
        let total = score_findings(&findings);
        let severity = Severity::from_score(total);
        Self {
            path,
            file_size,
            sha256,
            file_kind,
            trust,
            from_cache,
            excluded: false,
            score: total,
            severity,
            findings,
            elapsed_us,
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"path\":\"{}\",\"file_size\":{},\"sha256\":\"{}\",\"file_kind\":\"{}\",\"trust\":\"{}\",\"from_cache\":{},\"excluded\":{},\"score\":{},\"severity\":\"{}\",\"elapsed_us\":{},\"findings\":{}}}",
            json_escape(&self.path.to_string_lossy()),
            self.file_size,
            self.sha256,
            self.file_kind.as_str(),
            self.trust.as_str(),
            self.from_cache,
            self.excluded,
            self.score,
            self.severity.as_str(),
            self.elapsed_us,
            findings_to_json(&self.findings, true),
        )
    }
}

pub fn json_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
