use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use sha2::{Digest, Sha256};

use crate::cache::RULES_VERSION;
use crate::rules::{HashFeedDb, LoadedRulePack};
use crate::verdict::{Category, Finding};

/// XOR-encoded at compile time so host AV products do not flag rubber itself.
const XOR_KEY: u8 = 0x5A;

// Standard 68-byte EICAR test string, XOR-encoded with 0x5A.
const EICAR_XOR: [u8; 68] = [
    0x02, 0x6F, 0x15, 0x7B, 0x0A, 0x7F, 0x1A, 0x1B, 0x0A, 0x01, 0x6E, 0x06, 0x0A, 0x00, 0x02, 0x6F,
    0x6E, 0x72, 0x0A, 0x04, 0x73, 0x6D, 0x19, 0x19, 0x73, 0x6D, 0x27, 0x7E, 0x1F, 0x13, 0x19, 0x1B,
    0x08, 0x77, 0x09, 0x0E, 0x1B, 0x14, 0x1E, 0x1B, 0x08, 0x1E, 0x77, 0x1B, 0x14, 0x0E, 0x13, 0x0C,
    0x13, 0x08, 0x0F, 0x09, 0x77, 0x0E, 0x1F, 0x09, 0x0E, 0x77, 0x1C, 0x13, 0x16, 0x1F, 0x7B, 0x7E,
    0x12, 0x71, 0x12, 0x70,
];

/// Benign synthetic test marker safe to write to disk during automated tests.
pub const SYNTHETIC_TEST_MARKER_PARTS: (&str, &str) =
    ("RUBBER-AV-TEST-", "BENIGN-SIGNATURE-MARKER-V1");

#[derive(Debug, Clone)]
pub struct ExternalPatternRule {
    pub rule_id: String,
    pub score: u32,
    pub detail: String,
    pub bytes: Vec<u8>,
}

struct PatternRule {
    rule_id: String,
    score: u32,
    detail: String,
}

pub struct SignatureDb {
    hashes: HashMap<[u8; 32], (String, String)>,
    imphashes: HashMap<String, (u32, String, String)>,
    blocked_certs: HashMap<[u8; 32], (u32, String, String)>,
    feed_db: Option<Arc<HashFeedDb>>,
    ac: AhoCorasick,
    pattern_rules: Vec<PatternRule>,
    rules_fingerprint: u32,
}

impl SignatureDb {
    pub fn built_in() -> Self {
        Self::with_external(LoadedRulePack::default(), None)
    }

    pub fn with_external(pack: LoadedRulePack, feed_db: Option<Arc<HashFeedDb>>) -> Self {
        let mut hashes: HashMap<[u8; 32], (String, String)> = HashMap::new();

        // SHA-256 of standard 68-byte EICAR test file.
        let eicar_sha256: [u8; 32] = [
            0x27, 0x5a, 0x02, 0x1b, 0xbf, 0xb6, 0x48, 0x9e, 0x54, 0xd4, 0x71, 0x89, 0x9f, 0x7d,
            0xb9, 0xd1, 0x66, 0x3f, 0xc6, 0x95, 0xec, 0x2f, 0xe2, 0xa2, 0xc4, 0x53, 0x8a, 0xab,
            0xf6, 0x51, 0xfd, 0x0f,
        ];
        hashes.insert(
            eicar_sha256,
            (
                "SIG.EICAR_HASH".to_string(),
                "EICAR standard AV test hash".to_string(),
            ),
        );

        for (digest, rule_id, detail) in pack.inline_hashes {
            hashes.insert(digest, (rule_id, detail));
        }

        let mut imphashes: HashMap<String, (u32, String, String)> = HashMap::new();
        for ih in pack.imphash_rules {
            imphashes.insert(ih.imphash, (ih.score, ih.rule_id, ih.detail));
        }

        let mut blocked_certs: HashMap<[u8; 32], (u32, String, String)> = HashMap::new();
        for bc in pack.blocked_cert_rules {
            blocked_certs.insert(bc.cert_sha256, (bc.score, bc.rule_id, bc.detail));
        }

        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pattern_rules: Vec<PatternRule> = Vec::new();

        let eicar_bytes: Vec<u8> = EICAR_XOR.iter().map(|b| b ^ XOR_KEY).collect();
        patterns.push(eicar_bytes);
        pattern_rules.push(PatternRule {
            rule_id: "SIG.EICAR_PATTERN".to_string(),
            score: 100,
            detail: "Matched EICAR standard antivirus test signature".to_string(),
        });

        let synth = format!(
            "{}{}",
            SYNTHETIC_TEST_MARKER_PARTS.0, SYNTHETIC_TEST_MARKER_PARTS.1
        );
        patterns.push(synth.into_bytes());
        pattern_rules.push(PatternRule {
            rule_id: "SIG.RUBBER_TEST".to_string(),
            score: 100,
            detail: "Matched Rubber synthetic test signature".to_string(),
        });

        // High-signal malicious capability strings (split so host AV does not false-flag).
        let split_rules: &[(&str, u32, &str, &str, &str)] = &[
            (
                "SIG.CRED_SEKURLSA",
                85,
                "Credential dumper string indicator (sekurlsa::logonpasswords)",
                "sekurlsa::",
                "logonpasswords",
            ),
            (
                "SIG.CRED_LSADUMP",
                80,
                "Credential dumper string indicator (lsadump::sam)",
                "lsadump::",
                "sam",
            ),
            (
                "SIG.AMSI_BYPASS_FIELD",
                65,
                "Known AMSI in-memory bypass token (amsiInitFailed)",
                "amsiInit",
                "Failed",
            ),
            (
                "SIG.REFLECTIVE_LOADER",
                50,
                "Reflective DLL injection export indicator (ReflectiveLoader)",
                "Reflective",
                "Loader",
            ),
            (
                "SIG.RANSOM_NOTE_PHRASE",
                55,
                "Common ransomware extortion note phrase",
                "all your files have been ",
                "encrypted",
            ),
        ];

        for &(rule_id, score, detail, p1, p2) in split_rules {
            let mut pat = Vec::with_capacity(p1.len() + p2.len());
            pat.extend_from_slice(p1.as_bytes());
            pat.extend_from_slice(p2.as_bytes());
            patterns.push(pat);
            pattern_rules.push(PatternRule {
                rule_id: rule_id.to_string(),
                score,
                detail: detail.to_string(),
            });
        }

        for ext in pack.patterns {
            patterns.push(ext.bytes);
            pattern_rules.push(PatternRule {
                rule_id: ext.rule_id,
                score: ext.score,
                detail: ext.detail,
            });
        }

        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(&patterns)
            .expect("Aho-Corasick signature automaton must compile");

        Self {
            hashes,
            imphashes,
            blocked_certs,
            feed_db,
            ac,
            pattern_rules,
            rules_fingerprint: pack.fingerprint,
        }
    }

    pub fn check_imphash(&self, imphash: &str) -> Option<Finding> {
        let (score, rule_id, detail) = self.imphashes.get(imphash)?;
        Some(
            Finding::new(rule_id.as_str(), Category::Signature, *score, detail.as_str())
                .with_mitre("T1027"),
        )
    }

    pub fn check_blocked_cert(&self, cert_sha256: &[u8; 32]) -> Option<Finding> {
        let (score, rule_id, detail) = self.blocked_certs.get(cert_sha256)?;
        Some(
            Finding::new(rule_id.as_str(), Category::TrustCheck, *score, detail.as_str())
                .with_mitre("T1553.002"),
        )
    }

    pub fn has_blocked_certs(&self) -> bool {
        !self.blocked_certs.is_empty()
    }

    /// Effective rules version combining built-in engine version and loaded external rule fingerprint.
    pub fn effective_rules_version(&self) -> u32 {
        RULES_VERSION.wrapping_add(self.rules_fingerprint)
    }

    pub fn pattern_count(&self) -> usize {
        self.pattern_rules.len()
    }

    pub fn inline_hash_count(&self) -> usize {
        self.hashes.len()
    }

    pub fn add_sha256_block(&mut self, digest: [u8; 32], rule_id: &str, detail: &str) {
        self.hashes
            .insert(digest, (rule_id.to_string(), detail.to_string()));
    }

    pub fn check_hash(&self, digest: &[u8; 32]) -> Option<Finding> {
        if let Some((rule_id, detail)) = self.hashes.get(digest) {
            return Some(Finding::new(
                rule_id.as_str(),
                Category::Signature,
                100,
                detail.as_str(),
            ));
        }
        if let Some(ref feed) = self.feed_db {
            if let Some(label) = feed.lookup(digest) {
                return Some(Finding::new(
                    "SIG.EXTERNAL_HASH_FEED",
                    Category::Signature,
                    100,
                    format!("Matched external SHA-256 threat feed ({label})"),
                ));
            }
        }
        None
    }

    pub fn scan_bytes(&self, data: &[u8], out: &mut Vec<Finding>) {
        let mut matched = vec![false; self.pattern_rules.len()];
        for mat in self.ac.find_iter(data) {
            let idx = mat.pattern().as_usize();
            if !matched[idx] {
                matched[idx] = true;
                let rule = &self.pattern_rules[idx];
                out.push(Finding::new(
                    rule.rule_id.as_str(),
                    Category::Signature,
                    rule.score,
                    rule.detail.as_str(),
                ));
            }
        }
    }

    /// Streams an arbitrary-size reader with a 64 KiB stack buffer, computing SHA-256
    /// and scanning signatures simultaneously without loading the whole file into RAM.
    pub fn stream_hash_and_scan<R: Read>(
        &self,
        mut reader: R,
        out: &mut Vec<Finding>,
    ) -> std::io::Result<([u8; 32], u64)> {
        let mut hasher = Sha256::new();
        let mut matched = vec![false; self.pattern_rules.len()];
        let mut buf = [0u8; 64 * 1024];
        let mut tail: Vec<u8> = Vec::with_capacity(256);
        let overlap = 128usize;
        let mut total_bytes = 0u64;

        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes += n as u64;
            hasher.update(&buf[..n]);

            if tail.is_empty() {
                for mat in self.ac.find_iter(&buf[..n]) {
                    matched[mat.pattern().as_usize()] = true;
                }
            } else {
                let mut window = Vec::with_capacity(tail.len() + n.min(overlap));
                window.extend_from_slice(&tail);
                window.extend_from_slice(&buf[..n.min(overlap)]);
                for mat in self.ac.find_iter(&window) {
                    matched[mat.pattern().as_usize()] = true;
                }
                for mat in self.ac.find_iter(&buf[..n]) {
                    matched[mat.pattern().as_usize()] = true;
                }
            }

            tail.clear();
            let start = n.saturating_sub(overlap);
            tail.extend_from_slice(&buf[start..n]);
        }

        let digest: [u8; 32] = hasher.finalize().into();
        if let Some(f) = self.check_hash(&digest) {
            out.push(f);
        }
        for (idx, hit) in matched.into_iter().enumerate() {
            if hit {
                let rule = &self.pattern_rules[idx];
                out.push(Finding::new(
                    rule.rule_id.as_str(),
                    Category::Signature,
                    rule.score,
                    rule.detail.as_str(),
                ));
            }
        }
        Ok((digest, total_bytes))
    }
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decodes the standard EICAR test bytes in memory (intended only for self-tests).
pub fn decode_eicar_for_test() -> Vec<u8> {
    EICAR_XOR.iter().map(|b| b ^ XOR_KEY).collect()
}
