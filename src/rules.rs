//! External Rule Engine, Ed25519 Cryptographic Rule Verification, and Constant-RAM `redb` IOC Hash Store.
//!
//! External `.rules` file syntax (line-oriented, `#` comments):
//!   hash <64-hex-sha256> <rule_id> | <detail>
//!   pattern <score:1..100> <rule_id> <ascii-pattern> | <detail>
//!   hex <score:1..100> <rule_id> <even-hex-bytes> | <detail>
//!   ip <score:1..100> <rule_id> <ipv4> | <detail>
//!   domain <score:1..100> <rule_id> <domain-or-suffix> | <detail>
//!   imphash <32-hex-md5> <score:1..100> <rule_id> | <detail>
//!   blocked_cert <64-hex-sha256> <score:1..100> <rule_id> | <detail>
//!
//! Large third-party SHA-256 feeds (e.g. MalwareBazaar / Abuse.ch CSV or plain hex lists) are stored
//! in `rules_hashes.redb` so 100k+ hashes use near-zero RAM during scanning.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::OsRng;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use sha2::{Digest, Sha256};

use crate::exclusions::parse_sha256_hex;
use crate::signatures::{hex_encode, ExternalPatternRule};

const FEED_HASHES_TABLE: TableDefinition<&[u8; 32], &str> = TableDefinition::new("feed_hashes");
const FEED_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("feed_meta");

#[derive(Debug, Clone)]
pub struct ExternalIpRule {
    pub ip: Ipv4Addr,
    pub rule_id: String,
    pub score: u32,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ExternalDomainRule {
    pub domain: String,
    pub rule_id: String,
    pub score: u32,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ExternalImphashRule {
    pub imphash: String,
    pub rule_id: String,
    pub score: u32,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct ExternalBlockedCertRule {
    pub cert_sha256: [u8; 32],
    pub rule_id: String,
    pub score: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct LoadedRulePack {
    pub files_loaded: Vec<PathBuf>,
    pub inline_hashes: Vec<([u8; 32], String, String)>,
    pub patterns: Vec<ExternalPatternRule>,
    pub ip_rules: Vec<ExternalIpRule>,
    pub domain_rules: Vec<ExternalDomainRule>,
    pub imphash_rules: Vec<ExternalImphashRule>,
    pub blocked_cert_rules: Vec<ExternalBlockedCertRule>,
    /// Deterministic 32-bit fingerprint of all loaded external rules + hash feed generation.
    pub fingerprint: u32,
}

/// Constant-RAM persistent SHA-256 IOC feed database (`redb`).
pub struct HashFeedDb {
    db: Database,
}

impl HashFeedDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let db = Database::create(path).map_err(|e| e.to_string())?;
        let tx = db.begin_write().map_err(|e| e.to_string())?;
        {
            let _ = tx.open_table(FEED_HASHES_TABLE).map_err(|e| e.to_string())?;
            let _ = tx.open_table(FEED_META_TABLE).map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    pub fn lookup(&self, sha256: &[u8; 32]) -> Option<String> {
        let tx = self.db.begin_read().ok()?;
        let tbl = tx.open_table(FEED_HASHES_TABLE).ok()?;
        let guard = tbl.get(sha256).ok()??;
        Some(guard.value().to_string())
    }

    pub fn count_and_generation(&self) -> (u64, u64) {
        let Ok(tx) = self.db.begin_read() else {
            return (0, 0);
        };
        let count = tx
            .open_table(FEED_HASHES_TABLE)
            .map(|t| t.len().unwrap_or(0))
            .unwrap_or(0);
        let generation = tx
            .open_table(FEED_META_TABLE)
            .ok()
            .and_then(|t| t.get("generation").ok().flatten().map(|g| g.value()))
            .unwrap_or(0);
        (count, generation)
    }

    /// Imports SHA-256 hashes from a plain list or CSV feed (e.g. MalwareBazaar / Abuse.ch).
    /// Extracts the first valid 64-hex token per non-comment line in a single batched ACID commit.
    pub fn import_feed_file(&self, path: &Path, source_label: &str) -> Result<usize, String> {
        let file = File::open(path).map_err(|e| format!("Cannot open feed '{}': {e}", path.display()))?;
        let reader = BufReader::new(file);
        let mut parsed: Vec<([u8; 32], String)> = Vec::new();

        for line in reader.lines() {
            let Ok(line) = line else { continue };
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Handle CSV (`"sha256","family",...`) or whitespace-delimited lines.
            let fields: Vec<&str> = if trimmed.contains(',') {
                trimmed
                    .split(',')
                    .map(|f| f.trim().trim_matches('"'))
                    .collect()
            } else {
                trimmed.split_whitespace().collect()
            };
            if let Some((idx, digest)) = fields
                .iter()
                .enumerate()
                .find_map(|(i, f)| parse_sha256_hex(f).ok().map(|d| (i, d)))
            {
                let label = fields
                    .get(idx + 1)
                    .filter(|s| !s.is_empty() && s.len() <= 80)
                    .map(|s| format!("{source_label}:{s}"))
                    .unwrap_or_else(|| source_label.to_string());
                parsed.push((digest, label));
            }
        }

        let imported = parsed.len();
        if imported == 0 {
            return Ok(0);
        }

        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(FEED_HASHES_TABLE).map_err(|e| e.to_string())?;
            for (digest, label) in &parsed {
                tbl.insert(digest, label.as_str())
                    .map_err(|e| e.to_string())?;
            }
            let mut meta = tx.open_table(FEED_META_TABLE).map_err(|e| e.to_string())?;
            let prev = meta
                .get("generation")
                .map_err(|e| e.to_string())?
                .map(|g| g.value())
                .unwrap_or(0);
            meta.insert("generation", prev.saturating_add(1))
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(imported)
    }

    pub fn insert_hashes(&self, entries: &[([u8; 32], String)]) -> Result<usize, String> {
        if entries.is_empty() {
            return Ok(0);
        }
        let tx = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut tbl = tx.open_table(FEED_HASHES_TABLE).map_err(|e| e.to_string())?;
            for (digest, label) in entries {
                tbl.insert(digest, label.as_str())
                    .map_err(|e| e.to_string())?;
            }
            let mut meta = tx.open_table(FEED_META_TABLE).map_err(|e| e.to_string())?;
            let prev = meta
                .get("generation")
                .map_err(|e| e.to_string())?
                .map(|g| g.value())
                .unwrap_or(0);
            meta.insert("generation", prev.saturating_add(1))
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(entries.len())
    }
}

/// Loads all `.rules` files from `rules_dir`.
/// If `verify_pubkey` is `Some`, every `.rules` file MUST have a valid Ed25519 `<file>.sig`.
pub fn load_rules_dir(
    rules_dir: &Path,
    verify_pubkey: Option<&Path>,
    feed_generation: u64,
) -> Result<LoadedRulePack, String> {
    let mut pack = LoadedRulePack::default();
    let mut fp_hasher = Sha256::new();
    fp_hasher.update(feed_generation.to_le_bytes());

    if !rules_dir.is_dir() {
        pack.fingerprint = finalize_fingerprint(fp_hasher);
        return Ok(pack);
    }

    let pubkey = match verify_pubkey {
        Some(pk_path) => Some(load_verifying_key(pk_path)?),
        None => None,
    };

    let mut files: Vec<PathBuf> = fs::read_dir(rules_dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("rules"))
                    .unwrap_or(false)
        })
        .collect();
    files.sort();

    for path in files {
        let raw = fs::read(&path).map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
        if let Some(ref vk) = pubkey {
            let sig_path = sig_path_for(&path);
            verify_bytes_with_key(&raw, &sig_path, vk)?;
        }
        fp_hasher.update(&raw);
        let text = String::from_utf8_lossy(&raw);
        parse_rules_text(&text, &mut pack)?;
        pack.files_loaded.push(path);
    }

    pack.fingerprint = finalize_fingerprint(fp_hasher);
    Ok(pack)
}

pub fn parse_rules_text(text: &str, pack: &mut LoadedRulePack) -> Result<(), String> {
    for (lineno, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (lhs, detail) = match line.split_once('|') {
            Some((l, d)) => (l.trim(), d.trim().to_string()),
            None => (line, "Matched external rule".to_string()),
        };
        let mut parts = lhs.splitn(4, char::is_whitespace);
        let kind = parts.next().unwrap_or("");
        match kind {
            "hash" => {
                let hex = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing SHA-256 hash", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let digest = parse_sha256_hex(hex)
                    .map_err(|e| format!("Line {}: {e}", lineno + 1))?;
                pack.inline_hashes
                    .push((digest, rule_id.to_string(), detail));
            }
            "pattern" => {
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid pattern score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let pat = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("Line {}: missing pattern bytes", lineno + 1))?;
                pack.patterns.push(ExternalPatternRule {
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                    bytes: pat.as_bytes().to_vec(),
                });
            }
            "hex" => {
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid hex score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let hex_str = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing hex bytes", lineno + 1))?;
                let bytes = decode_hex_bytes(hex_str)
                    .map_err(|e| format!("Line {}: {e}", lineno + 1))?;
                pack.patterns.push(ExternalPatternRule {
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                    bytes,
                });
            }
            "ip" => {
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid ip score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let ip_str = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing IPv4 address", lineno + 1))?;
                let ip: Ipv4Addr = ip_str
                    .trim()
                    .parse()
                    .map_err(|_| format!("Line {}: invalid IPv4 '{}'", lineno + 1, ip_str))?;
                pack.ip_rules.push(ExternalIpRule {
                    ip,
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                });
            }
            "domain" => {
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid domain score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let dom = parts
                    .next()
                    .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|s| s.contains('.') && s.len() <= 253)
                    .ok_or_else(|| format!("Line {}: invalid domain", lineno + 1))?;
                pack.domain_rules.push(ExternalDomainRule {
                    domain: dom,
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                });
            }
            "imphash" => {
                let md5 = parts
                    .next()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or_else(|| format!("Line {}: invalid 32-hex imphash", lineno + 1))?;
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid imphash score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                pack.imphash_rules.push(ExternalImphashRule {
                    imphash: md5,
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                });
            }
            "blocked_cert" => {
                let hex = parts
                    .next()
                    .ok_or_else(|| format!("Line {}: missing cert SHA-256", lineno + 1))?;
                let score: u32 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .filter(|&s| (1..=100).contains(&s))
                    .ok_or_else(|| format!("Line {}: invalid blocked_cert score (1-100)", lineno + 1))?;
                let rule_id = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("Line {}: missing rule_id", lineno + 1))?;
                let cert_sha256 = parse_sha256_hex(hex)
                    .map_err(|e| format!("Line {}: {e}", lineno + 1))?;
                pack.blocked_cert_rules.push(ExternalBlockedCertRule {
                    cert_sha256,
                    rule_id: rule_id.to_string(),
                    score,
                    detail,
                });
            }
            other => {
                return Err(format!("Line {}: unknown rule directive '{other}'", lineno + 1));
            }
        }
    }
    Ok(())
}

/// Generates an Ed25519 signing keypair (`rules_signing.key` and `rules_public.key`).
pub fn generate_rule_keypair(out_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    let priv_path = out_dir.join("rules_signing.key");
    let pub_path = out_dir.join("rules_public.key");

    let mut f_priv = File::create(&priv_path).map_err(|e| e.to_string())?;
    f_priv
        .write_all(hex_encode(&signing_key.to_bytes()).as_bytes())
        .map_err(|e| e.to_string())?;

    let mut f_pub = File::create(&pub_path).map_err(|e| e.to_string())?;
    f_pub
        .write_all(hex_encode(&verifying_key.to_bytes()).as_bytes())
        .map_err(|e| e.to_string())?;

    Ok((priv_path, pub_path))
}

/// Signs a `.rules` file with an Ed25519 private key, writing `<file>.sig`.
pub fn sign_rules_file(rules_file: &Path, priv_key_path: &Path) -> Result<PathBuf, String> {
    let raw_key = fs::read_to_string(priv_key_path).map_err(|e| e.to_string())?;
    let key_bytes = decode_hex_bytes(raw_key.trim())?;
    if key_bytes.len() != 32 {
        return Err("Private key must be 32 bytes (64 hex chars)".to_string());
    }
    let key_arr: [u8; 32] = key_bytes.try_into().unwrap();
    let signing_key = SigningKey::from_bytes(&key_arr);

    let data = fs::read(rules_file).map_err(|e| e.to_string())?;
    let sig: Signature = signing_key.sign(&data);
    let sig_path = sig_path_for(rules_file);
    fs::write(&sig_path, hex_encode(&sig.to_bytes())).map_err(|e| e.to_string())?;
    Ok(sig_path)
}

/// Verifies a `.rules` file against its `<file>.sig` and an Ed25519 public key.
pub fn verify_rules_file(rules_file: &Path, pub_key_path: &Path) -> Result<(), String> {
    let vk = load_verifying_key(pub_key_path)?;
    let data = fs::read(rules_file).map_err(|e| e.to_string())?;
    let sig_path = sig_path_for(rules_file);
    verify_bytes_with_key(&data, &sig_path, &vk)
}

fn load_verifying_key(pub_key_path: &Path) -> Result<VerifyingKey, String> {
    let raw = fs::read_to_string(pub_key_path)
        .map_err(|e| format!("Cannot read public key '{}': {e}", pub_key_path.display()))?;
    let bytes = decode_hex_bytes(raw.trim())?;
    if bytes.len() != 32 {
        return Err("Public key must be 32 bytes (64 hex chars)".to_string());
    }
    let arr: [u8; 32] = bytes.try_into().unwrap();
    VerifyingKey::from_bytes(&arr).map_err(|_| "Invalid Ed25519 public key".to_string())
}

fn verify_bytes_with_key(data: &[u8], sig_path: &Path, vk: &VerifyingKey) -> Result<(), String> {
    let sig_hex = fs::read_to_string(sig_path)
        .map_err(|e| format!("Missing or unreadable signature '{}': {e}", sig_path.display()))?;
    let sig_bytes = decode_hex_bytes(sig_hex.trim())?;
    if sig_bytes.len() != 64 {
        return Err("Ed25519 signature must be 64 bytes (128 hex chars)".to_string());
    }
    let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(data, &sig)
        .map_err(|_| format!("Ed25519 signature verification FAILED for '{}'", sig_path.display()))
}

pub fn sig_path_for(rules_file: &Path) -> PathBuf {
    let mut s = rules_file.as_os_str().to_os_string();
    s.push(".sig");
    PathBuf::from(s)
}

fn finalize_fingerprint(hasher: Sha256) -> u32 {
    let digest = hasher.finalize();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]])
}

pub fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err("Hex byte string must have an even non-zero length".to_string());
    }
    let bytes = cleaned.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = nibble(bytes[i]).ok_or_else(|| "Invalid hex digit".to_string())?;
        let lo = nibble(bytes[i + 1]).ok_or_else(|| "Invalid hex digit".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Pre-activation rule staging & smoke-test report (inspired by `testinitsigs.exe`).
#[derive(Debug, Clone)]
pub struct RuleTestReport {
    pub files_checked: usize,
    pub total_rules: usize,
    pub warnings: Vec<String>,
    pub clean_corpus_fps: usize,
    pub synthetic_detected: bool,
    pub passed: bool,
}

/// Validates external `.rules` files in an isolated dry-run before live activation:
/// checks syntax, Ed25519 signatures (if `verify_pubkey` is set), flags dangerously short
/// patterns (< 6 bytes) that could trigger false-positive storms, and runs a built-in
/// clean + synthetic smoke corpus.
pub fn test_rules_dir(
    rules_dir: &Path,
    verify_pubkey: Option<&Path>,
) -> Result<RuleTestReport, String> {
    let pack = load_rules_dir(rules_dir, verify_pubkey, 0)?;
    let mut warnings = Vec::new();

    for p in &pack.patterns {
        if p.bytes.len() < 6 {
            warnings.push(format!(
                "Rule '{}' pattern is only {} bytes (< 6 bytes risks false-positive storms)",
                p.rule_id,
                p.bytes.len()
            ));
        }
    }

    let files_checked = pack.files_loaded.len();
    let total_rules = pack.inline_hashes.len()
        + pack.patterns.len()
        + pack.ip_rules.len()
        + pack.domain_rules.len()
        + pack.imphash_rules.len()
        + pack.blocked_cert_rules.len();

    let engine = crate::scanner::ScanEngine::with_rules(pack, None);
    let cfg = crate::scanner::ScanConfig::default();

    // Smoke-test benign samples to guarantee new rules do not cause false positives on common text/data.
    let benign_samples: &[(&str, &[u8])] = &[
        ("readme.txt", b"Hello world, this is a benign user document.\r\n"),
        ("config.json", b"{\"version\":\"1.2.0\",\"enabled\":true,\"items\":[1,2,3]}\n"),
        ("main.rs", b"fn main() { println!(\"hello\"); }\n"),
        ("notes.csv", b"date,amount,note\n2026-01-01,42.50,lunch\n"),
    ];
    let mut clean_corpus_fps = 0usize;
    for &(name, data) in benign_samples {
        let v = engine.scan_bytes(Path::new(name), data, &cfg);
        if v.severity != crate::verdict::Severity::Clean {
            clean_corpus_fps += 1;
            warnings.push(format!(
                "False positive on benign smoke sample '{name}' (score={})",
                v.score
            ));
        }
    }

    let eicar = crate::signatures::decode_eicar_for_test();
    let synth_verdict = engine.scan_bytes(Path::new("smoke.com"), &eicar, &cfg);
    let synthetic_detected = synth_verdict.severity == crate::verdict::Severity::Malicious;

    let passed = warnings.is_empty() && clean_corpus_fps == 0 && synthetic_detected;
    Ok(RuleTestReport {
        files_checked,
        total_rules,
        warnings,
        clean_corpus_fps,
        synthetic_detected,
        passed,
    })
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
