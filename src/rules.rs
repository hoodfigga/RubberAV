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
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::OsRng;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use sha2::{Digest, Sha256};

use crate::exclusions::parse_sha256_hex;
use crate::signatures::{hex_encode, ExternalPatternRule};
use crate::util::{ensure_safe_local_mutation_path, hex_nibble, write_atomic_safe, zeroize_bytes};

const MAX_RULES_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FEED_FILE_BYTES: u64 = 64 * 1024 * 1024;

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
        ensure_safe_local_mutation_path(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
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
        ensure_safe_local_mutation_path(path)?;
        let f = File::open(path).map_err(|e| format!("Cannot open feed '{}': {e}", path.display()))?;
        let mut raw = Vec::new();
        f.take(MAX_FEED_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| format!("Cannot read feed '{}': {e}", path.display()))?;
        if raw.len() as u64 > MAX_FEED_FILE_BYTES {
            return Err(format!("Feed '{}' exceeds {MAX_FEED_FILE_BYTES} byte limit", path.display()));
        }
        let text = String::from_utf8_lossy(&raw);
        self.insert_hashes(&parse_sha256_feed_text(&text, source_label))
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
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed inspecting '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlinked rule file '{}'", path.display()));
        }
        if meta.len() > MAX_RULES_FILE_BYTES {
            return Err(format!(
                "Rule file '{}' exceeds {MAX_RULES_FILE_BYTES} byte safety cap",
                path.display()
            ));
        }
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
    let parse_score = |part: Option<&str>, ln: usize| -> Result<u32, String> {
        part.and_then(|s| s.parse().ok())
            .filter(|&s| (1..=100).contains(&s))
            .ok_or_else(|| format!("Line {ln}: invalid score (1-100)"))
    };
    let req = |part: Option<&str>, ln: usize, what: &str| -> Result<String, String> {
        part.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("Line {ln}: missing {what}"))
    };

    for (idx, raw_line) in text.lines().enumerate() {
        let ln = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (lhs, detail) = match line.split_once('|') {
            Some((l, d)) => (l.trim(), d.trim().to_string()),
            None => (line, "Matched external rule".to_string()),
        };
        let mut parts = lhs.splitn(4, char::is_whitespace);
        match parts.next().unwrap_or("") {
            "hash" => {
                let hex = req(parts.next(), ln, "SHA-256 hash")?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let digest = parse_sha256_hex(&hex).map_err(|e| format!("Line {ln}: {e}"))?;
                pack.inline_hashes.push((digest, rule_id, detail));
            }
            "pattern" => {
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let pat = req(parts.next(), ln, "pattern bytes")?;
                pack.patterns.push(ExternalPatternRule { rule_id, score, detail, bytes: pat.into_bytes() });
            }
            "hex" => {
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let hex_str = req(parts.next(), ln, "hex bytes")?;
                let bytes = decode_hex_bytes(&hex_str).map_err(|e| format!("Line {ln}: {e}"))?;
                pack.patterns.push(ExternalPatternRule { rule_id, score, detail, bytes });
            }
            "ip" => {
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let ip_str = req(parts.next(), ln, "IPv4 address")?;
                let ip: Ipv4Addr = ip_str.parse().map_err(|_| format!("Line {ln}: invalid IPv4 '{ip_str}'"))?;
                pack.ip_rules.push(ExternalIpRule { ip, rule_id, score, detail });
            }
            "domain" => {
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let dom = req(parts.next(), ln, "domain")?
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if !dom.contains('.') || dom.len() > 253 {
                    return Err(format!("Line {ln}: invalid domain"));
                }
                pack.domain_rules.push(ExternalDomainRule { domain: dom, rule_id, score, detail });
            }
            "imphash" => {
                let md5 = req(parts.next(), ln, "imphash")?.to_ascii_lowercase();
                if md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!("Line {ln}: invalid 32-hex imphash"));
                }
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                pack.imphash_rules.push(ExternalImphashRule { imphash: md5, rule_id, score, detail });
            }
            "blocked_cert" => {
                let hex = req(parts.next(), ln, "cert SHA-256")?;
                let score = parse_score(parts.next(), ln)?;
                let rule_id = req(parts.next(), ln, "rule_id")?;
                let cert_sha256 = parse_sha256_hex(&hex).map_err(|e| format!("Line {ln}: {e}"))?;
                pack.blocked_cert_rules.push(ExternalBlockedCertRule { cert_sha256, rule_id, score, detail });
            }
            other => return Err(format!("Line {ln}: unknown rule directive '{other}'")),
        }
    }
    Ok(())
}

/// Generates an Ed25519 signing keypair (`rules_signing.key` and `rules_public.key`).
pub fn generate_rule_keypair(out_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    ensure_safe_local_mutation_path(out_dir)?;
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    let priv_path = out_dir.join("rules_signing.key");
    let pub_path = out_dir.join("rules_public.key");

    write_atomic_safe(&priv_path, hex_encode(&signing_key.to_bytes()).as_bytes(), "rkey", true)?;
    write_atomic_safe(&pub_path, hex_encode(&verifying_key.to_bytes()).as_bytes(), "rpub", true)?;

    Ok((priv_path, pub_path))
}

/// Signs a `.rules` file with an Ed25519 private key, writing `<file>.sig`.
pub fn sign_rules_file(rules_file: &Path, priv_key_path: &Path) -> Result<PathBuf, String> {
    let raw_key = fs::read_to_string(priv_key_path).map_err(|e| e.to_string())?;
    let mut key_bytes = decode_hex_bytes(raw_key.trim())?;
    if key_bytes.len() != 32 {
        zeroize_bytes(&mut key_bytes);
        return Err("Private key must be 32 bytes (64 hex chars)".to_string());
    }
    let mut key_arr = [0u8; 32];
    key_arr.copy_from_slice(&key_bytes);
    zeroize_bytes(&mut key_bytes);
    let signing_key = SigningKey::from_bytes(&key_arr);
    zeroize_bytes(&mut key_arr);

    let data = fs::read(rules_file).map_err(|e| e.to_string())?;
    let sig: Signature = signing_key.sign(&data);
    let sig_path = sig_path_for(rules_file);
    write_atomic_safe(&sig_path, hex_encode(&sig.to_bytes()).as_bytes(), "rsig", true)?;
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
    let arr: [u8; 32] = decode_hex_bytes(raw.trim())?
        .try_into()
        .map_err(|_| "Public key must be 32 bytes (64 hex chars)".to_string())?;
    VerifyingKey::from_bytes(&arr).map_err(|_| "Invalid Ed25519 public key".to_string())
}

fn verify_bytes_with_key(data: &[u8], sig_path: &Path, vk: &VerifyingKey) -> Result<(), String> {
    let sig_hex = fs::read_to_string(sig_path)
        .map_err(|e| format!("Missing or unreadable signature '{}': {e}", sig_path.display()))?;
    let sig_arr: [u8; 64] = decode_hex_bytes(sig_hex.trim())?
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes (128 hex chars)".to_string())?;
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
        let hi = hex_nibble(bytes[i]).ok_or_else(|| "Invalid hex digit".to_string())?;
        let lo = hex_nibble(bytes[i + 1]).ok_or_else(|| "Invalid hex digit".to_string())?;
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

/// Summary returned by `update_open_threat_feeds` (`rubber rules update`).
#[derive(Debug, Clone, Default)]
pub struct FeedUpdateReport {
    pub hashes_imported: usize,
    pub ip_rules_written: usize,
    pub domain_rules_written: usize,
    pub sources: Vec<String>,
    pub warnings: Vec<String>,
}

const FEODO_IP_FEED_URL: &str = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
const URLHAUS_DOMAINS_URL: &str =
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt";
const COMMUNITY_SHA256_URL: &str =
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt";

/// Parses an IP-per-line blocklist (Feodo Tracker) into normalized IPv4 rules.
pub fn parse_ip_feed_text(text: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Ok(ip) = t.parse::<Ipv4Addr>()
            && !ip.is_private()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && seen.insert(ip)
        {
            out.push(ip);
        }
    }
    out
}

/// Parses mixed online malware host/domain lines (URLhaus filter) into validated `(ips, domains)`.
pub fn parse_urlhaus_feed_text(text: &str, max_items: usize) -> (Vec<Ipv4Addr>, Vec<String>) {
    let mut ips = Vec::new();
    let mut domains = Vec::new();
    let mut seen_ip = std::collections::HashSet::new();
    let mut seen_dom = std::collections::HashSet::new();
    for line in text.lines() {
        if ips.len() + domains.len() >= max_items {
            break;
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
            continue;
        }
        // Handle optional hosts-file prefix (`0.0.0.0 bad.example`).
        let token = t.split_whitespace().last().unwrap_or("");
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() && seen_ip.insert(ip) {
                ips.push(ip);
            }
            continue;
        }
        let dom = token.trim_matches('.').to_ascii_lowercase();
        let valid_dom = dom.len() >= 4
            && dom.len() <= 253
            && dom.contains('.')
            && !dom.ends_with(".local")
            && dom != "localhost"
            && dom
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if valid_dom && seen_dom.insert(dom.clone()) {
            domains.push(dom);
        }
    }
    (ips, domains)
}

/// Parses plain or CSV SHA-256 hash feed text into `(digest, label)` entries for `HashFeedDb`.
pub fn parse_sha256_feed_text(text: &str, source_label: &str) -> Vec<([u8; 32], String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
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
            out.push((digest, label));
        }
    }
    out
}

/// Validates an HTTPS-only URL and returns `(host, port, path)` for WinHTTP.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Only HTTPS feed URLs are allowed".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "Invalid HTTPS port")?),
        None => (host_port, 443),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(format!("Invalid feed URL '{url}'"));
    }
    Ok((host.to_string(), port, path.to_string()))
}

/// Minimal HTTPS GET over Windows' native WinHTTP TLS stack (zero external HTTP/TLS crates).
/// Enforces TLS 1.2/1.3, blocks HTTPS-to-HTTP downgrade redirects, and redacts URL paths in errors
/// so API keys in feed paths are never leaked to logs or UI toasts.
#[cfg(windows)]
fn https_get_bytes(url: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
        WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };
    use crate::util::to_wide_str;

    struct Guard(*mut core::ffi::c_void);
    impl Drop for Guard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    let (host, port, path) = parse_https_url(url)?;
    let agent_w = to_wide_str("RubberAV/1.4 (ThreatFeedUpdater)");
    let host_w = to_wide_str(&host);
    let path_w = to_wide_str(&path);
    let get_w = to_wide_str("GET");

    let h_sess = Guard(unsafe {
        WinHttpOpen(agent_w.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0)
    });
    if h_sess.0.is_null() {
        return Err("WinHttpOpen failed".to_string());
    }
    unsafe {
        WinHttpSetTimeouts(h_sess.0, 10_000, 10_000, 15_000, 25_000);
        let tls_flags = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        let _ = WinHttpSetOption(
            h_sess.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&tls_flags as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let redir = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
        let _ = WinHttpSetOption(
            h_sess.0,
            WINHTTP_OPTION_REDIRECT_POLICY,
            (&redir as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
    }

    let h_conn = Guard(unsafe { WinHttpConnect(h_sess.0, host_w.as_ptr(), port, 0) });
    if h_conn.0.is_null() {
        return Err(format!("WinHttpConnect failed for {host}"));
    }

    let h_req = Guard(unsafe {
        WinHttpOpenRequest(
            h_conn.0,
            get_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if h_req.0.is_null() {
        return Err(format!("WinHttpOpenRequest failed for {host}"));
    }

    if unsafe { WinHttpSendRequest(h_req.0, null(), 0, null(), 0, 0, 0) } == 0
        || unsafe { WinHttpReceiveResponse(h_req.0, null_mut()) } == 0
    {
        return Err(format!("HTTPS request failed for {host}"));
    }

    let mut status_code = 0u32;
    let mut status_sz = std::mem::size_of::<u32>() as u32;
    let ok_st = unsafe {
        WinHttpQueryHeaders(
            h_req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_sz,
            null_mut(),
        )
    };
    if ok_st == 0 || status_code != 200 {
        return Err(format!("HTTP {status_code} from {host}"));
    }

    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16384];
    loop {
        let mut avail = 0u32;
        if unsafe { WinHttpQueryDataAvailable(h_req.0, &mut avail) } == 0 {
            return Err(format!("WinHttpQueryDataAvailable failed for {host}"));
        }
        if avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(chunk.len());
        let mut got = 0u32;
        if unsafe { WinHttpReadData(h_req.0, chunk.as_mut_ptr().cast(), to_read as u32, &mut got) }
            == 0
        {
            return Err(format!("WinHttpReadData failed for {host}"));
        }
        if got == 0 {
            break;
        }
        if out.len().saturating_add(got as usize) > max_bytes {
            return Err(format!("Feed exceeded {max_bytes}-byte safety cap: {host}"));
        }
        out.extend_from_slice(&chunk[..got as usize]);
    }
    Ok(out)
}

#[cfg(not(windows))]
fn https_get_bytes(_url: &str, _max_bytes: usize) -> Result<Vec<u8>, String> {
    Err("Built-in WinHTTP feed updater requires Windows".to_string())
}

/// Downloads and atomically activates open threat-intelligence feeds:
/// Feodo Tracker C2 IPs, URLhaus online malware domains/IPs, community SHA-256 malware hashes,
/// and (when `abusech_key` is provided) authenticated MalwareBazaar recent CSV hashes.
pub fn update_open_threat_feeds(
    rules_dir: &Path,
    feed_db_path: &Path,
    abusech_key: Option<&str>,
) -> Result<FeedUpdateReport, String> {
    crate::util::ensure_safe_local_mutation_path(rules_dir)?;
    crate::util::ensure_safe_local_mutation_path(feed_db_path)?;
    fs::create_dir_all(rules_dir).map_err(|e| format!("Cannot create rules dir: {e}"))?;
    let mut rep = FeedUpdateReport::default();

    // 1. Feodo Tracker active botnet C2 IPs
    match https_get_bytes(FEODO_IP_FEED_URL, 2 * 1024 * 1024) {
        Ok(raw) => {
            let ips = parse_ip_feed_text(&String::from_utf8_lossy(&raw));
            let mut body = String::from("# Auto-generated by RubberAV from Feodo Tracker\n");
            for ip in &ips {
                body.push_str(&format!(
                    "ip 85 FEED.FEODO_C2 {ip} | Active Feodo Tracker botnet C2 IP\n"
                ));
            }
            write_atomic_safe(
                &rules_dir.join("feed_feodo_ips.rules"),
                body.as_bytes(),
                "feed",
                true,
            )?;
            rep.ip_rules_written += ips.len();
            rep.sources.push(format!("feodo_c2 ({} IPs)", ips.len()));
        }
        Err(e) => rep.warnings.push(format!("Feodo feed skipped: {e}")),
    }

    // 2. URLhaus online active malware domains & IPs
    match https_get_bytes(URLHAUS_DOMAINS_URL, 4 * 1024 * 1024) {
        Ok(raw) => {
            let (ips, doms) = parse_urlhaus_feed_text(&String::from_utf8_lossy(&raw), 10_000);
            let mut body = String::from("# Auto-generated by RubberAV from URLhaus online filter\n");
            for ip in &ips {
                body.push_str(&format!(
                    "ip 75 FEED.URLHAUS_IP {ip} | Active URLhaus malware hosting IP\n"
                ));
            }
            for d in &doms {
                body.push_str(&format!(
                    "domain 80 FEED.URLHAUS_DOMAIN {d} | Active URLhaus malware distribution domain\n"
                ));
            }
            write_atomic_safe(
                &rules_dir.join("feed_urlhaus.rules"),
                body.as_bytes(),
                "feed",
                true,
            )?;
            rep.ip_rules_written += ips.len();
            rep.domain_rules_written += doms.len();
            rep.sources
                .push(format!("urlhaus_online ({} IPs, {} domains)", ips.len(), doms.len()));
        }
        Err(e) => rep.warnings.push(format!("URLhaus feed skipped: {e}")),
    }

    // 3. Community SHA-256 malware hash feed -> redb constant-RAM HashFeedDb
    let db = HashFeedDb::open(feed_db_path)?;
    match https_get_bytes(COMMUNITY_SHA256_URL, 16 * 1024 * 1024) {
        Ok(raw) => {
            let entries = parse_sha256_feed_text(&String::from_utf8_lossy(&raw), "community_sha256");
            let n = db.insert_hashes(&entries)?;
            rep.hashes_imported += n;
            rep.sources.push(format!("community_sha256 ({n} hashes)"));
        }
        Err(e) => rep.warnings.push(format!("Community SHA-256 feed skipped: {e}")),
    }

    // 4. Optional authenticated MalwareBazaar recent CSV if user supplied abuse.ch Auth-Key
    if let Some(key) = abusech_key.map(str::trim).filter(|k| !k.is_empty()) {
        if key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            let mb_url = format!("https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv");
            match https_get_bytes(&mb_url, 16 * 1024 * 1024) {
                Ok(raw) => {
                    let entries = parse_sha256_feed_text(&String::from_utf8_lossy(&raw), "malwarebazaar");
                    let n = db.insert_hashes(&entries)?;
                    rep.hashes_imported += n;
                    rep.sources.push(format!("malwarebazaar_recent ({n} hashes)"));
                }
                Err(e) => rep.warnings.push(format!("MalwareBazaar feed skipped: {e}")),
            }
        } else {
            rep.warnings.push("Ignored invalid abuse.ch Auth-Key characters".to_string());
        }
    }

    if rep.sources.is_empty() {
        return Err(format!("All threat feeds failed: {}", rep.warnings.join("; ")));
    }
    Ok(rep)
}

#[cfg(test)]
mod feed_tests {
    use super::*;

    #[test]
    fn feed_parsers_filter_comments_private_ips_and_invalid_urls() {
        let ips = parse_ip_feed_text("# comment\n127.0.0.1\n192.168.1.1\n162.243.103.246\n162.243.103.246\n");
        assert_eq!(ips, vec![Ipv4Addr::new(162, 243, 103, 246)]);

        let (uips, doms) = parse_urlhaus_feed_text(
            "! header\n0.0.0.0 evil-drop.example.com\n1.117.74.144\nlocalhost\nbad domain\n",
            100,
        );
        assert_eq!(uips, vec![Ipv4Addr::new(1, 117, 74, 144)]);
        assert_eq!(doms, vec!["evil-drop.example.com".to_string()]);

        let hashes = parse_sha256_feed_text(
            "# sha256\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\nnot_a_hash\n",
            "test_feed",
        );
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].1, "test_feed");

        assert!(parse_https_url("https://feodotracker.abuse.ch/downloads/ipblocklist.txt").is_ok());
        assert!(parse_https_url("http://insecure.example.com/feed.txt").is_err());
    }
}
