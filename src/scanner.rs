use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::archive::{looks_like_gzip, looks_like_zip, scan_gzip_bytes, scan_zip_bytes};
use crate::cache::{CacheReader, CachedVerdictEntry, ScanCache};
use crate::doc::{analyze_non_archive_document, analyze_ooxml_bytes};
use crate::exclusions::ExclusionSnapshot;
use crate::pe::{analyze_pe, looks_like_pe};
use crate::rules::{HashFeedDb, LoadedRulePack};
use crate::script::{analyze_file_spoofing, analyze_script_content, is_script_extension};
use crate::signatures::{hex_encode, sha256_bytes, SignatureDb};
use crate::trust::{
    enumerate_alternate_streams, extract_embedded_cert_sha256s, file_identity, read_motw,
    verify_authenticode, TrustStatus,
};
use crate::verdict::{Category, FileKind, Finding, Verdict};

#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Files larger than this are streamed with a 64 KiB buffer instead of loaded into RAM.
    pub max_in_memory_bytes: u64,
    pub scan_archives: bool,
    pub max_archive_depth: usize,
    pub max_archive_entries: usize,
    pub max_archive_entry_bytes: u64,
    pub max_archive_total_bytes: u64,
    pub max_compression_ratio: f64,
    /// Verify Windows Authenticode signatures (embedded + `.cat` catalog) on PE binaries.
    pub verify_signatures: bool,
    pub exclusions: ExclusionSnapshot,
    pub threads: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            max_in_memory_bytes: 32 * 1024 * 1024,
            scan_archives: true,
            max_archive_depth: 5,
            max_archive_entries: 256,
            max_archive_entry_bytes: 32 * 1024 * 1024,
            max_archive_total_bytes: 64 * 1024 * 1024,
            max_compression_ratio: 100.0,
            verify_signatures: true,
            exclusions: ExclusionSnapshot::default(),
            threads,
        }
    }
}

pub struct ScanEngine {
    pub signatures: SignatureDb,
}

impl Default for ScanEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanEngine {
    pub fn new() -> Self {
        Self {
            signatures: SignatureDb::built_in(),
        }
    }

    pub fn with_rules(pack: LoadedRulePack, feed_db: Option<std::sync::Arc<HashFeedDb>>) -> Self {
        Self {
            signatures: SignatureDb::with_external(pack, feed_db),
        }
    }

    pub fn scan_bytes(&self, virtual_path: &Path, data: &[u8], cfg: &ScanConfig) -> Verdict {
        let started = Instant::now();
        let digest = sha256_bytes(data);
        let mut findings = Vec::new();
        if let Some(f) = self.signatures.check_hash(&digest) {
            findings.push(f);
        }
        let (kind, _) = self.inspect_buffer_detailed(virtual_path, data, 0, cfg, &mut findings);
        Verdict::from_findings(
            virtual_path.to_path_buf(),
            data.len() as u64,
            hex_encode(&digest),
            kind,
            findings,
            started.elapsed().as_micros() as u64,
        )
    }

    pub fn scan_file(&self, path: &Path, cfg: &ScanConfig) -> io::Result<Verdict> {
        self.scan_file_cached(path, cfg, None)
    }

    pub fn scan_file_cached(
        &self,
        path: &Path,
        cfg: &ScanConfig,
        cache: Option<&ScanCache>,
    ) -> io::Result<Verdict> {
        let reader = cache.and_then(|c| c.begin_read().ok());
        let mut new_verdicts = Vec::new();
        let mut new_certs = Vec::new();
        let verdict = self.scan_file_inner(
            path,
            cfg,
            reader.as_ref(),
            &mut new_verdicts,
            &mut new_certs,
        )?;
        drop(reader);
        if let Some(c) = cache {
            let _ = c.commit_batch(&new_verdicts, &new_certs);
        }
        Ok(verdict)
    }

    fn scan_file_inner(
        &self,
        path: &Path,
        cfg: &ScanConfig,
        cache_reader: Option<&CacheReader>,
        out_verdicts: &mut Vec<CachedVerdictEntry>,
        out_certs: &mut Vec<([u8; 32], TrustStatus)>,
    ) -> io::Result<Verdict> {
        let started = Instant::now();

        // Check path exclusions before opening or hashing the file.
        if cfg.exclusions.is_path_excluded(path) {
            let sz = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            return Ok(Verdict::excluded_verdict(
                path.to_path_buf(),
                sz,
                String::new(),
                FileKind::Other,
                started.elapsed().as_micros() as u64,
            ));
        }

        let mut file = File::open(path)?;
        let identity = file_identity(&file);

        // Fast path: check NTFS (volume_serial, file_index, mtime, size, effective_rules_version).
        let rules_ver = self.signatures.effective_rules_version();
        if let (Some(reader), Some(id)) = (cache_reader, identity)
            && let Some((cached, cached_sha)) =
                reader.lookup_verdict(path, id, rules_ver, started.elapsed().as_micros() as u64)
            {
                if cfg.exclusions.is_hash_excluded(&cached_sha) {
                    return Ok(Verdict::excluded_verdict(
                        path.to_path_buf(),
                        id.file_size,
                        cached.sha256,
                        cached.file_kind,
                        started.elapsed().as_micros() as u64,
                    ));
                }
                return Ok(cached);
            }

        let file_size = identity
            .map(|id| id.file_size)
            .unwrap_or_else(|| file.metadata().map(|m| m.len()).unwrap_or(0));

        let (digest, kind, has_pe_sig_dir, mut findings) = if file_size > cfg.max_in_memory_bytes {
            self.scan_large_file_streaming(path, &mut file)?
        } else {
            let cap = cfg.max_in_memory_bytes;
            let mut data = Vec::with_capacity((file_size as usize).min(cap as usize));
            file.by_ref().take(cap.saturating_add(1)).read_to_end(&mut data)?;
            if data.len() as u64 > cap {
                drop(data);
                file.seek(SeekFrom::Start(0))?;
                self.scan_large_file_streaming(path, &mut file)?
            } else {
                let digest = sha256_bytes(&data);
                if cfg.exclusions.is_hash_excluded(&digest) {
                    return Ok(Verdict::excluded_verdict(
                        path.to_path_buf(),
                        file_size,
                        hex_encode(&digest),
                        FileKind::Other,
                        started.elapsed().as_micros() as u64,
                    ));
                }
                let mut findings = Vec::new();
                if let Some(f) = self.signatures.check_hash(&digest) {
                    findings.push(f);
                }
                let (kind, has_sig) = self.inspect_buffer_detailed(path, &data, 0, cfg, &mut findings);
                (digest, kind, has_sig, findings)
            }
        };

        if cfg.exclusions.is_hash_excluded(&digest) {
            return Ok(Verdict::excluded_verdict(
                path.to_path_buf(),
                file_size,
                hex_encode(&digest),
                kind,
                started.elapsed().as_micros() as u64,
            ));
        }

        // Authenticode trust check (only for PE files that claim to be signed or have findings).
        let mut trust = TrustStatus::Unknown;
        if cfg.verify_signatures && kind == FileKind::Pe && (has_pe_sig_dir || !findings.is_empty())
        {
            if let Some(cached_trust) = cache_reader.and_then(|r| r.lookup_cert_trust(&digest)) {
                trust = cached_trust;
            } else {
                let _ = file.seek(SeekFrom::Start(0));
                trust = verify_authenticode(path, Some(&file), has_pe_sig_dir);
                out_certs.push((digest, trust));
            }
            // Offline CRLSet / blocked-certificate check (catches stolen certs with zero network stall).
            if has_pe_sig_dir && self.signatures.has_blocked_certs() {
                for cert_sha in extract_embedded_cert_sha256s(path) {
                    if let Some(blocked) = self.signatures.check_blocked_cert(&cert_sha) {
                        trust = TrustStatus::Tampered;
                        findings.push(blocked);
                        break;
                    }
                }
            }
            apply_trust_adjustments(trust, &mut findings);
        }

        // NTFS Mark-of-the-Web (:Zone.Identifier) internet-origin weighting & hidden ADS scan.
        if let Some(motw) = read_motw(path) {
            let risky_kind = matches!(
                kind,
                FileKind::Pe | FileKind::Script | FileKind::Lnk | FileKind::Document | FileKind::Html
            );
            if motw.zone_id >= 3 && risky_kind && trust != TrustStatus::Verified && !findings.is_empty()
            {
                let origin = motw
                    .host_url
                    .as_deref()
                    .unwrap_or("Internet Zone");
                findings.push(
                    Finding::new(
                        "TRUST.MOTW_INTERNET_ORIGIN",
                        Category::TrustCheck,
                        15,
                        format!(
                            "Unsigned suspicious file carries NTFS Mark-of-the-Web (ZoneId={}, origin={origin})",
                            motw.zone_id
                        ),
                    )
                    .with_mitre("T1553.005"),
                );
            }
        }
        self.scan_hidden_ads(path, cfg, &mut findings);

        let verdict = Verdict::from_findings_with_trust(
            path.to_path_buf(),
            file_size,
            hex_encode(&digest),
            kind,
            trust,
            false,
            findings,
            started.elapsed().as_micros() as u64,
        );

        if let Some(id) = identity {
            out_verdicts.push(CachedVerdictEntry {
                identity: id,
                rules_version: rules_ver,
                sha256: digest,
                file_kind: kind,
                trust,
                score: verdict.score,
                findings: verdict.findings.clone(),
            });
        }

        Ok(verdict)
    }

    /// Streams huge files in constant RAM (64 KiB buffer) while still running header/spoof checks.
    fn scan_large_file_streaming(
        &self,
        path: &Path,
        file: &mut File,
    ) -> io::Result<([u8; 32], FileKind, bool, Vec<Finding>)> {
        let mut findings = Vec::new();

        // Peek first 64 KiB for magic/spoof/PE header inspection without full load.
        let mut head = vec![0u8; 64 * 1024];
        let n = file.read(&mut head)?;
        head.truncate(n);

        let is_pe = looks_like_pe(&head);
        analyze_file_spoofing(path, is_pe, &mut findings);
        let has_pe_sig = if is_pe {
            pe_header_has_security_dir(&head)
        } else {
            false
        };
        let kind = classify_kind(path, &head, is_pe);

        // Rewind and stream entire file for exact SHA-256 and Aho-Corasick signature sweep.
        file.seek(SeekFrom::Start(0))?;
        let (digest, _) = self.signatures.stream_hash_and_scan(file, &mut findings)?;

        Ok((digest, kind, has_pe_sig, findings))
    }

    /// Core inspection stage shared by file scans and recursive archive member scans.
    pub(crate) fn inspect_buffer(
        &self,
        path: &Path,
        data: &[u8],
        depth: usize,
        cfg: &ScanConfig,
        out: &mut Vec<Finding>,
    ) -> FileKind {
        self.inspect_buffer_detailed(path, data, depth, cfg, out).0
    }

    fn inspect_buffer_detailed(
        &self,
        path: &Path,
        data: &[u8],
        depth: usize,
        cfg: &ScanConfig,
        out: &mut Vec<Finding>,
    ) -> (FileKind, bool) {
        self.signatures.scan_bytes(data, out);

        let is_pe = looks_like_pe(data);
        analyze_file_spoofing(path, is_pe, out);

        if is_pe {
            if let Some(summary) = analyze_pe(path, data, out) {
                if let Some(ref ih) = summary.imphash
                    && let Some(f) = self.signatures.check_imphash(ih) {
                        out.push(f);
                    }
                return (FileKind::Pe, summary.has_signature_table);
            }
            return (FileKind::Pe, false);
        }

        if let Some(doc_kind) = analyze_non_archive_document(path, data, out) {
            if doc_kind == FileKind::Html && is_script_extension(path) {
                let _ = analyze_script_content(path, data, out);
            }
            return (doc_kind, false);
        }

        if looks_like_zip(data) {
            // Only treat as OOXML if the ZIP actually contains Office XML structure;
            // a malicious `.zip` renamed to `.docx` must still fall through to `scan_zip_bytes`.
            if analyze_ooxml_bytes(data, out) {
                return (FileKind::Document, false);
            }
            if cfg.scan_archives {
                let label = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive.zip".to_string());
                scan_zip_bytes(self, &label, data, depth, cfg, out);
            }
            return (FileKind::Zip, false);
        }

        if cfg.scan_archives && looks_like_gzip(data) {
            let label = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive.gz".to_string());
            scan_gzip_bytes(self, &label, data, depth, cfg, out);
            return (FileKind::Gzip, false);
        }

        if analyze_script_content(path, data, out) || is_script_extension(path) {
            return (FileKind::Script, false);
        }

        (FileKind::Other, false)
    }

    /// Scans non-default NTFS Alternate Data Streams (e.g. `file.txt:payload.exe`) for hidden malware.
    fn scan_hidden_ads(&self, path: &Path, cfg: &ScanConfig, out: &mut Vec<Finding>) {
        let streams = enumerate_alternate_streams(path);
        for stream_suffix in streams {
            let clean_stream = stream_suffix
                .strip_suffix(":$DATA")
                .or_else(|| stream_suffix.strip_suffix(":$data"))
                .unwrap_or(&stream_suffix);
            let mut ads_path = path.as_os_str().to_os_string();
            ads_path.push(clean_stream);
            let Ok(mut f) = File::open(&ads_path) else {
                continue;
            };
            let mut buf = Vec::new();
            let _ = f.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf);
            if buf.is_empty() {
                continue;
            }
            let mut ads_findings = Vec::new();
            let digest = sha256_bytes(&buf);
            if let Some(hit) = self.signatures.check_hash(&digest) {
                ads_findings.push(hit);
            }
            let virtual_name = PathBuf::from(clean_stream.trim_start_matches(':'));
            let (ads_kind, _) =
                self.inspect_buffer_detailed(&virtual_name, &buf, 1, cfg, &mut ads_findings);

            if ads_kind == FileKind::Pe || !ads_findings.is_empty() {
                let extra = if ads_kind == FileKind::Pe { 65 } else { 40 };
                out.push(
                    Finding::new(
                        "NTFS.HIDDEN_ADS_PAYLOAD",
                        Category::FileSpoof,
                        extra,
                        format!(
                            "Hidden NTFS Alternate Data Stream '{clean_stream}' conceals {} ({} bytes)",
                            ads_kind.as_str(),
                            buf.len()
                        ),
                    )
                    .with_mitre("T1564.004"),
                );
                for mut af in ads_findings {
                    af.detail = format!("[ADS {clean_stream}] {}", af.detail);
                    out.push(af);
                }
            }
        }
    }

    pub fn scan_path(&self, root: &Path, cfg: &ScanConfig) -> (Vec<Verdict>, Vec<(PathBuf, String)>) {
        self.scan_path_cached(root, cfg, None)
    }

    /// Recursively scans a file or directory across `cfg.threads` OS worker threads,
    /// using lock-free concurrent cache reads and a single batched ACID write commit.
    pub fn scan_path_cached(
        &self,
        root: &Path,
        cfg: &ScanConfig,
        cache: Option<&ScanCache>,
    ) -> (Vec<Verdict>, Vec<(PathBuf, String)>) {
        if root.is_file() {
            return match self.scan_file_cached(root, cfg, cache) {
                Ok(v) => (vec![v], Vec::new()),
                Err(e) => (Vec::new(), vec![(root.to_path_buf(), e.to_string())]),
            };
        }

        let mut files = Vec::new();
        let mut errors = Vec::new();
        collect_files_iterative(root, &mut files, &mut errors);

        let worker_count = cfg.threads.max(1).min(files.len().max(1));
        let next_idx = AtomicUsize::new(0);
        let verdicts = Mutex::new(Vec::with_capacity(files.len()));
        let scan_errors = Mutex::new(errors);
        let pending_verdicts = Mutex::new(Vec::new());
        let pending_certs = Mutex::new(Vec::new());

        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    let reader = cache.and_then(|c| c.begin_read().ok());
                    let mut local_verdicts = Vec::new();
                    let mut local_errors = Vec::new();
                    let mut local_new_v = Vec::new();
                    let mut local_new_c = Vec::new();

                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= files.len() {
                            break;
                        }
                        let path = &files[idx];
                        match self.scan_file_inner(
                            path,
                            cfg,
                            reader.as_ref(),
                            &mut local_new_v,
                            &mut local_new_c,
                        ) {
                            Ok(v) => local_verdicts.push(v),
                            Err(e) => local_errors.push((path.clone(), e.to_string())),
                        }
                    }

                    verdicts.lock().unwrap_or_else(|e| e.into_inner()).extend(local_verdicts);
                    if !local_errors.is_empty() {
                        scan_errors.lock().unwrap_or_else(|e| e.into_inner()).extend(local_errors);
                    }
                    if !local_new_v.is_empty() {
                        pending_verdicts.lock().unwrap_or_else(|e| e.into_inner()).extend(local_new_v);
                    }
                    if !local_new_c.is_empty() {
                        pending_certs.lock().unwrap_or_else(|e| e.into_inner()).extend(local_new_c);
                    }
                });
            }
        });

        // Commit all cache updates in a single ACID transaction after all readers drop.
        if let Some(c) = cache {
            let new_v = pending_verdicts.into_inner().unwrap_or_else(|e| e.into_inner());
            let new_c = pending_certs.into_inner().unwrap_or_else(|e| e.into_inner());
            let _ = c.commit_batch(&new_v, &new_c);
        }

        let mut out_verdicts = verdicts.into_inner().unwrap_or_else(|e| e.into_inner());
        out_verdicts.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        (out_verdicts, scan_errors.into_inner().unwrap_or_else(|e| e.into_inner()))
    }
}

/// Adjusts findings based on cryptographic Authenticode verification:
/// - Tampered/revoked signatures add a high-severity finding.
/// - Verified signatures dampen pure PE heuristic noise, NEVER overriding exact malware signatures.
fn apply_trust_adjustments(trust: TrustStatus, findings: &mut Vec<Finding>) {
    match trust {
        TrustStatus::Tampered => {
            findings.push(Finding::new(
                "TRUST.TAMPERED_SIGNATURE",
                Category::TrustCheck,
                60,
                "Authenticode signature digest mismatch or explicitly revoked/distrusted certificate",
            ));
        }
        TrustStatus::Verified => {
            let has_hard_hit = findings
                .iter()
                .any(|f| matches!(f.category, Category::Signature | Category::FileSpoof));
            if !has_hard_hit {
                findings.retain(|f| f.rule_id != "PE.UNSIGNED_DROP_PATH");
                for f in findings.iter_mut() {
                    if f.category == Category::PeHeuristic {
                        f.score /= 2;
                    }
                }
            }
        }
        _ => {}
    }
}

fn pe_header_has_security_dir(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[0..2] != b"MZ" {
        return false;
    }
    let Some(pe_off) = crate::util::read_u32_le(head, 0x3C).map(|v| v as usize) else {
        return false;
    };
    let Some(opt_off) = pe_off.checked_add(24) else {
        return false;
    };
    if opt_off.checked_add(2).is_none_or(|end| end > head.len()) {
        return false;
    }
    let magic = u16::from_le_bytes([head[opt_off], head[opt_off + 1]]);
    let dd_delta = match magic {
        0x20B => 112usize,
        0x10B => 96usize,
        _ => return false,
    };
    let Some(dd_off) = opt_off.checked_add(dd_delta) else {
        return false;
    };
    crate::util::read_u32_le(head, dd_off + 36).is_some_and(|sec_sz| sec_sz > 0)
}

fn classify_kind(path: &Path, head: &[u8], is_pe: bool) -> FileKind {
    if is_pe {
        FileKind::Pe
    } else if looks_like_zip(head) {
        FileKind::Zip
    } else if looks_like_gzip(head) {
        FileKind::Gzip
    } else if is_script_extension(path) {
        FileKind::Script
    } else {
        FileKind::Other
    }
}

fn collect_files_iterative(root: &Path, files: &mut Vec<PathBuf>, errors: &mut Vec<(PathBuf, String)>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                errors.push((dir, e.to_string()));
                continue;
            }
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                files.push(p);
            }
        }
    }
}
