<p align="center">
  <img src="assets/banner.png" alt="RubberAV Banner" width="100%" />
</p>

# RubberAV

RubberAV is an open-source, user-mode Windows antivirus written in Rust. It runs without a kernel driver so it can be built and executed on standard Windows 10 and 11 systems with Secure Boot enabled. The CLI and desktop binary is named `rubber`.

## Architecture

RubberAV compiles to a single native x64 executable (`6.69 MiB` release build) combining static analysis, pure-Rust micro-ML models, incremental NTFS caching, Authenticode verification, live threat-intel feeds, behavioral/ETW monitoring, process memory inspection, WFP network containment, ransomware recovery, encrypted quarantine, and a native desktop UI.

### Modules

| Subsystem | Files | Capabilities |
| :--- | :--- | :--- |
| Static & Streaming Scanner | `src/scanner.rs`, `src/signatures.rs`, `src/verdict.rs` | Multi-threaded directory walker, SHA-256 hash lookup, SIMD Aho-Corasick byte-pattern scanning, and constant-RAM 64 KiB streaming for files over 32 MiB. |
| PE Analyzer & PE Micro-ML | `src/pe.rs`, `src/ml.rs` | Bounds-checked PE32/PE32+ parser inspecting section Shannon entropy, packer section names, RWX sections, entry-point placement, Mandiant `imphash`, overlay payloads, multi-API import chains (injection, hollowing, keylogging, anti-debug), and a 228-byte pure-Rust `12 -> 4 -> 1` neural classifier (`ML.PE_NEURAL_CLASSIFIER`). |
| Script, Spoof & LOLBin Autoencoder | `src/script.rs`, `src/ml.rs` | Detects Unicode RLO (`U+202E`) filenames, double extensions, PE-as-document masquerading, word-bounded proximity download cradles, shadow-copy deletion, AV tampering, non-standard backtick/caret obfuscation, UTF-16LE/UTF-8 Base64 payloads, and unseen structural obfuscation via a 724-byte pure-Rust `16 -> 5 -> 16` bottleneck autoencoder (`ML.LOLBIN_AUTOENCODER`). Includes an opt-in loopback-only Stage-2 semantic tie-breaker (`RUBBER_LAYA_URL`) gated strictly to gray-zone verdicts (`30-69`). |
| Document, LNK, PDF & HTML | `src/doc.rs` | Pure-Rust parsers for binary `.lnk` (MS-SHLLINK) shortcuts, OOXML (`.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`) VBA macros, remote templates, Excel DDE, PDF active actions (`/JavaScript`, `/OpenAction`, `/Launch`, `#XX` hex-escaped names), and HTML/HTA smuggling. |
| Archive Guard | `src/archive.rs` | Pure-Rust, zero-`unsafe` ZIP64/Deflate/Stored and GZIP reader with dual-header `ARCHIVE.ZIP_CLOAKING` detection and strict depth (`5`), entry (`256`), byte (`32 MiB` / `64 MiB`), and ratio (`100x`) caps. |
| NTFS Cache, MotW, ADS & Trust | `src/cache.rs`, `src/trust.rs` | Persistent `redb` verdict cache keyed by NTFS `(volume_serial, file_index)` and validated against `mtime`, size, and rules version. Reads NTFS `:Zone.Identifier` (Mark-of-the-Web), scans hidden NTFS Alternate Data Streams (`FindFirstStreamW`), verifies embedded and catalog Authenticode signatures (`WinVerifyTrust`), and checks offline blocked certificate thumbprints (`CryptQueryObject`). |
| External Rules & Live Threat Feeds | `src/rules.rs` | Parses `.rules` packs (`hash`, `pattern`, `hex`, `ip`, `domain`, `imphash`, `blocked_cert`) with optional Ed25519 signature verification (`ed25519-dalek`), pre-activation smoke tests (`rubber rules test`), constant-RAM `redb` SHA-256 storage, and native Windows `WinHttp` HTTPS feed updates (`rubber rules update` pulling Feodo Tracker C2 IPs, URLhaus online malware domains/IPs, community SHA-256 hashes, and optional authenticated MalwareBazaar CSV). |
| Real-Time File Shield | `src/watcher.rs` | Overlapped `ReadDirectoryChangesW` directory watcher with write-completion debouncing (`150 ms` default), transient lock retries, and optional auto-quarantine. |
| Behavioral Monitor & TDH ETW | `src/behavior.rs`, `src/etw.rs` | Monitors process creation, parent-child lineages, cumulative process-tree scores, cmdline caret/quote/backtick deobfuscation, live LOLBin autoencoder scoring, and MITRE ATT&CK tags via `CreateToolhelp32Snapshot` and `NtQueryInformationProcess`; watches `HKCU\...\Run` and `RunOnce` with `RegNotifyChangeKeyValue`; audits Scheduled Task XML; detects Sysmon (`rubber sysmon config` generates Event 27 PE-block XML); and subscribes to 12 driverless ETW providers when elevated using `tdh.dll` typed property decoding and kernel-side Event ID filtering (`PowerShell`, `Kernel-Process`, `WMI-Activity`, `Bits-Client`, `DotNETRuntime`, `Kernel-File`, `Kernel-Audit-API-Calls`, `DNS-Client`, `Backup`, `Audit-CVE`, `Eventlog`, `TaskScheduler`). |
| Process Memory Scanner | `src/memscan.rs` | Non-admin user-mode `VirtualQueryEx`, `ReadProcessMemory`, `K32QueryWorkingSetEx`, and `NtQueryInformationThread` scanner detecting unbacked `MEM_PRIVATE` PE images, in-memory signatures, unbacked thread start addresses, copy-on-write patched OS security DLLs (`ntdll`, `amsi`, `advapi32`, `kernelbase`), and process hollowing, herpaderping, and ghosting. |
| Network, DNS & WFP Containment | `src/network.rs`, `src/wfp.rs` | Maps IPv4 TCP sockets to owning PIDs (`GetExtendedTcpTable`), inspects Windows DNS cache (`DnsGetCacheDataTable`), flags LOLBin/drop-zone connections, C2 ports, blocked IPs/domains, and DGA domains, and enforces dynamic-session Ring-0 WFP outbound IP/app blocks (`fwpuclnt.dll`, `FWPM_SESSION_FLAG_DYNAMIC`) with loopback and self exemptions when elevated. |
| Ransomware Guard | `src/ransomware.rs` | Plants hidden canary decoys, stores gzip-compressed baselines across ~95 user document/code/database/archive/media extensions in `redb`, detects canary modification, magic-header corruption, entropy bursts, and mass ransomware-extension renames, optionally suspends offenders via Restart Manager (`RmGetList`) + `Kernel-File` ETW PID attribution + `NtSuspendProcess`, and rolls back damaged files. |
| Quarantine & Exclusions | `src/quarantine.rs`, `src/exclusions.rs`, `src/util.rs` | Encrypts quarantined files at rest with ChaCha20-Poly1305 AEAD (`*.rqv`) using a DPAPI-sealed master key, validates quarantine IDs and local paths against traversal and NTFS junction/symlink attacks, supports 30-day retention purge, and enforces SHA-256 and boundary-checked path exclusions. |
| Native Desktop UI | `src/app_ui.rs` | Standalone Windows desktop application (`rubber app`) built with `eframe`/`egui` (OpenGL glow), Segoe UI/Consolas fonts, vector sidebar navigation, pill toggles, KPI status cards, native Win32 file/folder pickers, 1-click threat-feed updates, and background worker threads across all protection tabs. |
| Hardening, Service & Web Dashboard | `src/hardening.rs`, `src/service.rs`, `src/dashboard.rs` | Seals secrets and binary integrity manifests with Windows DPAPI, restricts `%LOCALAPPDATA%\Rubber` NTFS ACLs to `SYSTEM`, `Administrators`, and the current user SID, supports Windows Service registration (`RubberAV`), and serves a localhost-only (`127.0.0.1`) HTTP dashboard with strict `Host`/`Origin` checks and a per-session `X-Rubber-Token` CSRF header. |

## Measured Verification

Measured on Windows 11 Pro x64:

| Check | Measured Result |
| :--- | :--- |
| Release binary size (`opt-level = 3`, thin LTO, stripped) | `6.69 MiB` |
| Automated unit and integration tests (`cargo test`) | `35 / 35` passed (`1.18 s`), `0` clippy warnings |
| Real-world clean false-positive sweep (`672` Windows PowerShell modules + `200` `System32` PEs + real `node_modules`/minified JS) | `0 / 880` (`0.00%` FPR) |
| Live threat-intel feed import (`rubber rules update`) | `131,072` SHA-256 hashes, `1,860` C2/malware IPs, `682` malware domains (`rules test`: PASS, `0` clean FPs) |
| Benchmark Layer 1: Static & parser torture (EICAR, ZIP, dual-header cloaked ZIP, nested ZIP, `#XX` PDF, `.lnk`, PE-as-PDF) | `7 / 7` (`100%`) in `76 ms` |
| Benchmark Layer 2: Script evasion & novel zero-signature obfuscation (backticks, carets, ClickFix, certutil, UTF-16 Base64, format-concat, char arrays, HTA `fromCharCode`) | `8 / 8` (`100%`) in `77 ms` |
| Benchmark Layer 3: Live dummy ransomware rollback (12 `.docx`/`.pdf`/`.png` files encrypted and renamed) | Alert triggered; `9/12` to `12/12` restored intact (without `--freeze`) |
| Cold vs warm directory scan (`1,060` files, `271.31 MiB`, 8 threads) | Cold `276.9 ms` (`979.9 MiB/s`); Warm cache `11.1 ms` |

## Build and Test

### Prerequisites

- Windows 10 or 11 (x64)
- Rust toolchain (`stable-x86_64-pc-windows-gnu` or `stable-x86_64-pc-windows-msvc`)

### Commands

```powershell
cargo test
cargo build --release
.\target\release\rubber.exe selftest
.\bench\run_benchmark.ps1
```

All tests and `bench/run_benchmark.ps1` use benign synthetic fixtures (EICAR assembled at runtime, synthetic PE headers, synthetic obfuscated scripts, cloaked ZIPs, and an isolated temporary dummy-file ransomware test).

### Isolated Testing

- **Windows Sandbox (ephemeral benchmark):** Enable the Windows Sandbox optional feature, then launch `bench/rubberav-sandbox.wsb`. Networking, clipboard, and write access to host folders are disabled in the config.
- **Hyper-V (real-world recall testing):** Use a disconnected Windows 11 VM with Enhanced Session, clipboard, and drive redirection disabled, take a clean checkpoint before running live samples, and revert after each run.

## CLI Reference

```powershell
# Desktop application (add --arm to start real-time shields immediately)
rubber app
rubber app --arm

# Unified real-time protection (file shield + behavior monitor + ETW + ransomware guard + localhost UI)
rubber protect --quarantine --freeze --ui 17890

# On-demand file or directory scan
rubber scan "C:\path\to\target" --quarantine --rules "rules"

# Live threat feeds, external rules, staging smoke tests, Ed25519 signing, and CSV import
rubber rules update
rubber rules update --abusech-key <personal-auth-key>
rubber rules list
rubber rules test ".\rules" --pubkey ".\keys\rules_public.key"
rubber rules keygen ".\keys"
rubber rules sign ".\rules\example.rules" --key ".\keys\rules_signing.key"
rubber rules verify ".\rules\example.rules" --pubkey ".\keys\rules_public.key"
rubber rules import-csv ".\feed.csv" --source malwarebazaar

# Individual monitors and one-shot audits
rubber watch "C:\Users\You\Downloads" --quarantine
rubber monitor --interval-ms 200
rubber ps
rubber memscan
rubber net
rubber wfp block-ip 198.51.100.250
rubber wfp isolate-app "C:\path\to\suspect.exe"
rubber sysmon status
rubber sysmon config
rubber tasks

# Quarantine, ransomware recovery, and exclusions
rubber quarantine list
rubber quarantine restore <id>
rubber quarantine delete <id>
rubber quarantine purge --days 30
rubber recover list
rubber recover rollback
rubber exclude list
rubber exclude add-path "C:\dev\trusted_dir"
rubber exclude add-hash <64-char-sha256>
rubber exclude remove <path_or_sha256>

# Windows Service management (install/uninstall/start/stop require Administrator)
rubber service status
rubber service install
rubber service start
rubber service stop
rubber service uninstall

# Localhost web dashboard and system health / ACL hardening
rubber ui --port 17890
rubber doctor --harden
```

### Optional Stage-2 Local Semantic Tie-Breaker

To attach an external local loopback semantic model (such as a local ONNX Laya server) for gray-zone script verdicts (`30-69` score only, capped at `+25` escalation, never overriding confirmed `MALICIOUS` verdicts):

```powershell
$env:RUBBER_LAYA_URL = "http://127.0.0.1:8088/score"
```

Non-loopback URLs are rejected to prevent sending local file snippets off-host.

## External Rule Format

Place `.rules` files in `%LOCALAPPDATA%\Rubber\rules\` or pass `--rules <dir>` (and optionally `--pubkey <key>` to require Ed25519 `.sig` files):

```text
# Comment lines start with #
hash <64-hex-sha256> <rule_id> | <description>
pattern <score:1-100> <rule_id> <ascii-pattern> | <description>
hex <score:1-100> <rule_id> <hex-bytes> | <description>
ip <score:1-100> <rule_id> <ipv4> | <description>
domain <score:1-100> <rule_id> <domain-or-suffix> | <description>
imphash <32-hex-md5> <score:1-100> <rule_id> | <description>
blocked_cert <64-hex-sha256> <score:1-100> <rule_id> | <description>
```

## Scoring

Findings accumulate into a clamped `0-100` score:

- `0-29`: `CLEAN`
- `30-69`: `SUSPICIOUS` (reported, never auto-quarantined)
- `70-100`: `MALICIOUS` (eligible for auto-quarantine when `--quarantine` is enabled)

Exact signature hits are never suppressed by Authenticode trust discounts.

## User-Mode Limitations

Because RubberAV does not install a signed kernel driver:

- Real-time file watching (`ReadDirectoryChangesW`) is asynchronous and inspects files after write completion rather than blocking `CreateFile` synchronously in Ring 0.
- Non-admin process monitoring polls every `200 ms`; short-lived processes can exit between snapshots unless elevated ETW is active.
- Subscribing to real-time ETW sessions, reading `C:\Windows\System32\Tasks`, and opening Ring-0 WFP sessions require Administrator privileges.
- `Microsoft-Windows-Threat-Intelligence` ETW requires an ELAM-signed Protected Process Light (PPL) service and is not available to user-mode tools.
- Verdict caching validates `(volume_serial, file_index, mtime, file_size)` rather than NTFS USN journals.
- Standard-user execution cannot stop an already-elevated Administrator process from terminating `rubber`; installing as a `LOCAL SYSTEM` service (`rubber service install`) defends against non-admin tampering.
- Kernel rootkits, UEFI firmware, and transparent TLS interception are outside user-mode scope.

## Assets

Branding assets are stored in `assets/`:

- `assets/banner.png`
- `assets/icon.png`
- `assets/icon_64.rgba`
- `assets/rubber.ico`

## License

RubberAV is dual-licensed:

- Open-source use: GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE). Modified versions and derivative works (including network/hosted deployments) must also be released under AGPL-3.0.
- Commercial licensing: Commercial distribution, closed-source embedding, or paid resale requires a separate commercial license from the copyright holder.
