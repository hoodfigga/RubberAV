<p align="center">
  <img src="assets/banner.png" alt="RubberAV Banner" width="100%" />
</p>

# RubberAV

RubberAV is an open-source, user-mode Windows antivirus written in Rust. It operates without a kernel driver so users can build and run it on standard Windows systems with Secure Boot enabled. The CLI binary is named `rubber`.

## Overview

RubberAV combines static analysis, incremental caching, cryptographic signature verification, behavioral process/network monitoring, ransomware recovery, and encrypted quarantine in a single native executable.

### Components

| Module | File | Function |
| :--- | :--- | :--- |
| Static & Streaming Scanner | `src/scanner.rs`, `src/signatures.rs` | Multi-threaded file walker, SHA-256 matching, SIMD Aho-Corasick pattern matching, and 64 KiB streaming for files over 32 MiB. |
| PE Structural Analyzer & Micro-ML | `src/pe.rs`, `src/ml.rs` | Bounds-checked PE32/PE32+ parser evaluating executable-section Shannon entropy, packer section names, RWX sections, entry-point anomalies, Mandiant `imphash`, PE overlay payloads, multi-API import combinations, and a 228-byte pure-Rust PE neural classifier (`ML.PE_NEURAL_CLASSIFIER`). |
| Document, LNK, PDF & HTML | `src/doc.rs` | Pure-Rust parsers for binary `.lnk` (MS-SHLLINK) weaponized shortcuts, OOXML (`.docx`/`.docm`/`.xlsx`/`.xlsm`/`.pptx`) VBA auto-exec macros, remote templates, Excel DDE formulas, PDF active actions (`/JavaScript`, `/OpenAction`, `/Launch`, `#XX` hex names), and HTML/HTA smuggling droppers. |
| Script, Spoof & LOLBin Autoencoder | `src/script.rs`, `src/ml.rs` | Detects Unicode RLO (`U+202E`) filenames, double extensions, PE-as-document masquerading, PowerShell/LOLBin download cradles, shadow-copy deletion, AV tampering, UTF-16LE/UTF-8 Base64 payloads, and novel zero-signature obfuscation via a 724-byte pure-Rust bottleneck autoencoder (`ML.LOLBIN_AUTOENCODER`), plus an opt-in loopback-only Stage-2 semantic tie-breaker (`RUBBER_LAYA_URL`). |
| Archive Guard | `src/archive.rs` | Pure-Rust ZIP64/Deflate/Stored and GZIP inspection with dual-header `ARCHIVE.ZIP_CLOAKING` detection and depth (`5`), entry count (`256`), byte (`32 MiB` / `64 MiB`), and decompression ratio (`100x`) limits. |
| NTFS Cache, MotW, ADS & Trust | `src/cache.rs`, `src/trust.rs` | Persistent `redb` verdict cache keyed by NTFS `(volume_serial, file_index)` and validated against `mtime`, file size, and active rules version. Reads NTFS `:Zone.Identifier` (Mark-of-the-Web), enumerates and scans hidden NTFS Alternate Data Streams (`FindFirstStreamW`), verifies embedded and `.cat` Authenticode signatures (`WinVerifyTrust`), and checks offline blocked certificate thumbprints (`CryptQueryObject`). |
| External Rules & Live Threat Feeds | `src/rules.rs` | Loads `.rules` packs (`hash`, `pattern`, `hex`, `ip`, `domain`, `imphash`, `blocked_cert`) with optional Ed25519 signature verification (`ed25519-dalek`), pre-activation staging smoke tests (`rubber rules test`), constant-RAM `redb` SHA-256 feed import, and one-command native WinHTTP HTTPS feed updates (`rubber rules update` pulling Feodo Tracker C2 IPs, URLhaus online malware domains/IPs, community SHA-256 hashes, and optional authenticated MalwareBazaar CSV). |
| Quarantine & Exclusions | `src/quarantine.rs`, `src/exclusions.rs` | Encrypts isolated files at rest with ChaCha20-Poly1305 AEAD (`*.rqv`) using a DPAPI-sealed master key, verifies integrity before restore, supports 30-day retention purge, and enforces SHA-256 and boundary-checked path exclusions (rejecting drive roots and wildcards). |
| Real-Time File Shield | `src/watcher.rs` | Overlapped `ReadDirectoryChangesW` directory watcher with write-completion debouncing (`150 ms` default), transient lock retries, and optional auto-quarantine. |
| Behavioral Monitor & TDH ETW | `src/behavior.rs`, `src/etw.rs` | Tracks process creation, parent-child chains, process-tree cumulative group scoring, cmdline caret/quote deobfuscation, LOLBin autoencoder scoring, and MITRE ATT&CK tags via `CreateToolhelp32Snapshot` and `NtQueryInformationProcess`; watches `HKCU\...\Run` and `RunOnce` with `RegNotifyChangeKeyValue`; audits Scheduled Task XML; detects user-installed Sysmon (`rubber sysmon config`); and optionally subscribes to 12 driverless ETW providers using `tdh.dll` typed event decoding and kernel-side Event ID filtering (`PowerShell`, `Kernel-Process`, `WMI-Activity`, `Bits-Client`, `DotNETRuntime`, `Kernel-File`, `Kernel-Audit-API-Calls`, `DNS-Client`, `Backup`, `Audit-CVE`, `Eventlog`, `TaskScheduler`). |
| Process Memory Scanner | `src/memscan.rs` | Non-admin user-mode `VirtualQueryEx`, `ReadProcessMemory`, `K32QueryWorkingSetEx`, and `NtQueryInformationThread(ThreadQuerySetWin32StartAddress)` scanner detecting unbacked `MEM_PRIVATE` PE images, in-memory signatures, unbacked thread starts, copy-on-write patched OS security DLLs (`ntdll`, `amsi`, `advapi32`, `kernelbase`), and process hollowing, herpaderping, and ghosting without trusting the PEB. |
| Network, DNS & WFP Containment | `src/network.rs`, `src/wfp.rs` | Maps active IPv4 TCP connections to owning PIDs (`GetExtendedTcpTable`), inspects the local Windows DNS cache (`DnsGetCacheDataTable`), flags LOLBin/drop-zone sockets, C2 ports, blocked IPs/domains, and DGA domains, and provides dynamic-session Ring-0 WFP outbound IP/app blocking (`fwpuclnt.dll`, `FWPM_SESSION_FLAG_DYNAMIC`) with mandatory loopback and self exemptions when elevated. |
| Ransomware Guard | `src/ransomware.rs` | Plants hidden canary files, stores gzip-compressed snapshots across ~95 user document/code/database/archive/media extensions in `redb`, detects canary tampering, high-entropy overwrite bursts, and mass ransomware-extension renames, optionally suspends offending processes via Windows Restart Manager (`RmGetList`) fused with `Kernel-File` ETW issuing-PID attribution + `NtSuspendProcess`, and rolls back damaged files. |
| Desktop App Dialog | `src/app_ui.rs` | Standalone native Windows desktop application (`rubber app`) built with `eframe`/`egui` (OpenGL glow) featuring yellow-on-obsidian styling, custom window icon, native Win32 folder/file pickers, real-time protection controls, scanner, memory/process inspector, network/WFP containment, ransomware recovery, quarantine manager, and system doctor. |
| Hardening, Service & Web UI | `src/hardening.rs`, `src/service.rs`, `src/dashboard.rs` | Seals keys and binary integrity manifests with Windows DPAPI, restricts `%LOCALAPPDATA%\Rubber` NTFS ACLs to `SYSTEM`, `Administrators`, and the current user SID, supports native Windows Service registration (`RubberAV`), and serves a localhost-only (`127.0.0.1`) HTTP dashboard with a per-session `X-Rubber-Token` CSRF header. |

## Measured Performance

Measured on Windows x64 (`8` worker threads) scanning a directory of `1,060` files (`271.31 MiB`, including `54` signed PE binaries):

| Operation | Result |
| :--- | :--- |
| Cold scan (SHA-256 + patterns + PE heuristics + `WinVerifyTrust` + cache write) | `276.9 ms` (`979.9 MiB/s`) |
| Warm rescan (NTFS File ID cache hits) | `11.1 ms` (`24,363.6 MiB/s` effective) |
| Live process and `HKCU` Run-key audit (`171` to `181` processes) | `6.7 ms` to `7.7 ms` |
| Live IPv4 TCP and DNS cache audit (`103` to `114` TCP entries) | `7.9 ms` to `8.7 ms` |
| Live user-mode process memory and thread start-address scan (`33` processes, `130` exec regions) | `772.1 ms` |
| Automated unit and integration test suite (`35` tests) | `1.16 s` |
| Release binary size (`opt-level = 3`, thin LTO, stripped) | `6.64 MiB` |
| Real-world clean corpus false positives (`672` Windows PowerShell modules + `200` `System32` PEs + `node_modules`/minified JS) | `0 / 880` (`0.00%` FPR) |
| Synthetic capability benchmark (`bench/run_benchmark.ps1`: static, evasion/novel obfuscation, live dummy ransomware rollback) | `7/7` static, `8/8` evasion, `12/12` files restored |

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

All tests and `bench/run_benchmark.ps1` use benign synthetic fixtures (EICAR decoded in memory, synthetic PE64 headers, benign PowerShell Base64 strings, synthetic zip cloaking, and an isolated dummy-file ransomware test). To run the benchmark inside an isolated Windows Sandbox (requires Windows Sandbox feature enabled), double-click `bench/rubberav-sandbox.wsb`. For live malware corpus recall testing, use an air-gapped Hyper-V Windows VM checkpoint with networking, clipboard, and drive redirection disabled. No live malware is required or included.

## CLI Reference

```powershell
# Standalone native Windows desktop application dialog (add --arm to auto-start real-time shields)
rubber app
rubber app --arm

# Unified real-time protection (file shield + behavior monitor + ransomware guard + localhost UI; add --wfp-block when elevated)
rubber protect --quarantine --freeze --ui 17890

# On-demand directory or file scan
rubber scan "C:\path\to\target" --quarantine --rules "rules"

# Individual real-time monitors and one-shot audits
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

# External rules, live open threat feeds, staging smoke tests, Ed25519 signing, and CSV feed import
rubber rules update
rubber rules update --abusech-key <personal-auth-key>
rubber rules list
rubber rules test ".\rules" --pubkey ".\keys\rules_public.key"
rubber rules keygen ".\keys"
rubber rules sign ".\rules\example.rules" --key ".\keys\rules_signing.key"
rubber rules verify ".\rules\example.rules" --pubkey ".\keys\rules_public.key"
rubber rules import-csv ".\feed.csv" --source malwarebazaar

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

## External Rule Format

Place `.rules` files in `%LOCALAPPDATA%\Rubber\rules\` or pass `--rules <dir>` (and optionally `--pubkey <key>` to require valid Ed25519 `.sig` files):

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

Every finding contributes an explicit score (`0` to `100` clamped):

- `0-29`: `CLEAN`
- `30-69`: `SUSPICIOUS` (reported, never auto-quarantined)
- `70-100`: `MALICIOUS` (eligible for auto-quarantine when `--quarantine` is enabled)

Exact signature hits are never suppressed by Authenticode verification.

## User-Mode Limitations

Because RubberAV does not install a signed kernel driver:

- Real-time file monitoring (`ReadDirectoryChangesW`) is asynchronous and reacts after a file write completes rather than blocking `CreateFile` synchronously in Ring 0.
- Non-admin process monitoring snapshots every `200 ms`; processes that start and exit faster can be missed unless elevated ETW is active.
- Reading `C:\Windows\System32\Tasks` and subscribing to real-time ETW sessions require Administrator privileges.
- Non-admin verdict caching validates `(volume_serial, file_index, mtime, file_size)` rather than NTFS USN records.
- Running as a standard user cannot prevent an already-elevated Administrator process from terminating Rubber; installing as a `LOCAL SYSTEM` service (`rubber service install`) protects against non-admin tampering.
- Kernel rootkit, UEFI firmware, and transparent TLS interception are out of scope for user-mode.

## Assets

Application icon and branding assets are stored in `assets/`:

- `assets/banner.png`
- `assets/icon.png`
- `assets/rubber.ico`

## License

RubberAV is dual-licensed:

- Open-source use: GNU Affero General Public License v3.0 (`AGPL-3.0-only`). See [LICENSE](LICENSE). Any modified version or derivative work (including network/hosted deployments) must also be released under AGPL-3.0.
- Commercial licensing: Commercial distribution, closed-source embedding, or paid resale requires a separate commercial license from the copyright holder.
