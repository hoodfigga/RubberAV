fn main() {
    // MinGW's self-contained Rust toolchain omits `libshlwapi.a` required by `webbrowser` (via `eframe`).
    // GNU `ld` can link directly against an isolated copy of `shlwapi.dll` inside `OUT_DIR` without
    // exposing all of `System32` to the linker search path.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
    {
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let sys_dir = std::env::var("SystemRoot")
                .map(|r| std::path::PathBuf::from(r).join("System32"))
                .unwrap_or_else(|_| std::path::PathBuf::from(r"C:\Windows\System32"));
            let src = sys_dir.join("shlwapi.dll");
            let dst = std::path::PathBuf::from(&out_dir).join("shlwapi.dll");
            if src.is_file() && std::fs::copy(&src, &dst).is_ok() {
                println!("cargo:rustc-link-search=native={out_dir}");
            }
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}
