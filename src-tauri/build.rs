fn main() {
    // The pinned Frida component version is embedded with `include_str!`, so a
    // bump must rebuild the crate instead of silently serving a stale pin.
    println!("cargo:rerun-if-changed=../FRIDA_VERSION");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    tauri_build::build()
}
