fn main() {
    // The DLLs the exe names itself are looked for in System32 only, never next to the exe: a
    // DLL planted beside a portable exe must not get loaded (see single.rs). 0x800 is
    // LOAD_LIBRARY_SEARCH_SYSTEM32.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    tauri_build::build()
}
