//! What the app does before anything else: where it loads DLLs from, and one running copy.
//!
//! DLLs. Windows looks for a DLL next to the exe before it looks in its own folders, so a DLL
//! planted beside a portable exe (in Downloads, say) would run inside the app. Two things stop
//! that. The exe is linked so that the DLLs it names itself come from System32 only (`build.rs`),
//! and `harden` tells Windows the same for every DLL loaded later by name, such as `OpenCL.dll`.
//! Some of the programs the app relies on also take orders from environment variables: the
//! OpenCL loader loads whatever DLLs a few of them name, and WebView2 can be pointed at another
//! browser folder or data folder, or handed extra switches (remote debugging among them). Every
//! variable of those two families is dropped (`IGNORED`, by the start of the name), so nothing in
//! the environment gets to pick a DLL or a browser for this app. What a registry policy says is
//! Windows' and the PC's owner's business, and stays.
//!
//! One running copy.
//! The vault lives in memory while it is open, and is written to one file. Two running copies
//! would each hold their own and overwrite each other's finds, the last save winning, with no
//! warning. So the app claims a named mutex when it starts, and a second copy that finds the
//! name taken says so and closes.
//!
//! The mutex is per Windows sign-in session, like the vault's folder is per user. The copy the
//! engine starts with `--build-second` (see `gpu.rs`) never gets here: it opens no vault.

/// How the names start of the environment variables that would let something outside the app
/// choose a DLL, a browser or its switches: the OpenCL loader's and WebView2's. Every variable
/// whose name starts like one of these is dropped, in any case of letters.
pub const IGNORED: [&str; 3] = ["OPENCL_", "OCL_", "WEBVIEW2_"];

/// Held for as long as the app runs. Windows frees the name when the process ends, however it ends.
pub struct Held(#[allow(dead_code)] isize);

#[cfg(windows)]
mod imp {
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// False if Windows would not restrict the DLL search: the app then says so and does not start.
    pub fn harden() -> bool {
        use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
        let named: Vec<std::ffi::OsString> = std::env::vars_os().map(|(name, _)| name).collect();
        for name in named {
            let upper = name.to_string_lossy().to_ascii_uppercase();
            if super::IGNORED.iter().any(|start| upper.starts_with(start)) {
                std::env::remove_var(&name);
            }
        }
        // SAFETY: a plain call that changes this process's DLL search for later loads.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
    }

    pub fn claim() -> Option<super::Held> {
        // The name is the app's identifier, so every build of the app shares it, as they share the vault file.
        let name = wide("io.vanityvault.app.running");
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: reads this thread's last error, set by the call above.
        let error = unsafe { GetLastError() };
        if handle.is_null() {
            // "Access denied" means the name exists and belongs to a copy this one may not touch
            // (one that runs as administrator): taken. Any other failure means Windows could not
            // make the mutex at all, and running is better than refusing to start.
            return (error != ERROR_ACCESS_DENIED).then_some(super::Held(0));
        }
        (error != ERROR_ALREADY_EXISTS).then_some(super::Held(handle as isize))
    }

    /// A plain Windows message box, for the two things the app has to say before it has a window.
    pub fn say(text: &str) {
        let (text, title) = (wide(text), wide("VanityVault"));
        // SAFETY: both strings are NUL-terminated UTF-16 and outlive the call.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION) };
    }

    /// Hands a web address to Windows, which opens it in the default browser.
    pub fn open_in_browser(url: &str) -> Result<(), String> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let (verb, file) = (wide("open"), wide(url));
        // SAFETY: both strings are NUL-terminated UTF-16 and outlive the call; the rest are null.
        let done = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) };
        // Windows says it worked with a number above 32.
        if done as isize > 32 {
            Ok(())
        } else {
            Err("Windows could not open the browser.".into())
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn harden() -> bool {
        true
    }

    pub fn claim() -> Option<super::Held> {
        Some(super::Held(0))
    }

    pub fn say(_text: &str) {}

    pub fn open_in_browser(_url: &str) -> Result<(), String> {
        Err("Only on Windows.".into())
    }
}

pub use imp::{claim, harden, open_in_browser, say};

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn a_second_claim_is_refused_while_the_first_is_held() {
        // Another running copy of the app (or of these tests) may already hold the name.
        let Some(first) = super::claim() else { return };
        assert!(super::claim().is_none());
        drop(first);
    }
}
