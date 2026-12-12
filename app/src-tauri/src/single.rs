//! One running copy.
//!
//! The vault lives in memory while it is open, and is written to one file. Two running copies
//! would each hold their own and overwrite each other's finds, the last save winning, with no
//! warning. So the app claims a named mutex when it starts, and a second copy that finds the
//! name taken says so and closes.
//!
//! The mutex is per Windows sign-in session, like the vault's folder is per user. The copy the
//! engine starts with `--build-second` (see `gpu.rs`) never gets here: it opens no vault.

/// Held for as long as the app runs. Windows frees the name when the process ends, however it ends.
pub struct Held(#[allow(dead_code)] isize);

#[cfg(windows)]
mod imp {
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn claim() -> Option<super::Held> {
        // The name is the app's identifier, so every build of the app shares it, as they share the vault file.
        let name = wide("io.vanityvault.app.running");
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call.
        let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        // SAFETY: reads this thread's last error, set by the call above.
        let taken = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if handle.is_null() {
            // Windows could not make the mutex at all. Running is better than refusing to start.
            return Some(super::Held(0));
        }
        (!taken).then_some(super::Held(handle as isize))
    }

    /// A plain Windows message box, for the two things the app has to say before it has a window.
    pub fn say(text: &str) {
        let (text, title) = (wide(text), wide("VanityVault"));
        // SAFETY: both strings are NUL-terminated UTF-16 and outlive the call.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONINFORMATION) };
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn claim() -> Option<super::Held> {
        Some(super::Held(0))
    }

    pub fn say(_text: &str) {}
}

pub use imp::{claim, say};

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
