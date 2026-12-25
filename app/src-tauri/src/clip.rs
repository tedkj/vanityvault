//! Copies a secret (a private key or a recovery key) to the clipboard privately: marked so Windows
//! keeps it out of clipboard history (Win+V) and the cloud clipboard, and cleared again after
//! `CLEAR_AFTER`, unless something else has been copied since.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

#[tauri::command]
pub fn copy_private(text: String) -> Result<(), String> {
    copy(&Zeroizing::new(text))
}

/// The mark of the last secret copied and not yet cleared, or 0.
static LAST: AtomicU64 = AtomicU64::new(0);

pub fn copy(text: &str) -> Result<(), String> {
    // A random mark goes on the clipboard next to the secret. As long as it is there, so is the
    // secret. (Windows' own change counter can't say that: it goes up again after the copy is
    // done, and whenever a program asks for the text in another form.)
    let mark = OsRng.next_u64() | 1;
    imp::set(text, mark)?;
    LAST.store(mark, Ordering::SeqCst);
    std::thread::spawn(move || {
        std::thread::sleep(CLEAR_AFTER);
        // Another program can hold the clipboard for a while: a secret is worth a minute of tries.
        for _ in 0..60 {
            if imp::clear_if_ours(mark) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let _ = LAST.compare_exchange(mark, 0, Ordering::SeqCst, Ordering::SeqCst);
    });
    Ok(())
}

/// The app is closing: a secret copied in the last half minute is cleared now, since nothing
/// will be left running to clear it later.
pub fn clear_now() {
    let mark = LAST.swap(0, Ordering::SeqCst);
    if mark != 0 {
        let _ = (0..5).any(|_| imp::clear_if_ours(mark));
    }
}

#[cfg(windows)]
mod imp {
    use std::ptr::null_mut;
    use std::time::Duration;

    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE};
    use zeroize::Zeroizing;

    const CF_UNICODETEXT: u32 = 13;
    const MARK: &str = "VanityVaultSecretMark";

    /// Another program may hold the clipboard for a moment: a few tries.
    fn open() -> bool {
        for _ in 0..10 {
            if unsafe { OpenClipboard(null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    fn format(name: &str) -> u32 {
        let w: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        unsafe { RegisterClipboardFormatW(w.as_ptr()) }
    }

    /// Puts `bytes` on the open clipboard as `format`. The clipboard owns the memory afterwards.
    unsafe fn put(format: u32, bytes: &[u8]) -> bool {
        if format == 0 {
            return false;
        }
        let h = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if h.is_null() {
            return false;
        }
        let p = GlobalLock(h) as *mut u8;
        if p.is_null() {
            GlobalFree(h);
            return false;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(h);
        if SetClipboardData(format, h).is_null() {
            GlobalFree(h);
            return false;
        }
        true
    }

    /// Puts the text on the clipboard, with `mark` beside it to know it by later.
    pub fn set(text: &str, mark: u64) -> Result<(), String> {
        if !open() {
            return Err("The clipboard is busy. Try again.".into());
        }
        let wide: Zeroizing<Vec<u8>> = Zeroizing::new(text.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes).collect());
        let no = 0u32.to_le_bytes();
        // Windows' documented markers: clipboard monitors skip it, history and cloud sync leave it
        // out. The secret goes on last, so it is never there without its mark.
        unsafe {
            let ok = EmptyClipboard() != 0
                && put(format(MARK), &mark.to_le_bytes())
                && put(format("ExcludeClipboardContentFromMonitorProcessing"), &no)
                && put(format("CanIncludeInClipboardHistory"), &no)
                && put(format("CanUploadToCloudClipboard"), &no)
                && put(CF_UNICODETEXT, &wide);
            if !ok {
                EmptyClipboard();
            }
            CloseClipboard();
            ok.then_some(()).ok_or_else(|| "Could not copy to the clipboard.".into())
        }
    }

    /// Empties the clipboard if it still holds the copy with this mark, and leaves anything
    /// copied since alone. False when the clipboard was busy, so nobody knows.
    pub fn clear_if_ours(mark: u64) -> bool {
        if !open() {
            return false;
        }
        unsafe {
            if held() == Some(mark) {
                EmptyClipboard();
            }
            CloseClipboard();
        }
        true
    }

    /// The mark on the open clipboard, if any.
    unsafe fn held() -> Option<u64> {
        let h = GetClipboardData(format(MARK));
        if h.is_null() || GlobalSize(h) < 8 {
            return None;
        }
        let p = GlobalLock(h) as *const u8;
        if p.is_null() {
            return None;
        }
        let mark = u64::from_le_bytes(std::ptr::read_unaligned(p as *const [u8; 8]));
        GlobalUnlock(h);
        Some(mark)
    }

    #[cfg(test)]
    pub fn has_text() -> bool {
        unsafe { windows_sys::Win32::System::DataExchange::IsClipboardFormatAvailable(CF_UNICODETEXT) != 0 }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn set(_: &str, _: u64) -> Result<(), String> {
        Err("Copying secrets is only supported on Windows.".into())
    }
    pub fn clear_if_ours(_: u64) -> bool {
        true
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use windows_sys::Win32::System::StationsAndDesktops::{CreateWindowStationW, SetProcessWindowStation};

    /// The user's own clipboard is never touched: a window station has a clipboard of its own, and
    /// the test moves this process to a new one first.
    #[test]
    fn a_copied_secret_goes_away_again_and_a_later_copy_stays() {
        unsafe {
            const GENERIC_ALL: u32 = 0x1000_0000;
            let station = CreateWindowStationW(std::ptr::null(), 0, GENERIC_ALL, std::ptr::null());
            assert!(!station.is_null() && SetProcessWindowStation(station) != 0, "no window station of our own");
        }
        imp::set("not a real secret", 41).unwrap();
        assert!(imp::has_text());
        assert!(imp::clear_if_ours(41));
        assert!(!imp::has_text(), "the secret is still on the clipboard");

        imp::set("the first", 43).unwrap();
        imp::set("the second", 45).unwrap();
        assert!(imp::clear_if_ours(43));
        assert!(imp::has_text(), "a later copy was cleared too");
        assert!(imp::clear_if_ours(45));
        assert!(!imp::has_text());
    }
}
