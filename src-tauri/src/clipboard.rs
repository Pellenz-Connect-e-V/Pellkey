//! Copying with automatic clearing. This runs in the backend because a web page may only
//! touch the clipboard while its window has the focus, which is rarely so after copying.

use arboard::Clipboard;
use std::sync::Mutex;
use std::time::Duration;

/// Clipboard sequence number of PellKey's last copy that still has to be cleared.
static PENDING: Mutex<Option<u32>> = Mutex::new(None);

#[cfg(windows)]
fn sequence() -> u32 {
    #[link(name = "user32")]
    extern "system" { fn GetClipboardSequenceNumber() -> u32; }
    // SAFETY: takes no arguments and only reads a counter.
    unsafe { GetClipboardSequenceNumber() }
}
#[cfg(not(windows))]
fn sequence() -> u32 { 0 }

fn err(e: arboard::Error) -> String { format!("Zwischenablage: {e}") }

/// Copies `text`; with `secs` > 0 it is cleared again and kept out of the Windows clipboard
/// history (Win+V) and the cloud clipboard, where clearing would not reach it.
pub fn copy(text: String, secs: u64) -> Result<(), String> {
    let mut pending = PENDING.lock().unwrap();
    let mut c = Clipboard::new().map_err(err)?;
    if secs == 0 {
        *pending = None;
        return c.set_text(text).map_err(err);
    }
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        c.set().exclude_from_history().exclude_from_cloud().exclude_from_monitoring().text(text).map_err(err)?;
    }
    #[cfg(not(windows))]
    c.set_text(text).map_err(err)?;
    drop(c);
    let seq = sequence();
    *pending = Some(seq);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        clear(Some(seq));
    });
    Ok(())
}

/// Clears the clipboard, but only if PellKey's text is still in it. `only` limits it to one copy.
fn clear(only: Option<u32>) {
    let mut pending = PENDING.lock().unwrap();
    let Some(seq) = *pending else { return };
    if only.is_some_and(|o| o != seq) { return; } // a newer copy has its own timer
    *pending = None;
    if sequence() != seq { return; } // something else was copied since
    // Another program may hold the clipboard for a moment.
    for _ in 0..20 {
        if Clipboard::new().and_then(|mut c| c.clear()).is_ok() { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
    crate::log::warn("Zwischenablage ließ sich nicht leeren");
}

/// On exit, before the timer would have run.
pub fn clear_pending() { clear(None); }

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::ffi::c_void;

    #[link(name = "user32")]
    extern "system" {
        fn CreateWindowStationW(name: *const u16, flags: u32, access: u32, security: *const c_void) -> *mut c_void;
        fn SetProcessWindowStation(station: *mut c_void) -> i32;
    }

    fn content() -> Option<String> { Clipboard::new().unwrap().get_text().ok() }

    #[test]
    fn clears_only_its_own_copy() {
        // Every window station has its own clipboard, so the test leaves the user's alone.
        unsafe {
            let ws = CreateWindowStationW(std::ptr::null(), 0, 0x37F, std::ptr::null());
            assert!(!ws.is_null() && SetProcessWindowStation(ws) != 0, "no window station of its own");
        }
        copy("eins".into(), 1).unwrap();
        assert_eq!(content().as_deref(), Some("eins"));
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(content(), None, "cleared by the timer");

        copy("zwei".into(), 1).unwrap();
        Clipboard::new().unwrap().set_text("vom Nutzer").unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(content().as_deref(), Some("vom Nutzer"), "someone else's copy stays");

        copy("drei".into(), 60).unwrap();
        clear_pending();
        assert_eq!(content(), None, "cleared on exit");

        copy("vier".into(), 0).unwrap();
        clear_pending();
        assert_eq!(content().as_deref(), Some("vier"), "0 = never");
    }
}
