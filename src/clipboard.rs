//! Copying passwords to the clipboard, and clearing them again.
//!
//! Both apps (the command-line `pm` and the desktop `pm-gui`) use this, so
//! the rules live in one place:
//! - On Windows, the password is marked so that Windows' clipboard history
//!   (Win+V) and cloud clipboard sync skip it.
//! - After a short while the clipboard is cleared, but only if it still holds
//!   our password. If you've copied something else since, we leave it alone.

use std::time::Duration;

use zeroize::Zeroizing;

/// How long a copied password stays on the clipboard: 20 seconds.
pub const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(20);

/// Put `text` on the clipboard.
///
/// Returns the clipboard handle. Keep it until you clear the clipboard: on
/// Linux, the copied text disappears as soon as the handle is dropped.
pub fn copy_secret(text: &str) -> Result<arboard::Clipboard, arboard::Error> {
    let mut clipboard = arboard::Clipboard::new()?;
    #[cfg(windows)]
    {
        // Windows-only extra: keep it out of clipboard history and sync.
        use arboard::SetExtWindows;
        clipboard.set().exclude_from_monitoring().text(text)?;
    }
    #[cfg(not(windows))]
    {
        clipboard.set_text(text)?;
    }
    Ok(clipboard)
}

/// Clear the clipboard, but only if it still holds `secret`.
pub fn clear_if_still(clipboard: &mut arboard::Clipboard, secret: &str) {
    if let Ok(current) = clipboard.get_text() {
        // Wrap what we read so it's wiped from memory when we're done.
        let current = Zeroizing::new(current);
        if current.as_str() == secret {
            let _ = clipboard.clear();
        }
    }
}
