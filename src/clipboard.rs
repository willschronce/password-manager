
use std::time::Duration;

use zeroize::Zeroizing;

pub const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(20);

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

pub fn clear_if_still(clipboard: &mut arboard::Clipboard, secret: &str) {
    if let Ok(current) = clipboard.get_text() {
        // Wrap what we read so it's wiped from memory when we're done.
        let current = Zeroizing::new(current);
        if current.as_str() == secret {
            let _ = clipboard.clear();
        }
    }
}
