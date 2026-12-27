use std::fmt;
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

pub const CLIPBOARD_CLEAR_AFTER: Duration = Duration::from_secs(20);
// About as long as a code stays valid.
pub const CODE_CLEAR_AFTER: Duration = Duration::from_secs(30);
// Longer, because it is pasted into the extension's settings a few clicks away.
pub const TOKEN_CLEAR_AFTER: Duration = Duration::from_secs(60);

// Another program can hold the clipboard for a moment, so clearing is tried for
// about five seconds.
const CLEAR_TRIES: u32 = 20;
const CLEAR_PAUSE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClearFailed;

impl fmt::Display for ClearFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Couldn't clear the clipboard because another program is using it. \
             Copy something else to replace what was copied."
        )
    }
}

impl std::error::Error for ClearFailed {}

// Something secret on the clipboard. Dropping it clears the clipboard too, but
// then nobody hears whether that worked.
pub struct CopiedSecret {
    clipboard: arboard::Clipboard,
    secret: Zeroizing<String>,
    clear_at: Instant,
    settled: bool,
}

impl CopiedSecret {
    pub fn copy(secret: &str, clear_after: Duration) -> Result<CopiedSecret, arboard::Error> {
        let clipboard = copy_secret(secret)?;
        Ok(CopiedSecret {
            clipboard,
            secret: Zeroizing::new(secret.to_string()),
            clear_at: Instant::now() + clear_after,
            settled: false,
        })
    }

    pub fn time_left(&self) -> Duration {
        self.clear_at.saturating_duration_since(Instant::now())
    }

    // Can take a few seconds, so not for a window's own thread.
    pub fn clear(mut self) -> Result<(), ClearFailed> {
        self.settled = true;
        if try_clear(&mut self.clipboard, &self.secret) {
            return Ok(());
        }
        retry_clear(&self.secret, CLEAR_TRIES, CLEAR_PAUSE, || arboard::Clipboard::new().ok())
    }

    // For a window: tries once now and leaves any retries to another thread.
    pub fn clear_in_background(mut self) -> Clearing {
        self.settled = true;
        self.start_clearing()
    }

    // Something else was copied over it, so there is nothing left to clear. Looking
    // would clear the same password if that is what was copied.
    pub fn replaced(mut self) {
        self.settled = true;
    }

    fn start_clearing(&mut self) -> Clearing {
        let (sender, result) = mpsc::channel();
        if try_clear(&mut self.clipboard, &self.secret) {
            let _ = sender.send(Ok(()));
        } else {
            let secret = self.secret.clone();
            thread::spawn(move || {
                let open = || arboard::Clipboard::new().ok();
                let _ = sender.send(retry_clear(&secret, CLEAR_TRIES, CLEAR_PAUSE, open));
            });
        }
        Clearing { result }
    }
}

impl Drop for CopiedSecret {
    fn drop(&mut self) {
        if !self.settled {
            self.start_clearing();
        }
    }
}

pub struct Clearing {
    result: mpsc::Receiver<Result<(), ClearFailed>>,
}

impl Clearing {
    // `None` while it is still trying.
    pub fn finished(&self) -> Option<Result<(), ClearFailed>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(ClearFailed)),
        }
    }
}

fn copy_secret(text: &str) -> Result<arboard::Clipboard, arboard::Error> {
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

trait Board {
    // `Ok(None)` when the clipboard holds no text.
    fn read(&mut self) -> Result<Option<Zeroizing<String>>, ()>;
    fn wipe(&mut self) -> Result<(), ()>;
}

impl Board for arboard::Clipboard {
    fn read(&mut self) -> Result<Option<Zeroizing<String>>, ()> {
        match self.get_text() {
            Ok(text) => Ok(Some(Zeroizing::new(text))),
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(_) => Err(()),
        }
    }

    fn wipe(&mut self) -> Result<(), ()> {
        self.clear().map_err(|_| ())
    }
}

// True once the secret is known to be off the clipboard.
fn try_clear(board: &mut impl Board, secret: &str) -> bool {
    match board.read() {
        Ok(Some(text)) if text.as_str() == secret => board.wipe().is_ok(),
        Ok(_) => true,
        Err(()) => false,
    }
}

fn retry_clear<B: Board>(
    secret: &str,
    tries: u32,
    pause: Duration,
    mut open: impl FnMut() -> Option<B>,
) -> Result<(), ClearFailed> {
    for _ in 0..tries {
        thread::sleep(pause);
        if open().is_some_and(|mut board| try_clear(&mut board, secret)) {
            return Ok(());
        }
    }
    Err(ClearFailed)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    // A clipboard that another program keeps busy for the first few calls.
    struct FakeBoard<'a> {
        text: &'a RefCell<Option<String>>,
        busy: &'a RefCell<u32>,
    }

    impl FakeBoard<'_> {
        fn call(&self) -> Result<(), ()> {
            let mut busy = self.busy.borrow_mut();
            if *busy == 0 {
                return Ok(());
            }
            *busy -= 1;
            Err(())
        }
    }

    impl Board for FakeBoard<'_> {
        fn read(&mut self) -> Result<Option<Zeroizing<String>>, ()> {
            self.call()?;
            Ok(self.text.borrow().clone().map(Zeroizing::new))
        }

        fn wipe(&mut self) -> Result<(), ()> {
            self.call()?;
            *self.text.borrow_mut() = None;
            Ok(())
        }
    }

    // What clearing "hunter2" reports, and what is on the clipboard afterwards.
    fn clear(text: Option<&str>, busy: u32) -> (Result<(), ClearFailed>, Option<String>) {
        let text = RefCell::new(text.map(str::to_string));
        let busy = RefCell::new(busy);
        let open = || Some(FakeBoard { text: &text, busy: &busy });
        let result = retry_clear("hunter2", 5, Duration::ZERO, open);
        (result, text.into_inner())
    }

    #[test]
    fn a_busy_clipboard_is_tried_again() {
        assert_eq!(clear(Some("hunter2"), 3), (Ok(()), None));
    }

    #[test]
    fn a_clipboard_that_stays_busy_is_reported() {
        assert_eq!(clear(Some("hunter2"), 100), (Err(ClearFailed), Some("hunter2".into())));
    }

    #[test]
    fn a_clipboard_that_never_opens_is_reported() {
        let never = || None::<FakeBoard>;
        assert_eq!(retry_clear("hunter2", 5, Duration::ZERO, never), Err(ClearFailed));
    }

    #[test]
    fn something_copied_since_is_left_alone() {
        assert_eq!(clear(Some("a shopping list"), 0), (Ok(()), Some("a shopping list".into())));
        assert_eq!(clear(None, 0), (Ok(()), None));
    }

    #[test]
    fn a_wipe_that_fails_does_not_count_as_cleared() {
        struct WontWipe;
        impl Board for WontWipe {
            fn read(&mut self) -> Result<Option<Zeroizing<String>>, ()> {
                Ok(Some(Zeroizing::new("hunter2".into())))
            }
            fn wipe(&mut self) -> Result<(), ()> {
                Err(())
            }
        }
        assert!(!try_clear(&mut WontWipe, "hunter2"));
    }
}
