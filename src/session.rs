//! Auto-lock: an unlocked vault that locks itself after a quiet period.
//!
//! While the vault is unlocked, your passwords sit in memory in readable form.
//! The shorter that window, the less chance anything (or anyone at your desk)
//! has to get at them. So a `Session` holds the unlocked vault and throws it
//! away (wiping it) once you've been idle for too long.
//!
//! The session itself doesn't run a clock in the background. Instead:
//! - every time you use the vault, the "last used" time is reset, and
//! - before handing the vault out, it checks whether too much time has passed.
//!
//! The apps add the background part. The command-line app wakes up when the
//! time runs out while it waits for you to type (see `run_open` in
//! src/main.rs). The desktop app checks about once a second, counts any mouse
//! or keyboard activity in its window as use, and locks when the time is up
//! (see src/gui.rs).

use std::time::{Duration, Instant};

use crate::vault::Vault;

/// How long the vault may sit unused before it locks: 5 minutes.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// An unlocked vault with an idle timer.
pub struct Session {
    /// `Option` means "maybe there's a vault, maybe not". `None` = locked.
    vault: Option<Vault>,
    /// How long it may stay idle.
    idle_timeout: Duration,
    /// When it was last used. `Instant` is a moment on a steady clock that
    /// can't jump around if someone changes the computer's time.
    last_used: Instant,
}

impl Session {
    /// Start a session with an already-unlocked vault.
    pub fn new(vault: Vault, idle_timeout: Duration) -> Session {
        Session { vault: Some(vault), idle_timeout, last_used: Instant::now() }
    }

    /// Get the vault so you can use it, and reset the idle timer.
    ///
    /// Returns `None` if the session is locked, including when it just now
    /// noticed that the idle time ran out (in which case it locks first).
    pub fn vault(&mut self) -> Option<&mut Vault> {
        if self.idle_time_left().is_zero() {
            self.lock();
        }
        if self.vault.is_some() {
            self.last_used = Instant::now();
        }
        self.vault.as_mut()
    }

    /// Get the vault WITHOUT counting it as use, so the idle timer keeps
    /// running. The desktop app redraws its window many times a second; if
    /// every redraw counted as use, it would never lock. Locks first if the
    /// time is already up.
    pub fn peek(&mut self) -> Option<&mut Vault> {
        self.check_idle();
        self.vault.as_mut()
    }

    /// Count this moment as use (for example, you moved the mouse or pressed
    /// a key in the app's window), which restarts the idle timer. Does
    /// nothing if the time already ran out: an expired session stays expired.
    pub fn touch(&mut self) {
        if !self.check_idle() {
            self.last_used = Instant::now();
        }
    }

    /// Lock if the idle time has run out. Returns `true` if it's locked.
    pub fn check_idle(&mut self) -> bool {
        if self.vault.is_some() && self.idle_time_left().is_zero() {
            self.lock();
        }
        self.is_locked()
    }

    /// How long until it auto-locks. Zero means the time is up.
    pub fn idle_time_left(&self) -> Duration {
        self.idle_timeout.saturating_sub(self.last_used.elapsed())
    }

    /// Lock now. Taking the vault out of the `Option` and dropping it wipes
    /// the vault key and every decrypted entry from memory.
    pub fn lock(&mut self) {
        if let Some(vault) = self.vault.take() {
            vault.lock();
        }
    }

    /// Is it locked?
    pub fn is_locked(&self) -> bool {
        self.vault.is_none()
    }
}

/// When a session is thrown away, make sure it's locked.
/// (Dropping the vault would wipe it anyway; this just makes it explicit.)
impl Drop for Session {
    fn drop(&mut self) {
        self.lock();
    }
}
