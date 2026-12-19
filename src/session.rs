
use std::time::{Duration, Instant};

use crate::vault::Vault;

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub struct Session {
    vault: Option<Vault>,
    idle_timeout: Duration,
    last_used: Instant,
}

impl Session {
    pub fn new(vault: Vault, idle_timeout: Duration) -> Session {
        Session { vault: Some(vault), idle_timeout, last_used: Instant::now() }
    }

    pub fn vault(&mut self) -> Option<&mut Vault> {
        if self.idle_time_left().is_zero() {
            self.lock();
        }
        if self.vault.is_some() {
            self.last_used = Instant::now();
        }
        self.vault.as_mut()
    }

    pub fn peek(&mut self) -> Option<&mut Vault> {
        self.check_idle();
        self.vault.as_mut()
    }

    pub fn touch(&mut self) {
        if !self.check_idle() {
            self.last_used = Instant::now();
        }
    }

    pub fn check_idle(&mut self) -> bool {
        if self.vault.is_some() && self.idle_time_left().is_zero() {
            self.lock();
        }
        self.is_locked()
    }

    pub fn idle_time_left(&self) -> Duration {
        self.idle_timeout.saturating_sub(self.last_used.elapsed())
    }

    pub fn lock(&mut self) {
        if let Some(vault) = self.vault.take() {
            vault.lock();
        }
    }

    pub fn is_locked(&self) -> bool {
        self.vault.is_none()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.lock();
    }
}
