use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use crate::vault::Vault;

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub struct Session {
    vault: Option<Vault>,
    idle: IdleTimer,
}

// The time a session has left. A copy counts the same time, so the browser
// connector can tell that it's over before the app gets around to locking.
#[derive(Clone)]
pub struct IdleTimer {
    timeout: Duration,
    last_used: Arc<Mutex<(Instant, SystemTime)>>,
}

impl IdleTimer {
    pub fn new(timeout: Duration) -> IdleTimer {
        let now = (Instant::now(), SystemTime::now());
        IdleTimer { timeout, last_used: Arc::new(Mutex::new(now)) }
    }

    fn restart(&self) {
        *self.last_used.lock().unwrap_or_else(PoisonError::into_inner) =
            (Instant::now(), SystemTime::now());
    }

    pub fn time_left(&self) -> Duration {
        let (ticked, by_wall) = *self.last_used.lock().unwrap_or_else(PoisonError::into_inner);
        let idle = idle_for(ticked.elapsed(), by_wall, SystemTime::now());
        self.timeout.saturating_sub(idle)
    }
}

// How far the computer's clock may step back before it counts as expired. Time
// servers make small corrections all the time.
const CLOCK_STEP_ALLOWED: Duration = Duration::from_secs(2);

// `Instant` stops during sleep on some systems, so the wall clock is compared
// too and the longer time counts.
fn idle_for(ticked: Duration, last_used: SystemTime, now: SystemTime) -> Duration {
    match now.duration_since(last_used) {
        Ok(by_wall) => ticked.max(by_wall),
        Err(back) if back.duration() <= CLOCK_STEP_ALLOWED => ticked,
        Err(_) => Duration::MAX,
    }
}

impl Session {
    pub fn new(vault: Vault, idle_timeout: Duration) -> Session {
        Session { vault: Some(vault), idle: IdleTimer::new(idle_timeout) }
    }

    pub fn idle_timer(&self) -> IdleTimer {
        self.idle.clone()
    }

    pub fn vault(&mut self) -> Option<&mut Vault> {
        if self.idle_time_left().is_zero() {
            self.lock();
        }
        if self.vault.is_some() {
            self.idle.restart();
        }
        self.vault.as_mut()
    }

    pub fn peek(&mut self) -> Option<&mut Vault> {
        self.check_idle();
        self.vault.as_mut()
    }

    pub fn touch(&mut self) {
        if !self.check_idle() {
            self.idle.restart();
        }
    }

    pub fn check_idle(&mut self) -> bool {
        if self.vault.is_some() && self.idle_time_left().is_zero() {
            self.lock();
        }
        self.is_locked()
    }

    pub fn idle_time_left(&self) -> Duration {
        self.idle.time_left()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::KdfParams;

    const MINUTE: Duration = Duration::from_secs(60);

    fn session() -> Session {
        let vault = Vault::create("master", KdfParams::fast_for_tests()).unwrap();
        Session::new(vault, 5 * MINUTE)
    }

    fn asleep(session: &Session, time: Duration) {
        session.idle.last_used.lock().unwrap().1 -= time;
    }

    #[test]
    fn waking_after_the_timeout_locks() {
        // Asleep for six minutes: the wall clock moved, `Instant` did not.
        let mut left_alone = session();
        asleep(&left_alone, 6 * MINUTE);
        assert!(left_alone.check_idle());

        let mut used = session();
        asleep(&used, 6 * MINUTE);
        used.touch();
        assert!(used.vault().is_none(), "activity after waking must not revive it");
    }

    #[test]
    fn waking_before_the_timeout_counts_the_time_asleep() {
        let mut session = session();
        asleep(&session, 3 * MINUTE);
        assert!(session.idle_time_left() <= 2 * MINUTE);
        assert!(!session.check_idle());
    }

    #[test]
    fn a_clock_moved_back_locks() {
        let mut session = session();
        session.idle.last_used.lock().unwrap().1 += MINUTE;
        assert!(session.peek().is_none());
    }

    #[test]
    fn a_small_clock_correction_does_not_lock() {
        let now = SystemTime::now();
        let corrected = now - Duration::from_millis(500);
        assert_eq!(idle_for(MINUTE, now, corrected), MINUTE);
        assert_eq!(idle_for(MINUTE, now, now - 3 * CLOCK_STEP_ALLOWED), Duration::MAX);
    }
}
