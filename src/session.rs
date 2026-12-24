use std::time::{Duration, Instant, SystemTime};

use crate::vault::Vault;

pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub struct Session {
    vault: Option<Vault>,
    idle_timeout: Duration,
    last_used: Instant,
    last_used_wall: SystemTime,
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
        Session {
            vault: Some(vault),
            idle_timeout,
            last_used: Instant::now(),
            last_used_wall: SystemTime::now(),
        }
    }

    fn mark_used(&mut self) {
        self.last_used = Instant::now();
        self.last_used_wall = SystemTime::now();
    }

    pub fn vault(&mut self) -> Option<&mut Vault> {
        if self.idle_time_left().is_zero() {
            self.lock();
        }
        if self.vault.is_some() {
            self.mark_used();
        }
        self.vault.as_mut()
    }

    pub fn peek(&mut self) -> Option<&mut Vault> {
        self.check_idle();
        self.vault.as_mut()
    }

    pub fn touch(&mut self) {
        if !self.check_idle() {
            self.mark_used();
        }
    }

    pub fn check_idle(&mut self) -> bool {
        if self.vault.is_some() && self.idle_time_left().is_zero() {
            self.lock();
        }
        self.is_locked()
    }

    pub fn idle_time_left(&self) -> Duration {
        let idle = idle_for(self.last_used.elapsed(), self.last_used_wall, SystemTime::now());
        self.idle_timeout.saturating_sub(idle)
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

    #[test]
    fn waking_after_the_timeout_locks() {
        // Asleep for six minutes: the wall clock moved, `Instant` did not.
        let mut left_alone = session();
        left_alone.last_used_wall -= 6 * MINUTE;
        assert!(left_alone.check_idle());

        let mut used = session();
        used.last_used_wall -= 6 * MINUTE;
        used.touch();
        assert!(used.vault().is_none(), "activity after waking must not revive it");
    }

    #[test]
    fn waking_before_the_timeout_counts_the_time_asleep() {
        let mut session = session();
        session.last_used_wall -= 3 * MINUTE;
        assert!(session.idle_time_left() <= 2 * MINUTE);
        assert!(!session.check_idle());
    }

    #[test]
    fn a_clock_moved_back_locks() {
        let mut session = session();
        session.last_used_wall += MINUTE;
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
