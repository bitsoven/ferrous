//! Pause evaluation with optional expiry timestamps. Expiry is checked against
//! the current time on every query, so a timed pause lifts without a timer or
//! restart.

use std::net::IpAddr;

use super::{Guardian, unix_now};

/// A pause is active while its flag is set and its timer is absent or future.
pub(crate) fn pause_active(paused: bool, until: Option<i64>, now: i64) -> bool {
    paused && until.is_none_or(|until| until > now)
}

/// Effective pause state for API views: expired timed pauses report inactive
/// with no expiry.
pub(crate) fn effective_pause(paused: bool, until: Option<i64>, now: i64) -> (bool, Option<i64>) {
    if pause_active(paused, until, now) {
        (true, until)
    } else {
        (false, None)
    }
}

impl Guardian {
    /// "Block everything": household pause trumps per-client pause, and both
    /// run before list evaluation (even allowlisted domains are cut).
    pub(crate) fn pause_reason(&self, ip: IpAddr) -> Option<&'static str> {
        self.pause_reason_at(ip, unix_now())
    }

    /// Same as `pause_reason` with an explicit clock, for deterministic tests.
    pub(crate) fn pause_reason_at(&self, ip: IpAddr, now: i64) -> Option<&'static str> {
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pause_active(state.household_paused, state.household_paused_until, now) {
            return Some("household_paused");
        }
        state
            .clients
            .get(&ip)
            .filter(|client| pause_active(client.paused, client.paused_until, now))
            .map(|_| "paused")
    }
}
