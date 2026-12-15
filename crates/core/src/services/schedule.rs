//! Blocked-service schedule validation and local-time evaluation.

use chrono::{DateTime, Datelike, Local, Timelike};
use ferrous_api::ServiceSchedule;

use crate::error::{Error, Result};

/// The canonical always-on schedule (every day, 00:00..24:00).
pub const ALWAYS_ON: ServiceSchedule = ServiceSchedule {
    days_mask: 127,
    start_minute: 0,
    end_minute: 1440,
};

/// Validates a schedule supplied by an API caller.
pub fn validate_schedule(schedule: &ServiceSchedule) -> Result<()> {
    if schedule.days_mask == 0 || schedule.days_mask > 127 {
        return Err(Error::Config(
            "daysMask must be 1..=127 (bit 0 = Monday .. bit 6 = Sunday)".into(),
        ));
    }
    if schedule.start_minute > 1439 {
        return Err(Error::Config("startMinute must be 0..=1439".into()));
    }
    if schedule.end_minute == 0 || schedule.end_minute > 1440 {
        return Err(Error::Config("endMinute must be 1..=1440".into()));
    }
    if schedule.start_minute == schedule.end_minute {
        return Err(Error::Config(
            "startMinute and endMinute must differ".into(),
        ));
    }
    Ok(())
}

/// Collapses an always-on schedule to `None`, the API's 24/7 representation.
pub fn normalize(schedule: Option<ServiceSchedule>) -> Option<ServiceSchedule> {
    schedule.filter(|candidate| *candidate != ALWAYS_ON)
}

/// Whether `schedule` is active at local time `now`.
///
/// `start < end` is a same-day window `[start, end)` on enabled weekdays.
/// `start > end` wraps past midnight: a window that starts on an enabled
/// weekday runs until `end` on the following day.
pub fn schedule_active(schedule: &ServiceSchedule, now: &DateTime<Local>) -> bool {
    let today = 1u8 << now.weekday().num_days_from_monday();
    let previous = 1u8 << ((now.weekday().num_days_from_monday() + 6) % 7);
    let minute = (now.hour() * 60 + now.minute()) as u16;

    if schedule.start_minute < schedule.end_minute {
        schedule.days_mask & today != 0
            && minute >= schedule.start_minute
            && minute < schedule.end_minute
    } else if minute >= schedule.start_minute {
        schedule.days_mask & today != 0
    } else if minute < schedule.end_minute {
        schedule.days_mask & previous != 0
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> DateTime<Local> {
        Local
            .with_ymd_and_hms(year, month, day, hour, minute, 0)
            .single()
            .expect("unambiguous local time")
    }

    fn schedule(days_mask: u8, start_minute: u16, end_minute: u16) -> ServiceSchedule {
        ServiceSchedule {
            days_mask,
            start_minute,
            end_minute,
        }
    }

    #[test]
    fn validate_accepts_boundaries_and_rejects_bad_values() {
        for valid in [
            schedule(1, 0, 1),
            schedule(127, 0, 1440),
            schedule(127, 1439, 1440),
            schedule(42, 1320, 120),
        ] {
            assert!(validate_schedule(&valid).is_ok(), "{valid:?}");
        }
        for invalid in [
            schedule(0, 0, 60),
            schedule(128, 0, 60),
            schedule(127, 1440, 60),
            schedule(127, 60, 0),
            schedule(127, 60, 1441),
            schedule(127, 60, 60),
        ] {
            assert!(validate_schedule(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn normalize_collapses_the_always_on_window() {
        assert_eq!(normalize(None), None);
        assert_eq!(normalize(Some(ALWAYS_ON)), None);
        let window = schedule(127, 1320, 120);
        assert_eq!(normalize(Some(window)), Some(window));
    }

    #[test]
    fn always_on_is_active_at_any_time() {
        assert!(schedule_active(&ALWAYS_ON, &at(2024, 1, 1, 0, 0)));
        assert!(schedule_active(&ALWAYS_ON, &at(2024, 1, 7, 23, 59)));
    }

    #[test]
    fn same_day_window_is_start_inclusive_end_exclusive() {
        // Monday 2024-01-01: 09:00..17:00.
        let window = schedule(1, 540, 1020);
        assert!(!schedule_active(&window, &at(2024, 1, 1, 8, 59)));
        assert!(schedule_active(&window, &at(2024, 1, 1, 9, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 1, 16, 59)));
        assert!(!schedule_active(&window, &at(2024, 1, 1, 17, 0)));
    }

    #[test]
    fn same_day_window_respects_weekday_mask() {
        // Monday only; Tuesday 2024-01-02 is not enabled.
        let window = schedule(1, 540, 1020);
        assert!(!schedule_active(&window, &at(2024, 1, 2, 12, 0)));
        // Sunday bit is bit 6; 2024-01-07 is a Sunday.
        assert!(schedule_active(
            &schedule(64, 540, 1020),
            &at(2024, 1, 7, 12, 0)
        ));
        assert!(!schedule_active(
            &schedule(64, 540, 1020),
            &at(2024, 1, 6, 12, 0)
        ));
    }

    #[test]
    fn midnight_wrap_runs_into_the_next_day() {
        // Monday 22:00..02:00 covers Monday 22:00 through Tuesday 02:00.
        let window = schedule(1, 1320, 120);
        assert!(!schedule_active(&window, &at(2024, 1, 1, 21, 59)));
        assert!(schedule_active(&window, &at(2024, 1, 1, 22, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 1, 23, 59)));
        assert!(schedule_active(&window, &at(2024, 1, 2, 0, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 2, 1, 59)));
        assert!(!schedule_active(&window, &at(2024, 1, 2, 2, 0)));
        // Tuesday 22:00 is not a Monday-started window.
        assert!(!schedule_active(&window, &at(2024, 1, 2, 22, 0)));
    }

    #[test]
    fn midnight_wrap_checks_the_previous_day_before_end() {
        // Tuesday only, 22:00..02:00: Tuesday 01:00 belongs to Monday, so it
        // is allowed, while Wednesday 01:00 belongs to Tuesday and is blocked.
        let window = schedule(2, 1320, 120);
        assert!(!schedule_active(&window, &at(2024, 1, 2, 1, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 2, 23, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 3, 1, 0)));
        assert!(!schedule_active(&window, &at(2024, 1, 3, 23, 0)));
        assert!(!schedule_active(&window, &at(2024, 1, 4, 1, 0)));
    }

    #[test]
    fn sunday_window_wraps_into_monday() {
        // Sunday bit 64, 22:00..02:00: Sunday 2024-01-07 runs into Monday.
        let window = schedule(64, 1320, 120);
        assert!(schedule_active(&window, &at(2024, 1, 7, 23, 0)));
        assert!(schedule_active(&window, &at(2024, 1, 8, 0, 30)));
        assert!(!schedule_active(&window, &at(2024, 1, 8, 22, 0)));
    }
}
