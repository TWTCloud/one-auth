//! When to fetch again from a provider: often enough to follow it, never so often that tokens
//! naming unknown keys, or a provider that fails, make the application hammer it.

use chrono::{DateTime, TimeDelta, Utc};

use crate::error::{Error, Step};

/// Least time between two fetches of the same document, and before a failed one is tried again.
pub(crate) const RETRY_INTERVAL: TimeDelta = TimeDelta::seconds(60);

/// The fetches of one document. Each method is called under the lock that guards the document,
/// so that concurrent requests agree on who fetches.
#[derive(Default)]
pub(crate) struct Attempts {
    last: Option<DateTime<Utc>>,
    last_failure: Option<DateTime<Utc>>,
}

impl Attempts {
    /// Starts replacing a document still in hand, unless a fetch started less than a minute ago.
    pub(crate) fn start_refresh(&mut self, now: DateTime<Utc>) -> bool {
        if recent(self.last, now) {
            return false;
        }
        self.last = Some(now);
        true
    }

    /// Starts fetching a document not had yet, unless the last try failed less than a minute ago.
    /// Concurrent first fetches all go ahead: none has anything to serve meanwhile.
    pub(crate) fn start_first(&mut self, now: DateTime<Utc>, step: Step) -> Result<(), Error> {
        if recent(self.last_failure, now) {
            return Err(Error::Unreachable {
                step,
                message: "the previous attempt failed less than a minute ago".into(),
            });
        }
        self.last = Some(now);
        Ok(())
    }

    pub(crate) fn failed(&mut self, now: DateTime<Utc>) {
        self.last_failure = Some(now);
    }

    /// Pretends every attempt happened `by` earlier.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, by: TimeDelta) {
        for time in [&mut self.last, &mut self.last_failure].into_iter().flatten() {
            *time -= by;
        }
    }
}

fn recent(time: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    time.is_some_and(|time| now - time < RETRY_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshes_at_most_once_a_minute() {
        let now = Utc::now();
        let mut attempts = Attempts::default();
        assert!(attempts.start_refresh(now));
        assert!(!attempts.start_refresh(now + TimeDelta::seconds(59)));
        assert!(attempts.start_refresh(now + TimeDelta::seconds(61)));
    }

    #[test]
    fn retries_a_first_fetch_a_minute_after_a_failure() {
        let now = Utc::now();
        let mut attempts = Attempts::default();
        assert!(attempts.start_first(now, Step::Keys).is_ok());
        assert!(attempts.start_first(now, Step::Keys).is_ok(), "no failure yet");
        attempts.failed(now);
        assert!(attempts.start_first(now + TimeDelta::seconds(30), Step::Keys).is_err());
        assert!(attempts.start_first(now + TimeDelta::seconds(61), Step::Keys).is_ok());
        assert!(!attempts.start_refresh(now + TimeDelta::seconds(62)));
    }
}
