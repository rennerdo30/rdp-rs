//! When and how long the capturer tries to bring a stopped stream back, and
//! how often the input sink re-reads a system setting. Pure time logic (the
//! caller passes the clock), compiled and tested on every platform.
//!
//! ScreenCaptureKit stops a stream with an error when the display sleeps,
//! is reconfigured (mode change, a display plugged in or out), or the
//! Screen Recording permission changes. Most of these pass: the capturer
//! starts a new stream, at most once per [`RESTART_BACKOFF`], and gives up
//! only when nothing worked for [`GIVE_UP_AFTER`] *while a client's session
//! is active*: a host that waits for its first client behind a sleeping or
//! locked display never gives up, and every session starts a whole new
//! window (see [`Outage::session_started`]).

use std::time::{Duration, Instant};

/// The shortest time between two restart attempts.
pub const RESTART_BACKOFF: Duration = Duration::from_secs(1);

/// How long an outage may last, during a session, before the capturer
/// reports an error (which ends the client's session; the next client starts
/// a new outage window).
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(30);

/// A restarted stream that runs this long before it stops again counts as
/// healthy: its stop starts a new outage instead of continuing the old one.
pub const HEALTHY_AFTER: Duration = Duration::from_secs(5);

/// How long the capturer keeps looking for the display after it woke it (or
/// found none listed), per start attempt.
pub const WAKE_WAIT: Duration = Duration::from_secs(3);

/// The pause between two looks for the display while waiting for it.
pub const WAKE_POLL: Duration = Duration::from_millis(250);

/// How long to pause before the next look for a display that was asked to
/// wake `waited` ago; None when [`WAKE_WAIT`] is used up. The last pause is
/// cut short so that the waiting never exceeds the limit.
pub fn wake_pause(waited: Duration) -> Option<Duration> {
    let left = WAKE_WAIT.checked_sub(waited).filter(|d| !d.is_zero())?;
    Some(left.min(WAKE_POLL))
}

/// What the capturer does next about a stopped stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Too soon after the last attempt: wait this long.
    Wait(Duration),
    /// Start a new stream now.
    Attempt,
    /// The outage lasted too long: report the error.
    GiveUp,
}

/// The state of one outage: from the first sight of a stopped stream (or
/// the start without one) until a frame arrives again.
#[derive(Debug, Default)]
pub struct Outage {
    /// When the outage began; None while the capture is healthy.
    since: Option<Instant>,
    last_attempt: Option<Instant>,
    /// When the stream of the latest successful restart began.
    running_since: Option<Instant>,
    attempts: u32,
    /// True while a client's session is active; only then does an outage
    /// run into [`GIVE_UP_AFTER`].
    session: bool,
}

impl Outage {
    /// A new state with the session flag kept: an outage begun at `since`,
    /// or none.
    fn restart(&mut self, since: Option<Instant>) {
        *self = Outage {
            since,
            session: self.session,
            ..Outage::default()
        };
    }

    /// A client's session became active. An outage that is going on (the
    /// host started, or the stream stopped, while nobody was connected)
    /// gets a whole new window and an immediate attempt for this client:
    /// the time before the session must not count against it.
    pub fn session_started(&mut self, now: Instant) {
        self.session = true;
        if self.since.is_some() {
            self.restart(Some(now));
        }
    }

    /// The session ended; an outage that goes on is no longer limited.
    pub fn session_ended(&mut self) {
        self.session = false;
    }

    /// The stream is seen stopped (call as often as you like while it
    /// stays so). A stream that ran healthy for [`HEALTHY_AFTER`] starts a
    /// new outage; one that stopped soon after a restart continues the
    /// outage it came from, so flapping cannot restart forever.
    pub fn stopped(&mut self, now: Instant) {
        let was_healthy = self
            .running_since
            .take()
            .is_some_and(|t| now.saturating_duration_since(t) >= HEALTHY_AFTER);
        if self.since.is_none() || was_healthy {
            self.restart(Some(now));
        }
    }

    /// What to do now about the stopped stream; an [`Attempt`](Step::Attempt)
    /// is counted and starts the back-off. After a
    /// [`GiveUp`](Step::GiveUp) the outage is forgotten, so that a client
    /// who connects later gets a fresh window. Without a session there is
    /// no give-up: the attempts go on at the back-off.
    pub fn step(&mut self, now: Instant) -> Step {
        let since = *self.since.get_or_insert(now);
        if self.session && now.saturating_duration_since(since) >= GIVE_UP_AFTER {
            self.restart(None);
            return Step::GiveUp;
        }
        if let Some(last) = self.last_attempt {
            let waited = now.saturating_duration_since(last);
            if waited < RESTART_BACKOFF {
                return Step::Wait(RESTART_BACKOFF - waited);
            }
        }
        self.last_attempt = Some(now);
        self.attempts = self.attempts.saturating_add(1);
        Step::Attempt
    }

    /// An attempt started a stream.
    pub fn restarted(&mut self, now: Instant) {
        self.running_since = Some(now);
    }

    /// A frame arrived. The outage is over unless the stream of the latest
    /// restart is younger than [`HEALTHY_AFTER`]: a stream that gives a
    /// frame or two after each restart and then stops again (around display
    /// sleep and wake) must keep the back-off and the limit of its outage,
    /// or it would restart at every tick forever.
    pub fn frame(&mut self, now: Instant) {
        let young = self
            .running_since
            .is_some_and(|t| now.saturating_duration_since(t) < HEALTHY_AFTER);
        if !young {
            self.restart(None);
        }
    }

    /// Attempts made in this outage, the current one included.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// True while an outage is going on.
    pub fn active(&self) -> bool {
        self.since.is_some()
    }
}

/// Lets something happen at most once per period: the first call and then
/// the first one after the period has passed.
#[derive(Debug)]
pub struct Throttle {
    every: Duration,
    last: Option<Instant>,
}

impl Throttle {
    pub fn new(every: Duration) -> Throttle {
        Throttle { every, last: None }
    }

    /// True when it is time (and starts the next period).
    pub fn due(&mut self, now: Instant) -> bool {
        let due = self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) >= self.every);
        if due {
            self.last = Some(now);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    /// An outage state of a host whose client's session is active.
    fn in_session(t0: Instant) -> Outage {
        let mut o = Outage::default();
        o.session_started(t0);
        o
    }

    #[test]
    fn the_first_attempt_is_immediate_and_the_next_waits_out_the_backoff() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        assert_eq!(o.step(t0), Step::Attempt);
        assert_eq!(o.step(at(t0, 300)), Step::Wait(Duration::from_millis(700)));
        assert_eq!(o.step(at(t0, 999)), Step::Wait(Duration::from_millis(1)));
        assert_eq!(o.step(at(t0, 1000)), Step::Attempt);
        assert_eq!(o.attempts(), 2);
    }

    #[test]
    fn an_outage_ends_with_the_error_after_the_limit_and_then_starts_afresh() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        let mut ms = 0;
        while ms <= 29_000 {
            // Seen stopped again and again; every second one attempt.
            o.stopped(at(t0, ms));
            assert!(matches!(o.step(at(t0, ms)), Step::Attempt | Step::Wait(_)));
            ms += 500;
        }
        assert_eq!(o.step(at(t0, 29_999)), Step::Wait(Duration::from_millis(1)));
        assert_eq!(o.step(at(t0, 30_000)), Step::GiveUp);
        // The next client's frame loop begins a new window.
        o.stopped(at(t0, 31_000));
        assert_eq!(o.step(at(t0, 31_000)), Step::Attempt);
        assert_eq!(o.attempts(), 1);
    }

    #[test]
    fn a_frame_ends_the_outage() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        assert_eq!(o.step(t0), Step::Attempt);
        o.restarted(t0);
        assert!(o.active());
        o.frame(at(t0, 4_999));
        assert!(o.active(), "a young stream's frame does not end it yet");
        o.frame(at(t0, 5_000));
        assert!(!o.active());
        // A later stop is a new outage with an immediate attempt.
        o.stopped(at(t0, 1_100));
        assert_eq!(o.step(at(t0, 1_100)), Step::Attempt);
        assert_eq!(o.attempts(), 1);
    }

    #[test]
    fn a_stream_that_stops_right_after_a_restart_continues_the_outage() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        // Flapping: restarted every second, stopped 100 ms later, never a
        // frame. The limit counts from the first stop.
        let mut ms = 0;
        let mut gave_up = None;
        while ms <= 40_000 {
            o.stopped(at(t0, ms));
            match o.step(at(t0, ms)) {
                Step::Attempt => o.restarted(at(t0, ms)),
                Step::GiveUp => {
                    gave_up = Some(ms);
                    break;
                }
                Step::Wait(_) => {}
            }
            ms += 100;
        }
        assert_eq!(gave_up, Some(30_000));
    }

    #[test]
    fn a_stream_that_gives_a_frame_after_each_restart_and_stops_still_gives_up() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        // Every tick (50 ms): seen stopped, maybe an attempt; each restarted
        // stream sends one frame 10 ms later and then stops.
        let (mut ms, mut attempts, mut gave_up) = (0, 0, None);
        while ms <= 40_000 {
            o.stopped(at(t0, ms));
            match o.step(at(t0, ms)) {
                Step::Attempt => {
                    attempts += 1;
                    o.restarted(at(t0, ms));
                    o.frame(at(t0, ms + 10));
                }
                Step::GiveUp => {
                    gave_up = Some(ms);
                    break;
                }
                Step::Wait(_) => {}
            }
            ms += 50;
        }
        assert_eq!(gave_up, Some(30_000));
        assert_eq!(attempts, 30, "one attempt per second, not one per tick");
    }

    #[test]
    fn a_stream_that_ran_a_while_before_stopping_is_a_new_outage() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        assert_eq!(o.step(at(t0, 29_000)), Step::Attempt);
        o.restarted(at(t0, 29_000));
        // Quiet screen: no frame for a while, but the stream lived 20 s.
        o.stopped(at(t0, 49_000));
        assert_eq!(
            o.step(at(t0, 49_000)),
            Step::Attempt,
            "not over the limit of the old outage"
        );
        assert_eq!(o.attempts(), 1);
    }

    #[test]
    fn a_host_without_a_client_never_gives_up() {
        let t0 = Instant::now();
        let mut o = Outage::default();
        // The host started behind a sleeping display and waits for a client:
        // an hour of attempts, one per back-off, and never the error.
        let (mut ms, mut attempts) = (0, 0);
        while ms <= 3_600_000 {
            o.stopped(at(t0, ms));
            match o.step(at(t0, ms)) {
                Step::Attempt => attempts += 1,
                Step::Wait(_) => {}
                Step::GiveUp => panic!("gave up at {ms} ms with no client"),
            }
            ms += 500;
        }
        assert_eq!(attempts, 3_601);
    }

    #[test]
    fn a_session_gets_a_whole_window_whatever_the_idle_outage_lasted() {
        let t0 = Instant::now();
        let mut o = Outage::default();
        o.stopped(t0);
        assert_eq!(o.step(t0), Step::Attempt);
        // Ten minutes later a client connects; just attempted a moment ago.
        let t1 = at(t0, 600_000);
        assert_eq!(o.step(at(t0, 599_500)), Step::Attempt);
        o.session_started(t1);
        o.stopped(t1);
        assert_eq!(o.step(t1), Step::Attempt, "no back-off left over");
        assert_eq!(o.attempts(), 1, "the count starts again too");
        assert_eq!(
            o.step(at(t1, 29_999)),
            Step::Attempt,
            "still inside the window"
        );
        assert_eq!(o.step(at(t1, 30_000)), Step::GiveUp);
    }

    #[test]
    fn a_session_that_ends_in_an_outage_is_no_longer_limited() {
        let t0 = Instant::now();
        let mut o = in_session(t0);
        o.stopped(t0);
        assert_eq!(o.step(t0), Step::Attempt);
        o.session_ended();
        assert!(matches!(o.step(at(t0, 31_000)), Step::Attempt));
        // The next client starts afresh, and the limit applies to it again.
        o.session_started(at(t0, 40_000));
        o.stopped(at(t0, 40_000));
        assert_eq!(o.step(at(t0, 40_000)), Step::Attempt);
        assert_eq!(o.step(at(t0, 70_000)), Step::GiveUp);
    }

    #[test]
    fn a_session_start_does_not_invent_an_outage() {
        let t0 = Instant::now();
        let mut o = Outage::default();
        o.session_started(t0);
        assert!(!o.active());
    }

    #[test]
    fn the_wait_for_a_woken_display_is_bounded_and_in_short_steps() {
        let mut waited = Duration::ZERO;
        let mut looks = 0;
        while let Some(pause) = wake_pause(waited) {
            assert!(pause <= WAKE_POLL && !pause.is_zero());
            waited += pause;
            looks += 1;
        }
        assert_eq!(
            waited, WAKE_WAIT,
            "the pauses add up to the limit, not past it"
        );
        assert_eq!(looks, 12);
        assert_eq!(wake_pause(WAKE_WAIT), None);
        assert_eq!(wake_pause(WAKE_WAIT + Duration::from_secs(1)), None);
        assert_eq!(
            wake_pause(WAKE_WAIT - Duration::from_millis(100)),
            Some(Duration::from_millis(100))
        );
    }

    #[test]
    fn the_throttle_lets_one_through_per_period() {
        let t0 = Instant::now();
        let mut t = Throttle::new(Duration::from_secs(5));
        assert!(t.due(t0), "the first call is due");
        assert!(!t.due(at(t0, 4_999)));
        assert!(t.due(at(t0, 5_000)));
        assert!(
            !t.due(at(t0, 9_999)),
            "the period restarts at the last call"
        );
        assert!(t.due(at(t0, 10_000)));
    }
}
