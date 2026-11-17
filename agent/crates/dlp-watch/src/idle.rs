//! How long the person of a session has not touched the keyboard or the mouse (DS-03: the search for data at
//! rest pauses while the person works).
//!
//! Windows tells this reliably only inside the session itself: asked from the service (session 0), Terminal
//! Services gave an idle time of most of a day for a console the person had used seconds before. So the service
//! asks a probe — this same program with `--idle-probe`, started in the session the way the capture helper is
//! (see [`crate::supervisor`]) — and the probe answers with its exit code. Only the moment of the last input is
//! read, never the input itself.

use std::io;
use std::time::Duration;

use crate::supervisor::Helper;
use crate::wts;

/// The argument of the program that makes it the probe.
pub const PROBE_ARGUMENT: &str = "--idle-probe";
/// The longest idle time the probe reports, in seconds; an exit code above it is no idle time.
pub const LONGEST_IDLE_SECONDS: i32 = 1_000_000;
/// The exit code of a probe that could not tell.
pub const UNKNOWN: i32 = 2_000_000_000;
/// A probe has one question to ask of Windows; one that takes longer than this is not waited for.
const PROBE_TIME: Duration = Duration::from_secs(5);

/// The whole seconds between the last input and now, from the tick counter of Windows (milliseconds that start
/// anew every 49.7 days), capped at the longest time reported.
fn idle_seconds(now: u32, last_input: u32) -> i32 {
    (now.wrapping_sub(last_input) / 1000).min(LONGEST_IDLE_SECONDS as u32) as i32
}

/// The idle time of the session this process runs in, in seconds; `None` when Windows does not tell.
#[cfg(windows)]
fn own_idle_seconds() -> Option<i32> {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    let mut last = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    // SAFETY: `last` is a valid place of the size it states. The counter is read after the last input: read
    // before, an input in between would look like one made 49 days ago.
    unsafe { GetLastInputInfo(&mut last).as_bool().then(|| idle_seconds(GetTickCount(), last.dwTime)) }
}

/// Sessions with a keyboard and a mouse are those of Windows; elsewhere nothing is told.
#[cfg(not(windows))]
fn own_idle_seconds() -> Option<i32> {
    None
}

/// The whole of the `--idle-probe` mode of the program: the exit code is the number of seconds since the last
/// input in the session this process runs in, at most [`LONGEST_IDLE_SECONDS`]; [`UNKNOWN`] when Windows does
/// not tell.
pub fn idle_probe() -> i32 {
    own_idle_seconds().unwrap_or(UNKNOWN)
}

/// What an exit code of the probe says: an idle time within its bounds; anything else (the code of a probe that
/// could not tell, of one that was ended, of one that never ended) says nothing.
fn answer(code: Option<i32>) -> Option<Duration> {
    code.filter(|seconds| (0..=LONGEST_IDLE_SECONDS).contains(seconds)).and_then(|seconds| u64::try_from(seconds).ok()).map(Duration::from_secs)
}

/// Waits for a probe and reads its answer. A probe that could not be started or does not end in time gives
/// none, and one that does not end is not left running.
fn ask(started: io::Result<Box<dyn Helper>>) -> Option<Duration> {
    let mut probe = started.ok()?;
    if !probe.wait(PROBE_TIME) {
        probe.kill();
        return None;
    }
    answer(probe.exit_code())
}

/// Starts the probe in a session: this same program, with the token technique of the capture helper, without
/// a window.
#[cfg(windows)]
fn start_probe(session: u32) -> io::Result<Box<dyn Helper>> {
    Ok(Box::new(crate::process::start_in_session(session, PROBE_ARGUMENT, None)?))
}

#[cfg(not(windows))]
fn start_probe(_session: u32) -> io::Result<Box<dyn Helper>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "the idle time of a session is read on Windows only"))
}

/// How long the person of a session has not touched the keyboard or the mouse. `None` when it cannot be told:
/// the probe could not be started in that session, did not answer within five seconds, or Windows did not tell
/// it. A caller that runs in that session itself is answered at once, without a probe.
pub fn user_idle(session: u32) -> Option<Duration> {
    if session == wts::current() {
        return answer(own_idle_seconds());
    }
    ask(start_probe(session))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn the_idle_time_is_counted_in_whole_seconds_across_the_wrap_of_the_tick_counter_and_capped() {
        assert_eq!(idle_seconds(10_000, 3_000), 7);
        assert_eq!(idle_seconds(10_999, 3_000), 7);
        assert_eq!(idle_seconds(3_000, 3_000), 0);
        // The counter started anew between the last input and now.
        assert_eq!(idle_seconds(500, u32::MAX - 499), 1);
        assert_eq!(idle_seconds(60_000, u32::MAX - 59_999), 120);
        // Eleven and a half days of silence are exactly the longest time reported; more is reported as that.
        assert_eq!(idle_seconds(1_000_000_000, 0), LONGEST_IDLE_SECONDS);
        assert_eq!(idle_seconds(999_999_999, 0), LONGEST_IDLE_SECONDS - 1);
        assert_eq!(idle_seconds(u32::MAX, 0), LONGEST_IDLE_SECONDS);
        assert_eq!(idle_seconds(0, 1), LONGEST_IDLE_SECONDS);
    }

    #[test]
    fn an_exit_code_of_the_probe_is_an_idle_time_only_within_its_bounds() {
        assert_eq!(answer(Some(0)), Some(Duration::ZERO));
        assert_eq!(answer(Some(7)), Some(Duration::from_secs(7)));
        assert_eq!(answer(Some(LONGEST_IDLE_SECONDS)), Some(Duration::from_secs(1_000_000)));
        assert_eq!(answer(Some(LONGEST_IDLE_SECONDS + 1)), None);
        assert_eq!(answer(Some(UNKNOWN)), None);
        // A probe ended by Windows or by the agent (the code of an access violation, of TerminateProcess).
        assert_eq!(answer(Some(0xC000_0005_u32 as i32)), None);
        assert_eq!(answer(Some(-1)), None);
        assert_eq!(answer(None), None);
    }

    /// A probe as the check stages it: the code it ends with, if it ends, and what was done to it.
    #[derive(Default)]
    struct Staged {
        exit: Option<i32>,
        waited: Option<Duration>,
        killed: bool,
    }

    struct Fake(Arc<Mutex<Staged>>);

    impl Helper for Fake {
        fn exit_code(&mut self) -> Option<i32> {
            self.0.lock().unwrap().exit
        }
        fn wait(&mut self, time: Duration) -> bool {
            let mut staged = self.0.lock().unwrap();
            staged.waited = Some(time);
            staged.exit.is_some()
        }
        fn kill(&mut self) {
            self.0.lock().unwrap().killed = true;
        }
    }

    fn staged(exit: Option<i32>) -> (Arc<Mutex<Staged>>, io::Result<Box<dyn Helper>>) {
        let probe = Arc::new(Mutex::new(Staged { exit, ..Staged::default() }));
        (probe.clone(), Ok(Box::new(Fake(probe))))
    }

    #[test]
    fn the_answer_of_a_probe_is_read_from_its_exit_code() {
        let (probe, started) = staged(Some(42));
        assert_eq!(ask(started), Some(Duration::from_secs(42)));
        assert_eq!(probe.lock().unwrap().waited, Some(Duration::from_secs(5)));
        assert!(!probe.lock().unwrap().killed);
        // The person is at work this very second.
        assert_eq!(ask(staged(Some(0)).1), Some(Duration::ZERO));
        // A probe that could not tell, or told more than a probe can.
        assert_eq!(ask(staged(Some(UNKNOWN)).1), None);
        assert_eq!(ask(staged(Some(LONGEST_IDLE_SECONDS + 1)).1), None);
    }

    #[test]
    fn a_probe_that_cannot_be_started_or_does_not_end_in_time_gives_no_answer_and_is_not_left_running() {
        // The session is gone, or the agent may not start a program in it (error 5).
        assert_eq!(ask(Err(io::Error::from_raw_os_error(5))), None);
        let (probe, started) = staged(None);
        assert_eq!(ask(started), None);
        assert!(probe.lock().unwrap().killed, "a probe that did not end was left running");
    }

    #[cfg(windows)]
    #[test]
    fn the_idle_time_of_the_own_session_is_told_at_once_and_agrees_with_the_probe() {
        let told = user_idle(wts::current());
        let code = idle_probe();
        match told {
            Some(idle) => {
                println!("idle time of this session: {} s", idle.as_secs());
                assert!(idle <= Duration::from_secs(1_000_000));
                // The probe asked a moment later: the same time, a second or two more, or less when the person
                // touched the keyboard in between.
                assert!((0..=LONGEST_IDLE_SECONDS).contains(&code));
                assert!(i64::from(code) <= idle.as_secs() as i64 + 2, "{code} s after {} s", idle.as_secs());
                assert!(answer(Some(code)).is_some());
            }
            // A session Windows tells nothing about (no input desktop): the probe says so with its code.
            None => {
                println!("idle time of this session: not told");
                assert_eq!(code, UNKNOWN);
            }
        }
    }

    /// The one start of a real process: this very program of checks with the argument of the probe, in the
    /// session of the person who runs them. The harness of the checks does not know the argument and ends at
    /// once with a code of its own; that the probe is started and its code read back is all that is checked.
    #[cfg(windows)]
    #[test]
    fn the_probe_is_started_in_a_session_the_way_the_capture_helper_is_and_its_exit_code_is_read() {
        let mut probe = start_probe(wts::current()).unwrap();
        assert!(probe.wait(Duration::from_secs(60)), "the started program did not end");
        assert!(probe.exit_code().is_some());
        probe.kill();
    }
}
