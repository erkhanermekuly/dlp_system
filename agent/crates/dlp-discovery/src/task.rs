//! The tasks of the search as the server gives them with the policies, and when a task is due.

use dlp_core::{clock, json};
use serde_json::Value;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

/// In the places of a task: every local disk of the computer.
pub const ALL_FIXED_DRIVES: &str = "fixed_drives";

/// A task of the search: where to look and when.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskInfo {
    pub id: String,
    pub name: String,
    /// Folders, network shares, or [`ALL_FIXED_DRIVES`].
    pub paths: Vec<String>,
    /// «once», «daily» or «weekly».
    pub schedule: String,
    /// 0 Sunday … 6 Saturday, for a weekly task.
    pub weekday: i32,
    /// The hour of the day, in the local time of the computer.
    pub hour: i32,
    /// The scan waits until the person has not touched the computer for so many minutes; 0: it does not wait.
    pub idle_minutes: i32,
    /// When the officer asked to run the task now; empty when they did not.
    pub run_now_at: String,
    pub updated_at: String,
}

/// The tasks in the answer of the server with the policies (`"discovery": […]`); a task without an identifier
/// is left out.
pub fn parse_tasks(answer: &Value) -> Vec<TaskInfo> {
    let number = |item: &Value, field: &str| json::number(item, field).and_then(|value| i32::try_from(value).ok()).unwrap_or(0);
    json::list(answer, "discovery")
        .iter()
        .map(|item| TaskInfo {
            id: json::text(item, "id").to_string(),
            name: json::text(item, "name").to_string(),
            paths: json::strings(item, "paths").into_iter().filter(|path| !path.is_empty()).map(str::to_string).collect(),
            schedule: json::text(item, "schedule").to_string(),
            weekday: number(item, "weekday"),
            hour: number(item, "hour"),
            idle_minutes: number(item, "idle_minutes"),
            run_now_at: json::text(item, "run_now_at").to_string(),
            updated_at: json::text(item, "updated_at").to_string(),
        })
        .filter(|task| !task.id.is_empty())
        .collect()
}

/// The clock on the wall of this computer at a moment. Where the system does not tell its time zone the clock
/// is read in UTC (the `time` crate refuses to ask a Unix system from a process with several threads).
pub fn local(moment: OffsetDateTime) -> PrimitiveDateTime {
    let there = moment.to_offset(UtcOffset::local_offset_at(moment).unwrap_or(UtcOffset::UTC));
    PrimitiveDateTime::new(there.date(), there.time())
}

/// The moment of the slot a task asks for that last passed (local time of the computer), or `None` when nothing
/// is due: once — at once (the earliest moment there is); daily — today at the hour; weekly — on the weekday at
/// the hour.
pub fn last_slot(task: &TaskInfo, local_now: PrimitiveDateTime) -> Option<PrimitiveDateTime> {
    let today = local_now.date().midnight().checked_add(time::Duration::hours(i64::from(task.hour)))?;
    match task.schedule.as_str() {
        "once" => Some(PrimitiveDateTime::MIN),
        "daily" => {
            if local_now >= today {
                Some(today)
            } else {
                today.checked_sub(time::Duration::days(1))
            }
        }
        "weekly" => {
            let back = (i32::from(local_now.weekday().number_days_from_sunday()) - task.weekday + 7) % 7;
            let slot = today.checked_sub(time::Duration::days(i64::from(back)))?;
            if local_now >= slot {
                Some(slot)
            } else {
                slot.checked_sub(time::Duration::days(7))
            }
        }
        _ => None,
    }
}

/// Whether a task is due: its slot passed after its last run, or the officer asked to run it now.
pub fn due(task: &TaskInfo, local_now: PrimitiveDateTime, last_start: Option<OffsetDateTime>) -> bool {
    if let Some(asked) = clock::parse(&task.run_now_at) {
        if last_start.is_none_or(|started| asked > started) {
            return true;
        }
    }
    let Some(slot) = last_slot(task, local_now) else { return false };
    match last_start {
        None => true,
        Some(_) if task.schedule == "once" => false,
        Some(started) => local(started) < slot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::datetime;

    fn task(schedule: &str, weekday: i32, hour: i32) -> TaskInfo {
        TaskInfo { id: "t1".into(), name: "Проверка".into(), schedule: schedule.into(), weekday, hour, ..TaskInfo::default() }
    }

    /// A moment of the wall clock of this computer as a moment of the world.
    fn zoned(wall: PrimitiveDateTime) -> OffsetDateTime {
        wall.assume_offset(UtcOffset::local_offset_at(wall.assume_utc()).unwrap_or(UtcOffset::UTC))
    }

    #[test]
    fn the_tasks_of_the_server_come_with_the_policies() {
        let answer = json!({"policies": [], "discovery": [
            {"id": "x", "name": "n", "paths": ["fixed_drives", "", "\\\\fs01\\Общая", 7], "schedule": "weekly", "weekday": 6, "hour": 13,
             "idle_minutes": 5, "run_now_at": "", "updated_at": "2026-11-17T09:00:00.000000+00:00"},
            {"id": "", "name": "no identifier"},
            {"id": "y", "weekday": "six", "hour": 13.5, "idle_minutes": 99999999999i64},
        ]});
        let tasks = parse_tasks(&answer);
        assert_eq!(tasks.len(), 2);
        assert_eq!(
            tasks[0],
            TaskInfo {
                id: "x".into(),
                name: "n".into(),
                paths: vec![ALL_FIXED_DRIVES.into(), "\\\\fs01\\Общая".into()],
                schedule: "weekly".into(),
                weekday: 6,
                hour: 13,
                idle_minutes: 5,
                run_now_at: String::new(),
                updated_at: "2026-11-17T09:00:00.000000+00:00".into(),
            }
        );
        // What is missing or of the wrong kind reads as nothing.
        assert_eq!(tasks[1], TaskInfo { id: "y".into(), ..TaskInfo::default() });
        assert!(parse_tasks(&json!({"policies": []})).is_empty());
        assert!(parse_tasks(&json!({"discovery": {"id": "x"}})).is_empty());
    }

    #[test]
    fn a_daily_task_is_due_once_its_hour_has_passed_since_the_last_run() {
        let at = datetime!(2026-11-18 14:00); // a Wednesday
        let daily = task("daily", 0, 13);
        assert_eq!(last_slot(&daily, at), Some(datetime!(2026-11-18 13:00)));
        assert_eq!(last_slot(&daily, datetime!(2026-11-18 12:59)), Some(datetime!(2026-11-17 13:00)));
        assert!(due(&daily, at, None));
        assert!(due(&daily, at, Some(zoned(datetime!(2026-11-17 14:00)))));
        assert!(!due(&daily, at, Some(zoned(datetime!(2026-11-18 13:30)))));
    }

    #[test]
    fn a_weekly_task_is_due_once_its_weekday_and_hour_have_passed_since_the_last_run() {
        let at = datetime!(2026-11-18 14:00); // a Wednesday
        let wednesday = task("weekly", 3, 13);
        let monday = task("weekly", 1, 9);
        assert_eq!(last_slot(&wednesday, at), Some(datetime!(2026-11-18 13:00)));
        assert_eq!(last_slot(&wednesday, datetime!(2026-11-18 12:00)), Some(datetime!(2026-11-11 13:00)));
        assert_eq!(last_slot(&monday, at), Some(datetime!(2026-11-16 09:00)));
        assert_eq!(last_slot(&task("weekly", 6, 13), at), Some(datetime!(2026-11-14 13:00)));
        assert!(due(&wednesday, at, Some(zoned(datetime!(2026-11-16 14:00)))));
        assert!(!due(&wednesday, datetime!(2026-11-18 12:00), Some(zoned(datetime!(2026-11-16 14:00)))));
        assert!(!due(&monday, at, Some(zoned(datetime!(2026-11-17 14:00)))));
        assert!(due(&monday, at, Some(zoned(datetime!(2026-11-15 14:00)))));
    }

    #[test]
    fn a_task_for_once_runs_once_and_again_when_the_officer_asks_to_run_it_now() {
        let at = datetime!(2026-11-18 14:00);
        let once = task("once", 0, 0);
        let month_ago = Some(zoned(datetime!(2026-10-19 14:00)));
        assert!(due(&once, at, None));
        assert!(!due(&once, at, month_ago));
        // «Run now» is a moment of the server, in UTC, in the form the server and the C# agent write.
        let asked = TaskInfo { run_now_at: clock::iso(zoned(at)), ..once.clone() };
        assert!(due(&asked, at, month_ago));
        assert!(due(&asked, at, None));
        assert!(!due(&asked, at, Some(zoned(at) + time::Duration::minutes(1))));
        let server = TaskInfo { run_now_at: "2026-11-18T09:00:00.000000+00:00".into(), ..task("weekly", 1, 9) };
        assert!(due(&server, at, Some(OffsetDateTime::parse("2026-11-18T08:59:59Z", &time::format_description::well_known::Rfc3339).unwrap())));
        assert!(!due(&server, at, Some(OffsetDateTime::parse("2026-11-18T09:00:01Z", &time::format_description::well_known::Rfc3339).unwrap())));
    }

    #[cfg(windows)]
    #[test]
    fn the_wall_clock_is_the_one_of_this_computer() {
        use time::{Date, Month, Time};
        use windows::Win32::System::SystemInformation::GetLocalTime;
        // SAFETY: no arguments, no pointers.
        let system = unsafe { GetLocalTime() };
        let ours = local(clock::now());
        let theirs = PrimitiveDateTime::new(
            Date::from_calendar_date(i32::from(system.wYear), Month::try_from(system.wMonth as u8).unwrap(), system.wDay as u8).unwrap(),
            Time::from_hms(system.wHour as u8, system.wMinute as u8, system.wSecond as u8).unwrap(),
        );
        // A schedule read in another time zone would run hours early or late.
        assert!((ours - theirs).abs() < time::Duration::seconds(5), "{ours} is not {theirs}");
    }

    #[test]
    fn a_task_with_a_schedule_the_agent_does_not_know_never_runs_by_itself() {
        let at = datetime!(2026-11-18 14:00);
        assert_eq!(last_slot(&task("monthly", 0, 13), at), None);
        assert!(!due(&task("monthly", 0, 13), at, None));
        assert!(!due(&task("", 0, 0), at, None));
    }
}
