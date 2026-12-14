use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

use crate::model::{Event, EVENT_PROCESS_CREATE, EVENT_PROCESS_EXEC, EVENT_THREAD_EXIT};

const MAX_PROCESSES: usize = 8192;
/* Linux /proc/<pid>/stat exposes starttime in USER_HZ ticks (100 Hz). */
const LINUX_USER_HZ: u64 = 100;
const NANOS_PER_SECOND: u64 = 1_000_000_000;
const MAX_LINEAGE_DEPTH: usize = 64;
const MAX_CMDLINE_BYTES: usize = 2048;
const MAX_ARGV_ITEMS: usize = 64;

#[derive(Debug, Clone, Default)]
struct ProcessInfo {
    ppid: u32,
    start_time: u64,
    comm: Option<String>,
    exe: Option<String>,
    argv: Option<Vec<String>>,
}

/// Bounded user-space process cache used for log enrichment and lineage-aware
/// rule correlation. `proc_enrich` allows the daemon to resolve executable and
/// command-line data from `/proc`; tests disable it to remain deterministic.
pub struct ProcessTracker {
    processes: HashMap<u32, ProcessInfo>,
    proc_enrich: bool,
}

impl ProcessTracker {
    pub fn new(proc_enrich: bool) -> Self {
        Self {
            processes: HashMap::new(),
            proc_enrich,
        }
    }

    pub fn observe_and_resolve(&mut self, event: &Event) -> (Option<String>, Option<Vec<String>>) {
        self.observe(event);
        self.resolve(event)
    }

    pub fn observe(&mut self, event: &Event) {
        let is_leader = event.tid == event.tgid;
        let entry = self.processes.entry(event.pid).or_default();

        if event.start_time != 0 {
            if entry.start_time != 0 && entry.start_time != event.start_time {
                *entry = ProcessInfo::default();
            }
            entry.start_time = event.start_time;
        }

        if let Some(comm) = event.attr_text("comm") {
            if entry.comm.is_none()
                || (is_leader
                    && matches!(event.event_type, EVENT_PROCESS_CREATE | EVENT_PROCESS_EXEC))
            {
                entry.comm = Some(comm.to_string());
            }
        }

        if is_leader
            && (event.event_type == EVENT_PROCESS_CREATE || event.event_type == EVENT_PROCESS_EXEC)
        {
            if event.ppid != 0 {
                entry.ppid = event.ppid;
            }
            if event.event_type == EVENT_PROCESS_EXEC {
                if let Some(path) = event.attr_text("path") {
                    entry.exe = Some(path.to_string());
                }
                // A fork inherits the parent's argv, but execve replaces it.
                // Invalidate the cached value so /proc is read again.
                entry.argv = None;
            }
        }

        while self.processes.len() > MAX_PROCESSES {
            let Some(key) = self.processes.keys().next().copied() else {
                break;
            };
            self.processes.remove(&key);
        }
    }

    pub fn resolve(&mut self, event: &Event) -> (Option<String>, Option<Vec<String>>) {
        let mut exe = self
            .processes
            .get(&event.pid)
            .and_then(|info| info.exe.clone());
        let mut argv = self
            .processes
            .get(&event.pid)
            .and_then(|info| info.argv.clone());

        if self.proc_enrich {
            if exe.is_none() || event.event_type == EVENT_PROCESS_EXEC {
                if let Ok(path) = std::fs::read_link(format!("/proc/{}/exe", event.pid)) {
                    let text = path.to_string_lossy().into_owned();
                    if !text.is_empty() {
                        exe = Some(text);
                    }
                }
            }

            if argv.is_none() {
                if let Some(parts) = read_cmdline(event.pid) {
                    argv = Some(parts);
                }
            }

            if let Some(entry) = self.processes.get_mut(&event.pid) {
                if exe.is_some() {
                    entry.exe = exe.clone();
                }
                if argv.is_some() {
                    entry.argv = argv.clone();
                }
            }
        }

        (exe, argv)
    }

    pub fn finish_event(&mut self, event: &Event) {
        if event.event_type == EVENT_THREAD_EXIT && event.tid == event.tgid {
            if let Some(info) = self.processes.get(&event.pid) {
                if event.start_time == 0
                    || info.start_time == 0
                    || info.start_time == event.start_time
                {
                    self.processes.remove(&event.pid);
                }
            }
        }
    }

    pub fn start_time_of(&self, pid: u32) -> Option<u64> {
        self.processes
            .get(&pid)
            .map(|info| info.start_time)
            .filter(|start_time| *start_time != 0)
    }

    pub fn is_descendant(&self, pid: u32, ancestor: u32) -> bool {
        if pid == ancestor {
            return true;
        }
        let mut current = pid;
        for _ in 0..MAX_LINEAGE_DEPTH {
            let Some(info) = self.processes.get(&current) else {
                return false;
            };
            if info.ppid == 0 || info.ppid == current {
                return false;
            }
            if info.ppid == ancestor {
                return true;
            }
            current = info.ppid;
        }
        false
    }
}

/// Returns the process start time in nanoseconds since boot, matching the
/// kernel's `task_struct::start_boottime` clock. `/proc/<pid>/stat` reports
/// field 22 in USER_HZ ticks, so convert it to a 10 ms-aligned nanosecond value.
pub fn process_start_time_ns(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_time_ns(&stat)
}

fn parse_proc_stat_start_time_ns(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    let fields = stat
        .get(close + 1..)?
        .split_whitespace()
        .collect::<Vec<_>>();
    // After comm/parentheses, fields[0] is state (field 3); starttime is field 22.
    let ticks = fields.get(19)?.parse::<u64>().ok()?;
    ticks.checked_mul(NANOS_PER_SECOND / LINUX_USER_HZ)
}

fn read_cmdline(pid: u32) -> Option<Vec<String>> {
    let file = File::open(format!("/proc/{pid}/cmdline")).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_CMDLINE_BYTES as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    let parts = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .take(MAX_ARGV_ITEMS)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AttrValue, EVENT_FILE_WRITE};
    use std::collections::BTreeMap;

    fn event(
        event_type: u32,
        pid: u32,
        tgid: u32,
        tid: u32,
        ppid: u32,
        start_time: u64,
        path: Option<&str>,
    ) -> Event {
        let mut attrs = BTreeMap::new();
        attrs.insert("comm".into(), AttrValue::Text("proc".into()));
        if let Some(path) = path {
            attrs.insert("path".into(), AttrValue::Text(path.into()));
        }
        Event {
            record_flags: 0,
            source_probe: 1,
            sequence: 1,
            timestamp_realtime_ns: 1,
            timestamp_monotonic_ns: 1,
            pid,
            tgid,
            tid,
            ppid,
            uid: 0,
            gid: 0,
            start_time,
            event_type,
            payload_bytes: 0,
            session_id: 0,
            correlation_id: 0,
            conversation_id: 0,
            tool_call_id: 0,
            attrs,
        }
    }

    #[test]
    fn tracks_process_lineage_and_pid_reuse() {
        let mut tracker = ProcessTracker::new(false);
        tracker.observe(&event(
            EVENT_PROCESS_EXEC,
            10,
            10,
            10,
            1,
            100,
            Some("/usr/sbin/nginx"),
        ));
        tracker.observe(&event(
            EVENT_PROCESS_EXEC,
            11,
            11,
            11,
            10,
            200,
            Some("/bin/sh"),
        ));
        assert!(tracker.is_descendant(11, 10));
        assert!(!tracker.is_descendant(99, 10));

        let replacement = event(EVENT_PROCESS_EXEC, 10, 10, 10, 1, 999, Some("/bin/true"));
        tracker.observe(&replacement);
        assert_eq!(tracker.start_time_of(10), Some(999));

        tracker.finish_event(&event(EVENT_THREAD_EXIT, 10, 10, 10, 1, 999, None));
        assert!(!tracker.processes.contains_key(&10));
    }

    #[test]
    fn exec_invalidates_inherited_argv_cache() {
        let mut tracker = ProcessTracker::new(false);
        let created = event(EVENT_PROCESS_CREATE, 80, 80, 80, 1, 800, None);
        tracker.observe(&created);
        tracker.processes.get_mut(&80).unwrap().argv = Some(vec!["parent-shell".into()]);

        let executed = event(EVENT_PROCESS_EXEC, 80, 80, 80, 1, 800, Some("/bin/true"));
        tracker.observe(&executed);
        assert!(tracker.processes.get(&80).unwrap().argv.is_none());
    }

    #[test]
    fn resolves_current_process_from_proc() {
        let mut tracker = ProcessTracker::new(true);
        let pid = std::process::id();
        let current = event(EVENT_FILE_WRITE, pid, pid, pid, 0, 0, None);
        let (exe, argv) = tracker.observe_and_resolve(&current);
        assert!(exe.as_deref().is_some_and(|path| !path.is_empty()));
        assert!(argv.is_some());
    }

    #[test]
    fn parses_proc_stat_start_time_with_spaces_in_comm() {
        let stat = "1234 (weird ) comm) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 12345 100 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat_start_time_ns(stat), Some(9_876_540_000_000));
    }

    #[test]
    fn reads_current_process_start_time() {
        let start = process_start_time_ns(std::process::id()).expect("proc stat readable");
        assert!(start > 0);
    }
}
