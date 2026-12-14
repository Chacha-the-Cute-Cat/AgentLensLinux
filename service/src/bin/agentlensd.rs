use serde::Deserialize;
use std::collections::BTreeMap;
use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agentlenslinux::driver::{AgentTag, Driver, FastFilter, FilterPrefix, ProcCtx, Stats};
use agentlenslinux::model::{
    self, format_utc_ns, Event, EventContext, EventIdGenerator, HostInfo, EVENT_FILE_OPEN,
    EVENT_FILE_READ, EVENT_FILE_WRITE, PROTOCOL_VERSION,
};
use agentlenslinux::process::{process_start_time_ns, ProcessTracker};
use agentlenslinux::rules::RuleEngine;
use agentlenslinux::sink::{
    JournaldSink, JsonlSink, RotatingFile, Sink, SinkKind, SinkPool, SinkStats,
    DEFAULT_LOG_BACKUPS, DEFAULT_MAX_LOG_BYTES, DEFAULT_QUEUE_CAPACITY, SINK_MASK_ALERT,
    SINK_MASK_ALL, SINK_MASK_EVENT,
};

const DEFAULT_DEVICE: &str = "/dev/agentlens";
const DEFAULT_AGENT_SOCKET: &str = "/run/agentlens/agent.sock";
const STATS_INTERVAL: Duration = Duration::from_secs(5);
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const MAX_READ_BATCHES_PER_POLL: usize = 64;
const MAX_REORDER_PENDING: usize = 65536;
const DEFAULT_FILE_EVENT_LIMIT: u64 = 500;
const POLL_TIMEOUT_MS: i32 = 250;

const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SIGHUP: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static RELOAD_RULES: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown(_signal: i32) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

extern "C" fn handle_reload(_signal: i32) {
    RELOAD_RULES.store(true, Ordering::Relaxed);
}

extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    fn getsockopt(
        fd: i32,
        level: i32,
        option_name: i32,
        option_value: *mut c_void,
        option_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct PeerCredentials {
    pid: i32,
    uid: u32,
    gid: u32,
}

struct Options {
    device: String,
    output: Option<String>,
    alerts: Option<String>,
    log: Option<String>,
    rules: Option<String>,
    mask: u64,
    file_event_limit: u64,
    agent_socket: Option<String>,
    journald: bool,
    queue_capacity: usize,
    filter_pid: u32,
    filter_uid: u32,
    kernel_rate: u32,
    kernel_burst: u32,
    filter_prefixes: Vec<String>,
}

struct DiagnosticLogger {
    file: Option<RotatingFile>,
}

impl DiagnosticLogger {
    fn open(path: Option<&str>) -> Result<Self, String> {
        let file = match path {
            Some(path) => Some(
                RotatingFile::open(Path::new(path))
                    .map_err(|error| format!("failed to open log {path}: {error}"))?,
            ),
            None => None,
        };
        Ok(Self { file })
    }

    fn info(&mut self, message: &str) {
        self.write("INFO", message);
    }

    fn warn(&mut self, message: &str) {
        self.write("WARN", message);
    }

    fn error(&mut self, message: &str) {
        self.write("ERROR", message);
    }

    fn write(&mut self, level: &str, message: &str) {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0);
        let line = format!(
            "{} [{}] agentlensd: {}\n",
            format_utc_ns(now_ns),
            level,
            message
        );
        if let Some(file) = self.file.as_mut() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
        eprint!("{line}");
    }
}

struct FileEventLimiter {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
    pending_report: u64,
    total_sampled_out: u64,
}

impl FileEventLimiter {
    fn new(limit_per_second: u64) -> Self {
        let rate = limit_per_second as f64;
        let capacity = rate.max(1.0);
        Self {
            rate,
            capacity,
            tokens: capacity,
            last: Instant::now(),
            pending_report: 0,
            total_sampled_out: 0,
        }
    }

    fn allow(&mut self) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            self.pending_report = self.pending_report.saturating_add(1);
            self.total_sampled_out = self.total_sampled_out.saturating_add(1);
            false
        }
    }

    fn take_report(&mut self) -> Option<u64> {
        if self.pending_report == 0 {
            None
        } else {
            Some(std::mem::take(&mut self.pending_report))
        }
    }
}

struct ReorderBuffer {
    pending: BTreeMap<u64, Event>,
}

impl ReorderBuffer {
    fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
        }
    }

    fn push(&mut self, event: Event) {
        self.pending.insert(event.sequence, event);
    }

    fn len(&self) -> usize {
        self.pending.len()
    }

    fn first_sequence(&self) -> Option<u64> {
        self.pending.keys().next().copied()
    }

    fn pop_sequence(&mut self, sequence: u64) -> Option<Event> {
        self.pending.remove(&sequence)
    }

    fn pop_first(&mut self) -> Option<Event> {
        let sequence = self.first_sequence()?;
        self.pop_sequence(sequence)
    }
}

#[derive(Debug)]
enum SessionError {
    Retry(String),
    Fatal(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuleFileStamp {
    modified: Option<SystemTime>,
    length: u64,
}

#[derive(Deserialize)]
struct AgentContextMessage {
    #[serde(default)]
    pid: Option<u32>,
    #[serde(default)]
    agent_session_id: Option<u64>,
    #[serde(default)]
    correlation_id: Option<u64>,
    #[serde(default)]
    conversation_id: Option<u64>,
    #[serde(default)]
    tool_call_id: Option<u64>,
}

fn main() {
    // SAFETY: installing process-wide handlers for SIGINT/SIGTERM/SIGHUP only
    // stores atomics and is async-signal-safe.
    unsafe {
        signal(SIGINT, handle_shutdown);
        signal(SIGTERM, handle_shutdown);
        signal(SIGHUP, handle_reload);
    }

    let options = match parse_options() {
        Ok(options) => options,
        Err(error) => {
            eprintln!("agentlensd: {error}");
            process::exit(1);
        }
    };
    let mut logger = match DiagnosticLogger::open(options.log.as_deref()) {
        Ok(logger) => logger,
        Err(error) => {
            eprintln!("agentlensd: {error}");
            process::exit(1);
        }
    };
    if let Err(error) = run(&options, &mut logger) {
        logger.error(&error);
        process::exit(1);
    }
}

fn run(options: &Options, logger: &mut DiagnosticLogger) -> Result<(), String> {
    let host = HostInfo::detect();
    let mut rules = match options.rules.as_deref() {
        Some(path) => {
            RuleEngine::from_file(path).map_err(|error| format!("failed to load rules: {error}"))?
        }
        None => RuleEngine::from_default()
            .map_err(|error| format!("failed to load default rules: {error}"))?,
    };
    let mut id_generator = EventIdGenerator::new();
    let mut limiter = FileEventLimiter::new(options.file_event_limit);
    let mut last_rules_stamp = rule_file_stamp(options.rules.as_deref());
    let fast_filter = build_fast_filter(options)?;
    let sinks = build_sink_pool(options, logger)?;

    let agent_rx = if let Some(path) = options.agent_socket.as_deref() {
        match start_agent_socket(path.to_string(), options.device.clone(), logger) {
            Ok(receiver) => Some(receiver),
            Err(error) => {
                logger.warn(&format!("agent context socket disabled: {error}"));
                None
            }
        }
    } else {
        None
    };

    logger.info(&format!(
        "agentlensd starting device={} rules={} file_event_limit={}/s queue_capacity={} journald={} agent_socket={}",
        options.device,
        rules.rule_count(),
        options.file_event_limit,
        options.queue_capacity,
        options.journald,
        options.agent_socket.as_deref().unwrap_or("disabled")
    ));

    let result = loop {
        match run_session(
            options,
            &host,
            logger,
            &mut rules,
            &mut id_generator,
            &mut limiter,
            agent_rx.as_ref(),
            &mut last_rules_stamp,
            &sinks,
            fast_filter.as_ref(),
        ) {
            Ok(()) => break Ok(()),
            Err(SessionError::Retry(reason)) => {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break Ok(());
                }
                logger.warn(&format!(
                    "reader session ended; retrying in {}s: {reason}",
                    RECONNECT_DELAY.as_secs()
                ));
                sleep_interruptible(RECONNECT_DELAY);
            }
            Err(SessionError::Fatal(reason)) => break Err(reason),
        }
    };

    drain_sink_statuses(&sinks, logger);
    report_file_limit(logger, &mut limiter, options.file_event_limit);
    logger.info(&format!(
        "file event sampler total_sampled_out={}",
        limiter.total_sampled_out
    ));
    let sink_stats = sinks.shutdown();
    log_sink_stats(&sink_stats, logger);
    logger.info("stopped");
    result
}

#[allow(clippy::too_many_arguments)]
fn run_session(
    options: &Options,
    host: &HostInfo,
    logger: &mut DiagnosticLogger,
    rules: &mut RuleEngine,
    id_generator: &mut EventIdGenerator,
    limiter: &mut FileEventLimiter,
    agent_rx: Option<&Receiver<String>>,
    last_rules_stamp: &mut Option<RuleFileStamp>,
    sinks: &SinkPool,
    fast_filter: Option<&FastFilter>,
) -> Result<(), SessionError> {
    let mut driver = open_driver(options)?;
    let version = driver
        .version()
        .map_err(|error| SessionError::Retry(format!("GET_VERSION failed: {error}")))?;
    if version.protocol_version != u32::from(PROTOCOL_VERSION)
        || version.abi_version != u32::from(PROTOCOL_VERSION)
    {
        return Err(SessionError::Fatal(format!(
            "unsupported driver ABI: protocol={} abi={}",
            version.protocol_version, version.abi_version
        )));
    }
    driver
        .set_event_mask(options.mask)
        .map_err(|error| SessionError::Retry(format!("SET_EVENT_MASK failed: {error}")))?;
    if let Some(filter) = fast_filter {
        driver
            .load_fast_filter(filter)
            .map_err(|error| SessionError::Retry(format!("LOAD_FAST_FILTER failed: {error}")))?;
    }

    log_probe_health(&driver, logger);
    logger.info(&format!(
        "connected to {} protocol={} abi={} hooks={} events={} kernel={} host={} rules={}",
        options.device,
        version.protocol_version,
        version.abi_version,
        version.hook_count,
        version.event_count,
        version.kernel_release(),
        host.hostname,
        rules.rule_count()
    ));

    let mut process_tracker = ProcessTracker::new(true);
    let mut reorder = ReorderBuffer::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let self_pid = process::id();
    let mut last_sequence: Option<u64> = None;
    let mut last_stats_check = Instant::now();
    let mut last_stats: Option<Stats> = None;

    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            drain_reorder(
                &mut reorder,
                &mut last_sequence,
                true,
                self_pid,
                host,
                id_generator,
                &mut process_tracker,
                rules,
                limiter,
                sinks,
                logger,
            )?;
            return Ok(());
        }

        drain_agent_messages(agent_rx, logger);
        drain_sink_statuses(sinks, logger);
        let force_reload = RELOAD_RULES.swap(false, Ordering::Relaxed);
        if force_reload || last_stats_check.elapsed() >= STATS_INTERVAL {
            if last_stats_check.elapsed() >= STATS_INTERVAL {
                last_stats_check = Instant::now();
                if let Ok(stats) = driver.stats() {
                    if let Some(previous) = last_stats {
                        if stats.dropped > previous.dropped {
                            logger.warn(&format!(
                                "driver reported dropped events: total={} delta={} critical={} normal={}",
                                stats.dropped,
                                stats.dropped - previous.dropped,
                                stats.dropped_critical,
                                stats.dropped_normal
                            ));
                        }
                        if stats.filtered > previous.filtered
                            || stats.rate_limited > previous.rate_limited
                        {
                            logger.warn(&format!(
                                "kernel fast filter counters: filtered_delta={} rate_limited_delta={} total_filtered={} total_rate_limited={}",
                                stats.filtered - previous.filtered,
                                stats.rate_limited - previous.rate_limited,
                                stats.filtered,
                                stats.rate_limited
                            ));
                        }
                    }
                    last_stats = Some(stats);
                }
                report_file_limit(logger, limiter, options.file_event_limit);
            }
            reload_rules_if_changed(options, rules, last_rules_stamp, force_reload, logger);
        }

        let status = match driver.poll(POLL_TIMEOUT_MS) {
            Ok(status) => status,
            Err(error) => {
                drain_reorder(
                    &mut reorder,
                    &mut last_sequence,
                    true,
                    self_pid,
                    host,
                    id_generator,
                    &mut process_tracker,
                    rules,
                    limiter,
                    sinks,
                    logger,
                )?;
                return Err(SessionError::Retry(format!("poll failed: {error}")));
            }
        };

        if status.disconnected() && !status.readable {
            drain_reorder(
                &mut reorder,
                &mut last_sequence,
                true,
                self_pid,
                host,
                id_generator,
                &mut process_tracker,
                rules,
                limiter,
                sinks,
                logger,
            )?;
            return Err(SessionError::Retry(
                "driver poll reported error or hangup".into(),
            ));
        }

        if !status.readable {
            if reorder.len() > 0 {
                drain_reorder(
                    &mut reorder,
                    &mut last_sequence,
                    true,
                    self_pid,
                    host,
                    id_generator,
                    &mut process_tracker,
                    rules,
                    limiter,
                    sinks,
                    logger,
                )?;
            }
            continue;
        }

        let mut drained = false;
        let mut read_any = false;
        for _ in 0..MAX_READ_BATCHES_PER_POLL {
            match driver.read_events(&mut buffer) {
                Ok(0) => {
                    drain_reorder(
                        &mut reorder,
                        &mut last_sequence,
                        true,
                        self_pid,
                        host,
                        id_generator,
                        &mut process_tracker,
                        rules,
                        limiter,
                        sinks,
                        logger,
                    )?;
                    return Err(SessionError::Retry("driver closed".into()));
                }
                Ok(read) => {
                    read_any = true;
                    let decoded = model::parse_batch(&buffer[..read]).map_err(|error| {
                        SessionError::Retry(format!("invalid record batch: {error}"))
                    })?;
                    for event in decoded {
                        reorder.push(event);
                    }
                    if reorder.len() >= MAX_REORDER_PENDING {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    drained = true;
                    break;
                }
                Err(error) => {
                    drain_reorder(
                        &mut reorder,
                        &mut last_sequence,
                        true,
                        self_pid,
                        host,
                        id_generator,
                        &mut process_tracker,
                        rules,
                        limiter,
                        sinks,
                        logger,
                    )?;
                    return Err(SessionError::Retry(format!("read failed: {error}")));
                }
            }
        }

        let allow_gap = drained || reorder.len() >= MAX_REORDER_PENDING;
        if read_any || drained || status.disconnected() {
            drain_reorder(
                &mut reorder,
                &mut last_sequence,
                allow_gap,
                self_pid,
                host,
                id_generator,
                &mut process_tracker,
                rules,
                limiter,
                sinks,
                logger,
            )?;
        }
        if !read_any && status.disconnected() {
            return Err(SessionError::Retry(
                "driver poll reported error or hangup".into(),
            ));
        }
    }
}

fn open_driver(options: &Options) -> Result<Driver, SessionError> {
    Driver::open(&options.device)
        .map_err(|error| SessionError::Retry(format!("failed to open {}: {error}", options.device)))
}

fn log_probe_health(driver: &Driver, logger: &mut DiagnosticLogger) {
    match driver.probes() {
        Ok(batch) => {
            let active = batch
                .probes
                .iter()
                .take(batch.count as usize)
                .filter(|probe| probe.active != 0)
                .count();
            logger.info(&format!("probe health: active={active}/{}", batch.count));
            for probe in batch.probes.iter().take(batch.count as usize) {
                if probe.active == 0 {
                    logger.warn(&format!(
                        "probe unavailable id={} symbol={} result={}",
                        probe.id,
                        probe.symbol(),
                        probe.result
                    ));
                } else if probe.flags & agentlenslinux::driver::ProbeInfo::FLAG_FALLBACK != 0 {
                    logger.info(&format!(
                        "probe fallback active id={} symbol={}",
                        probe.id,
                        probe.symbol()
                    ));
                }
            }
        }
        Err(error) => logger.warn(&format!("GET_PROBES failed: {error}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_reorder(
    reorder: &mut ReorderBuffer,
    last_sequence: &mut Option<u64>,
    allow_gap: bool,
    self_pid: u32,
    host: &HostInfo,
    id_generator: &mut EventIdGenerator,
    process_tracker: &mut ProcessTracker,
    rules: &mut RuleEngine,
    limiter: &mut FileEventLimiter,
    sinks: &SinkPool,
    logger: &mut DiagnosticLogger,
) -> Result<(), SessionError> {
    if last_sequence.is_none() {
        if !allow_gap {
            return Ok(());
        }
        if let Some(event) = reorder.pop_first() {
            *last_sequence = Some(event.sequence);
            emit_reordered_event(
                &event,
                self_pid,
                host,
                id_generator,
                process_tracker,
                rules,
                limiter,
                sinks,
            )?;
        }
    }

    while let Some(previous) = *last_sequence {
        let expected = previous.saturating_add(1);
        if let Some(event) = reorder.pop_sequence(expected) {
            *last_sequence = Some(expected);
            emit_reordered_event(
                &event,
                self_pid,
                host,
                id_generator,
                process_tracker,
                rules,
                limiter,
                sinks,
            )?;
            continue;
        }

        let Some(next_sequence) = reorder.first_sequence() else {
            break;
        };
        if next_sequence < expected {
            // Never discard a real security event. This branch should be
            // unreachable, but emitting it is safer than silent data loss.
            let event = reorder
                .pop_sequence(next_sequence)
                .expect("first sequence must exist");
            logger.warn(&format!(
                "out-of-order event emitted: last={previous} current={next_sequence}"
            ));
            emit_reordered_event(
                &event,
                self_pid,
                host,
                id_generator,
                process_tracker,
                rules,
                limiter,
                sinks,
            )?;
            continue;
        }

        if !allow_gap {
            break;
        }

        let missing = next_sequence.saturating_sub(expected);
        logger.warn(&format!(
            "event sequence gap: expected={expected} received={next_sequence} missing={missing}"
        ));
        let gap_id = id_generator.next_id();
        let mut line = model::telemetry_gap_json(&gap_id, host, expected, next_sequence);
        line.push('\n');
        sinks
            .dispatch(SinkKind::Event, &line)
            .map_err(|error| SessionError::Fatal(format!("event sink failed: {error}")))?;
        *last_sequence = Some(next_sequence.saturating_sub(1));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_reordered_event(
    event: &Event,
    self_pid: u32,
    host: &HostInfo,
    id_generator: &mut EventIdGenerator,
    process_tracker: &mut ProcessTracker,
    rules: &mut RuleEngine,
    limiter: &mut FileEventLimiter,
    sinks: &SinkPool,
) -> Result<(), SessionError> {
    if event.pid == self_pid || event.tgid == self_pid {
        return Ok(());
    }

    let (exe, argv) = process_tracker.observe_and_resolve(event);
    let context = EventContext {
        event_id: id_generator.next_id(),
        exe,
        argv,
    };
    let alerts_for_event = rules.evaluate(event, &context, process_tracker);
    let sampled_out =
        is_sampled_file_event(event.event_type) && alerts_for_event.is_empty() && !limiter.allow();

    if !sampled_out {
        let mut line = event.to_json(&context, host);
        line.push('\n');
        sinks
            .dispatch(SinkKind::Event, &line)
            .map_err(|error| SessionError::Fatal(format!("event sink failed: {error}")))?;
    }

    for alert in alerts_for_event {
        let mut line = alert.to_json(event, &context, host);
        line.push('\n');
        sinks
            .dispatch(SinkKind::Alert, &line)
            .map_err(|error| SessionError::Fatal(format!("alert sink failed: {error}")))?;
    }
    process_tracker.finish_event(event);
    Ok(())
}

fn is_sampled_file_event(event_type: u32) -> bool {
    matches!(
        event_type,
        EVENT_FILE_OPEN | EVENT_FILE_WRITE | EVENT_FILE_READ
    )
}

fn report_file_limit(logger: &mut DiagnosticLogger, limiter: &mut FileEventLimiter, limit: u64) {
    if let Some(dropped) = limiter.take_report() {
        logger.warn(&format!(
            "file event rate limit applied: limit={limit}/s sampled_out={dropped} total_sampled_out={}",
            limiter.total_sampled_out
        ));
    }
}

fn drain_agent_messages(receiver: Option<&Receiver<String>>, logger: &mut DiagnosticLogger) {
    if let Some(receiver) = receiver {
        while let Ok(message) = receiver.try_recv() {
            logger.info(&message);
        }
    }
}

fn drain_sink_statuses(sinks: &SinkPool, logger: &mut DiagnosticLogger) {
    for message in sinks.drain_statuses() {
        logger.warn(&message);
    }
}

fn log_sink_stats(stats: &[SinkStats], logger: &mut DiagnosticLogger) {
    for sink in stats {
        logger.info(&format!(
            "sink={} delivered={} errors={} max_pending={}",
            sink.name, sink.delivered, sink.errors, sink.max_pending
        ));
    }
}

fn sleep_interruptible(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(100)));
    }
}

fn rule_file_stamp(path: Option<&str>) -> Option<RuleFileStamp> {
    let path = path?;
    let metadata = fs::metadata(path).ok()?;
    Some(RuleFileStamp {
        modified: metadata.modified().ok(),
        length: metadata.len(),
    })
}

fn reload_rules_if_changed(
    options: &Options,
    rules: &mut RuleEngine,
    last_stamp: &mut Option<RuleFileStamp>,
    force: bool,
    logger: &mut DiagnosticLogger,
) {
    let Some(path) = options.rules.as_deref() else {
        return;
    };
    let current = rule_file_stamp(Some(path));
    if !force && current == *last_stamp {
        return;
    }
    if current.is_none() {
        if last_stamp.is_some() {
            logger.warn(&format!(
                "rules file {path} is missing; keeping previous rules"
            ));
        }
        *last_stamp = None;
        return;
    }
    match RuleEngine::from_file(path) {
        Ok(new_rules) => {
            let count = new_rules.rule_count();
            *rules = new_rules;
            *last_stamp = current;
            logger.info(&format!("reloaded rules from {path}: {count} rules"));
        }
        Err(error) => {
            *last_stamp = current;
            logger.error(&format!(
                "rules reload failed; keeping previous rules: {error}"
            ));
        }
    }
}

fn build_sink_pool(options: &Options, logger: &mut DiagnosticLogger) -> Result<SinkPool, String> {
    if let (Some(output), Some(alerts)) = (options.output.as_deref(), options.alerts.as_deref()) {
        if output == alerts {
            return Err("--output and --alerts must use different files".into());
        }
    }

    let mut pool = SinkPool::new(1024);
    let event_sink: Box<dyn Sink> = match options.output.as_deref() {
        Some(path) => Box::new(
            JsonlSink::file(Path::new(path), DEFAULT_MAX_LOG_BYTES, DEFAULT_LOG_BACKUPS)
                .map_err(|error| format!("failed to open event sink {path}: {error}"))?,
        ),
        None => Box::new(JsonlSink::stdout()),
    };
    pool.add_sink(
        "events",
        SINK_MASK_EVENT,
        options.queue_capacity,
        event_sink,
    )
    .map_err(|error| format!("failed to start event sink worker: {error}"))?;

    let alert_sink: Box<dyn Sink> = match options.alerts.as_deref() {
        Some(path) => Box::new(
            JsonlSink::file(Path::new(path), DEFAULT_MAX_LOG_BYTES, DEFAULT_LOG_BACKUPS)
                .map_err(|error| format!("failed to open alert sink {path}: {error}"))?,
        ),
        None => Box::new(JsonlSink::stderr()),
    };
    pool.add_sink(
        "alerts",
        SINK_MASK_ALERT,
        options.queue_capacity,
        alert_sink,
    )
    .map_err(|error| format!("failed to start alert sink worker: {error}"))?;

    if options.journald {
        match JournaldSink::open("agentlensd") {
            Ok(sink) => pool
                .add_sink(
                    "journald",
                    SINK_MASK_ALL,
                    options.queue_capacity,
                    Box::new(sink),
                )
                .map_err(|error| format!("failed to start journald sink worker: {error}"))?,
            Err(error) => logger.warn(&format!("journald sink disabled: {error}")),
        }
    }
    Ok(pool)
}

fn build_fast_filter(options: &Options) -> Result<Option<FastFilter>, String> {
    let enabled = options.filter_pid != 0
        || options.filter_uid != 0
        || options.kernel_rate != 0
        || !options.filter_prefixes.is_empty();
    if !enabled {
        return Ok(None);
    }
    if options.kernel_rate > 1_000_000 || options.kernel_burst > 1_000_000 {
        return Err("kernel rate and burst must not exceed 1000000".into());
    }
    if options.kernel_rate != 0 && options.kernel_burst == 0 {
        return Err("--kernel-burst must be greater than zero when --kernel-rate is set".into());
    }
    if options.filter_prefixes.len() > 64 {
        return Err("at most 64 kernel filter prefixes are supported".into());
    }

    let mut filter = FastFilter {
        pid: options.filter_pid,
        uid: options.filter_uid,
        rate_per_sec: options.kernel_rate,
        burst: options.kernel_burst,
        ..FastFilter::default()
    };
    let mut offset = 0usize;
    for prefix in &options.filter_prefixes {
        let bytes = prefix.as_bytes();
        if bytes.is_empty() {
            return Err("kernel filter prefix must not be empty".into());
        }
        if bytes.contains(&0) {
            return Err("kernel filter prefix must not contain NUL bytes".into());
        }
        if offset + bytes.len() > filter.prefix_data.len() {
            return Err("kernel filter prefixes exceed 4096 bytes".into());
        }
        let index = filter.prefix_count as usize;
        filter.prefixes[index] = FilterPrefix {
            offset: offset as u32,
            length: bytes.len() as u32,
        };
        filter.prefix_data[offset..offset + bytes.len()].copy_from_slice(bytes);
        offset += bytes.len();
        filter.prefix_count += 1;
    }
    Ok(Some(filter))
}

fn start_agent_socket(
    path: String,
    device: String,
    logger: &mut DiagnosticLogger,
) -> Result<Receiver<String>, String> {
    let socket_path = Path::new(&path).to_path_buf();
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o770));
    }
    if socket_path.exists() {
        fs::remove_file(&socket_path)
            .map_err(|error| format!("failed to remove stale socket {path}: {error}"))?;
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|error| format!("failed to bind {path}: {error}"))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
        .map_err(|error| format!("failed to chmod {path}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("failed to set nonblocking socket: {error}"))?;

    let (sender, receiver) = mpsc::channel();
    let thread_sender = sender.clone();
    let socket_label = path.clone();
    thread::Builder::new()
        .name("agentlens-agent-socket".into())
        .spawn(move || {
            let _ = thread_sender.send(format!("agent context socket listening on {socket_label}"));
            loop {
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_agent_connection(stream, &device, &thread_sender);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => {
                        let _ = thread_sender.send(format!("agent socket accept failed: {error}"));
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            let _ = fs::remove_file(&socket_path);
            let _ = thread_sender.send("agent context socket stopped".to_string());
        })
        .map_err(|error| format!("failed to spawn agent socket thread: {error}"))?;
    logger.info(&format!("agent context socket: {path}"));
    Ok(receiver)
}

fn handle_agent_connection(mut stream: UnixStream, device: &str, sender: &Sender<String>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let credentials = match peer_credentials(&stream) {
        Ok(credentials) if credentials.pid > 0 => credentials,
        Ok(_) => {
            let _ = write_agent_error(&mut stream, "invalid peer pid");
            return;
        }
        Err(error) => {
            let _ = write_agent_error(&mut stream, &format!("peer credentials failed: {error}"));
            return;
        }
    };
    let peer_pid = credentials.pid as u32;

    let mut input = [0u8; 4096];
    let count = match stream.read(&mut input) {
        Ok(0) => {
            let _ = write_agent_error(&mut stream, "empty request");
            return;
        }
        Ok(count) => count,
        Err(error) => {
            let _ = write_agent_error(&mut stream, &format!("read failed: {error}"));
            return;
        }
    };
    let message: AgentContextMessage = match serde_json::from_slice(&input[..count]) {
        Ok(message) => message,
        Err(error) => {
            let _ = write_agent_error(&mut stream, &format!("invalid JSON: {error}"));
            return;
        }
    };
    if let Some(pid) = message.pid {
        if pid != peer_pid {
            let _ = write_agent_error(&mut stream, "pid does not match SO_PEERCRED peer pid");
            return;
        }
    }
    let start_time = match process_start_time_ns(peer_pid) {
        Some(start_time) => start_time,
        None => {
            let _ = write_agent_error(&mut stream, "unable to resolve peer process start time");
            return;
        }
    };

    let result = match Driver::open_control(device) {
        Ok(driver) => {
            if message.correlation_id.is_some() {
                driver.update_proc_ctx(&ProcCtx {
                    pid: peer_pid,
                    flags: 0,
                    start_time,
                    agent_session_id: message.agent_session_id.unwrap_or(0),
                    correlation_id: message.correlation_id.unwrap_or(0),
                    conversation_id: message.conversation_id.unwrap_or(0),
                    tool_call_id: message.tool_call_id.unwrap_or(0),
                })
            } else {
                driver.set_agent_tag(&AgentTag {
                    pid: peer_pid,
                    reserved: 0,
                    start_time,
                    agent_session_id: message.agent_session_id.unwrap_or(0),
                    conversation_id: message.conversation_id.unwrap_or(0),
                    tool_call_id: message.tool_call_id.unwrap_or(0),
                })
            }
        }
        Err(error) => Err(error),
    };

    match result {
        Ok(()) => {
            let response = serde_json::json!({
                "ok": true,
                "pid": peer_pid,
                "start_time": start_time,
            });
            let _ = stream.write_all(format!("{response}\n").as_bytes());
            let _ = sender.send(format!(
                "agent context updated pid={peer_pid} uid={} start_time={start_time}",
                credentials.uid
            ));
        }
        Err(error) => {
            let _ = write_agent_error(&mut stream, &error.to_string());
            let _ = sender.send(format!(
                "agent context update failed pid={peer_pid}: {error}"
            ));
        }
    }
}

fn write_agent_error(stream: &mut UnixStream, error: &str) -> io::Result<()> {
    let response = serde_json::json!({"ok": false, "error": error});
    stream.write_all(format!("{response}\n").as_bytes())
}

fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut credentials = PeerCredentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<PeerCredentials>() as u32;
    // SAFETY: all pointers reference valid writable stack memory and the fd is
    // owned by `stream` for the duration of the call.
    let result = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut credentials as *mut PeerCredentials).cast::<c_void>(),
            &mut length,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if length < std::mem::size_of::<PeerCredentials>() as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SO_PEERCRED response",
        ));
    }
    Ok(credentials)
}

fn parse_options() -> Result<Options, String> {
    let mut options = Options {
        device: DEFAULT_DEVICE.to_string(),
        output: None,
        alerts: None,
        log: None,
        rules: None,
        mask: u64::MAX,
        file_event_limit: DEFAULT_FILE_EVENT_LIMIT,
        agent_socket: Some(DEFAULT_AGENT_SOCKET.to_string()),
        journald: false,
        queue_capacity: DEFAULT_QUEUE_CAPACITY,
        filter_pid: 0,
        filter_uid: 0,
        kernel_rate: 0,
        kernel_burst: 0,
        filter_prefixes: Vec::new(),
    };
    let mut args = env::args().skip(1);

    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--device" => {
                options.device = args
                    .next()
                    .ok_or_else(|| "--device requires a value".to_string())?;
            }
            "--output" => {
                options.output = Some(
                    args.next()
                        .ok_or_else(|| "--output requires a value".to_string())?,
                );
            }
            "--alerts" => {
                options.alerts = Some(
                    args.next()
                        .ok_or_else(|| "--alerts requires a value".to_string())?,
                );
            }
            "--log" => {
                options.log = Some(
                    args.next()
                        .ok_or_else(|| "--log requires a value".to_string())?,
                );
            }
            "--rules" => {
                options.rules = Some(
                    args.next()
                        .ok_or_else(|| "--rules requires a value".to_string())?,
                );
            }
            "--mask" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--mask requires a value".to_string())?;
                options.mask = parse_u64(&value)?;
            }
            "--file-event-limit" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--file-event-limit requires a value".to_string())?;
                options.file_event_limit = parse_u64(&value)?;
            }
            "--agent-socket" => {
                options.agent_socket = Some(
                    args.next()
                        .ok_or_else(|| "--agent-socket requires a value".to_string())?,
                );
            }
            "--no-agent-socket" => options.agent_socket = None,
            "--journald" => options.journald = true,
            "--queue-capacity" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--queue-capacity requires a value".to_string())?;
                options.queue_capacity = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid queue capacity: {value}"))?
                    .max(1);
            }
            "--filter-pid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--filter-pid requires a value".to_string())?;
                options.filter_pid = u32::try_from(parse_u64(&value)?)
                    .map_err(|_| format!("invalid pid: {value}"))?;
            }
            "--filter-uid" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--filter-uid requires a value".to_string())?;
                options.filter_uid = u32::try_from(parse_u64(&value)?)
                    .map_err(|_| format!("invalid uid: {value}"))?;
            }
            "--kernel-rate" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--kernel-rate requires a value".to_string())?;
                options.kernel_rate = u32::try_from(parse_u64(&value)?)
                    .map_err(|_| format!("invalid kernel rate: {value}"))?;
            }
            "--kernel-burst" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--kernel-burst requires a value".to_string())?;
                options.kernel_burst = u32::try_from(parse_u64(&value)?)
                    .map_err(|_| format!("invalid kernel burst: {value}"))?;
            }
            "--filter-prefix" => {
                options.filter_prefixes.push(
                    args.next()
                        .ok_or_else(|| "--filter-prefix requires a value".to_string())?,
                );
            }
            "--help" | "-h" => {
                println!(
                    "agentlensd [--device PATH] [--output FILE] [--alerts FILE] [--log FILE] [--rules FILE] [--mask U64] [--file-event-limit N] [--queue-capacity N] [--journald] [--agent-socket PATH|--no-agent-socket] [--filter-pid N] [--filter-uid N] [--kernel-rate N] [--kernel-burst N] [--filter-prefix PREFIX]..."
                );
                process::exit(0);
            }
            value => return Err(format!("unknown argument: {value}")),
        }
    }
    if let (Some(output), Some(alerts)) = (options.output.as_deref(), options.alerts.as_deref()) {
        if output == alerts {
            return Err("--output and --alerts must use different files".into());
        }
    }
    if let Some(log) = options.log.as_deref() {
        if options.output.as_deref() == Some(log) {
            return Err("--log and --output must use different files".into());
        }
        if options.alerts.as_deref() == Some(log) {
            return Err("--log and --alerts must use different files".into());
        }
    }
    Ok(options)
}

fn parse_u64(value: &str) -> Result<u64, String> {
    if let Some(hex) = value.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid number: {value}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| format!("invalid number: {value}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentlenslinux::model::{AttrValue, EVENT_FILE_CREATE, EVENT_FILE_WRITE};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    struct CaptureSink {
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl Sink for CaptureSink {
        fn write_line(&mut self, _kind: SinkKind, line: &str) -> io::Result<()> {
            self.lines.lock().unwrap().push(line.to_string());
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_event(sequence: u64, event_type: u32) -> Event {
        Event {
            record_flags: 0,
            source_probe: 1,
            sequence,
            timestamp_realtime_ns: 1,
            timestamp_monotonic_ns: 2,
            pid: 10,
            tgid: 10,
            tid: 10,
            ppid: 1,
            uid: 0,
            gid: 0,
            start_time: 3,
            event_type,
            payload_bytes: 0,
            session_id: 0,
            correlation_id: 0,
            conversation_id: 0,
            tool_call_id: 0,
            attrs: BTreeMap::new(),
        }
    }

    fn base_options() -> Options {
        Options {
            device: DEFAULT_DEVICE.into(),
            output: None,
            alerts: None,
            log: None,
            rules: None,
            mask: u64::MAX,
            file_event_limit: DEFAULT_FILE_EVENT_LIMIT,
            agent_socket: None,
            journald: false,
            queue_capacity: 8,
            filter_pid: 0,
            filter_uid: 0,
            kernel_rate: 0,
            kernel_burst: 0,
            filter_prefixes: Vec::new(),
        }
    }

    #[test]
    fn file_event_limiter_reports_sampling() {
        let mut limiter = FileEventLimiter {
            rate: 0.000001,
            capacity: 1.0,
            tokens: 0.0,
            last: Instant::now(),
            pending_report: 0,
            total_sampled_out: 0,
        };
        assert!(!limiter.allow());
        assert!(!limiter.allow());
        assert_eq!(limiter.total_sampled_out, 2);
        assert_eq!(limiter.take_report(), Some(2));
        assert_eq!(limiter.take_report(), None);
    }

    #[test]
    fn samples_high_volume_file_events_only() {
        assert!(is_sampled_file_event(EVENT_FILE_OPEN));
        assert!(is_sampled_file_event(EVENT_FILE_WRITE));
        assert!(is_sampled_file_event(EVENT_FILE_READ));
        assert!(!is_sampled_file_event(EVENT_FILE_CREATE));
        assert!(!is_sampled_file_event(EVENT_FILE_OPEN + 100));
    }

    #[test]
    fn reorder_buffer_pops_in_sequence_order() {
        let mut reorder = ReorderBuffer::new();
        reorder.push(test_event(3, EVENT_FILE_WRITE));
        reorder.push(test_event(1, EVENT_FILE_WRITE));
        reorder.push(test_event(2, EVENT_FILE_WRITE));
        assert_eq!(reorder.len(), 3);
        assert_eq!(reorder.first_sequence(), Some(1));
        assert_eq!(reorder.pop_first().unwrap().sequence, 1);
        assert_eq!(reorder.pop_sequence(2).unwrap().sequence, 2);
        assert_eq!(reorder.pop_first().unwrap().sequence, 3);
        assert!(reorder.pop_first().is_none());
    }

    #[test]
    fn builds_fast_filter_without_overflow() {
        let mut options = base_options();
        options.filter_pid = 123;
        options.kernel_rate = 1000;
        options.kernel_burst = 500;
        options.filter_prefixes = vec!["/etc/".into(), "/usr/bin/".into()];
        let filter = build_fast_filter(&options).unwrap().unwrap();
        assert_eq!(filter.pid, 123);
        assert_eq!(filter.prefix_count, 2);
        assert_eq!(&filter.prefix_data[..5], b"/etc/");
    }

    #[test]
    fn rejects_rate_without_burst() {
        let mut options = base_options();
        options.kernel_rate = 1000;
        assert!(build_fast_filter(&options).is_err());
    }

    #[test]
    fn peer_credentials_resolve_current_process() {
        let (left, _right) = UnixStream::pair().unwrap();
        let credentials = peer_credentials(&left).unwrap();
        assert_eq!(credentials.pid, process::id() as i32);
    }

    #[test]
    fn rule_stamp_detects_size_change() {
        let dir = env::temp_dir().join(format!("agentlens-rules-stamp-{}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.yaml");
        fs::write(&path, "version: 1\nrules: []\n").unwrap();
        let first = rule_file_stamp(Some(path.to_str().unwrap())).unwrap();
        fs::write(&path, "version: 1\nrules: []\n# changed\n").unwrap();
        let second = rule_file_stamp(Some(path.to_str().unwrap())).unwrap();
        assert_ne!(first, second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reorder_does_not_change_other_event_fields() {
        let mut event = test_event(7, EVENT_FILE_WRITE);
        event
            .attrs
            .insert("path".into(), AttrValue::Text("/tmp/agentlens-test".into()));
        assert_eq!(
            event.attrs.get("path"),
            Some(&AttrValue::Text("/tmp/agentlens-test".into()))
        );
    }

    #[test]
    fn reorder_waits_for_ring_drain_and_preserves_all_events() {
        let host = HostInfo::detect();
        let mut reorder = ReorderBuffer::new();
        for sequence in [101, 99, 100, 102] {
            reorder.push(test_event(sequence, EVENT_FILE_WRITE));
        }
        let mut last_sequence = None;
        let mut id_generator = EventIdGenerator::new();
        let mut tracker = ProcessTracker::new(false);
        let mut rules = RuleEngine::new();
        let mut limiter = FileEventLimiter::new(500);
        let sinks = SinkPool::new(8);
        let mut logger = DiagnosticLogger::open(None).unwrap();

        drain_reorder(
            &mut reorder,
            &mut last_sequence,
            false,
            10,
            &host,
            &mut id_generator,
            &mut tracker,
            &mut rules,
            &mut limiter,
            &sinks,
            &mut logger,
        )
        .unwrap();
        assert_eq!(last_sequence, None);
        assert_eq!(reorder.len(), 4);

        drain_reorder(
            &mut reorder,
            &mut last_sequence,
            true,
            10,
            &host,
            &mut id_generator,
            &mut tracker,
            &mut rules,
            &mut limiter,
            &sinks,
            &mut logger,
        )
        .unwrap();
        assert_eq!(last_sequence, Some(102));
        assert_eq!(reorder.len(), 0);
    }

    #[test]
    fn reorder_emits_gap_only_when_driver_reports_all_rings_drained() {
        let host = HostInfo::detect();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let mut sinks = SinkPool::new(8);
        sinks
            .add_sink(
                "capture",
                SINK_MASK_ALL,
                8,
                Box::new(CaptureSink {
                    lines: Arc::clone(&captured),
                }),
            )
            .unwrap();
        let mut reorder = ReorderBuffer::new();
        for sequence in [10, 13, 14] {
            reorder.push(test_event(sequence, EVENT_FILE_WRITE));
        }
        let mut last_sequence = None;
        let mut id_generator = EventIdGenerator::new();
        let mut tracker = ProcessTracker::new(false);
        let mut rules = RuleEngine::new();
        let mut limiter = FileEventLimiter::new(500);
        let mut logger = DiagnosticLogger::open(None).unwrap();
        drain_reorder(
            &mut reorder,
            &mut last_sequence,
            true,
            10,
            &host,
            &mut id_generator,
            &mut tracker,
            &mut rules,
            &mut limiter,
            &sinks,
            &mut logger,
        )
        .unwrap();
        assert_eq!(last_sequence, Some(14));
        let stats = sinks.shutdown();
        assert_eq!(stats[0].delivered, 1);
        let lines = captured.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"event_type\":\"telemetry.gap\""));
        assert!(lines[0].contains("\"missing\":2"));
    }
}
