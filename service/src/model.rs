use serde::Serialize;
use serde_json::Value as JsonValue;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PROTOCOL_VERSION: u16 = 2;
pub const EVENT_SCHEMA: &str = "agentlens.event.v1";
pub const ALERT_SCHEMA: &str = "agentlens.alert.v1";
pub const PROBE_VERSION: u32 = 1;

pub const MAX_RECORD_SIZE: usize = 1024;
pub const RECORD_EVENT: u16 = 1;
pub const RECORD_HEADER_LEN: usize = 24;
pub const EVENT_HEADER_LEN: usize = 88;
pub const ATTR_HEADER_LEN: usize = 8;
pub const MIN_RECORD_LEN: usize = RECORD_HEADER_LEN + EVENT_HEADER_LEN;

pub const EVENT_PROCESS_CREATE: u32 = 1;
pub const EVENT_THREAD_CREATE: u32 = 2;
pub const EVENT_PROCESS_EXEC: u32 = 3;
pub const EVENT_THREAD_EXIT: u32 = 4;
pub const EVENT_FILE_OPEN: u32 = 5;
pub const EVENT_FILE_WRITE: u32 = 6;
pub const EVENT_IMAGE_ELF: u32 = 7;
pub const EVENT_IMAGE_MPROTECT: u32 = 8;
pub const EVENT_NET_CONNECT: u32 = 9;
pub const EVENT_NET_FLOW_STATE: u32 = 10;
pub const EVENT_FILE_CREATE: u32 = 11;
pub const EVENT_FILE_READ: u32 = 12;
pub const EVENT_FILE_RENAME: u32 = 13;
pub const EVENT_FILE_DELETE: u32 = 14;
pub const EVENT_FILE_CHMOD: u32 = 15;
pub const EVENT_FILE_CHOWN: u32 = 16;
pub const EVENT_FILE_MOUNT: u32 = 17;
pub const EVENT_NET_BIND: u32 = 18;
pub const EVENT_NET_ACCEPT: u32 = 19;
pub const EVENT_NET_UDP: u32 = 20;
pub const EVENT_NET_DNS: u32 = 21;
pub const EVENT_IMAGE_MEMFD: u32 = 22;
pub const EVENT_IMAGE_MODULE: u32 = 23;
pub const EVENT_CREDENTIAL_CHANGE: u32 = 24;
pub const EVENT_PTRACE: u32 = 25;

pub const ATTR_COMM: u16 = 1;
pub const ATTR_PATH: u16 = 2;
pub const ATTR_NAME: u16 = 3;
pub const ATTR_INODE: u16 = 4;
pub const ATTR_DEV: u16 = 5;
pub const ATTR_MODE: u16 = 6;
pub const ATTR_FLAGS: u16 = 7;
pub const ATTR_LENGTH: u16 = 8;
pub const ATTR_OFFSET: u16 = 9;
pub const ATTR_RESULT: u16 = 10;
pub const ATTR_LOCAL_ADDR: u16 = 11;
pub const ATTR_REMOTE_ADDR: u16 = 12;
pub const ATTR_LOCAL_PORT: u16 = 13;
pub const ATTR_REMOTE_PORT: u16 = 14;
pub const ATTR_PROTOCOL: u16 = 15;
pub const ATTR_FAMILY: u16 = 16;
pub const ATTR_STATE: u16 = 17;
pub const ATTR_OLD_PATH: u16 = 18;
pub const ATTR_NEW_PATH: u16 = 19;
pub const ATTR_TARGET_PID: u16 = 20;
pub const ATTR_REQUEST: u16 = 21;
pub const ATTR_OLD_UID: u16 = 22;
pub const ATTR_NEW_UID: u16 = 23;
pub const ATTR_OLD_GID: u16 = 24;
pub const ATTR_NEW_GID: u16 = 25;
pub const ATTR_OLD_CAPS: u16 = 26;
pub const ATTR_NEW_CAPS: u16 = 27;
pub const ATTR_BYTES: u16 = 28;
pub const ATTR_ACCESS_MASK: u16 = 29;
pub const ATTR_DNS_NAME: u16 = 30;
pub const ATTR_MOUNT_TYPE: u16 = 31;

#[derive(Debug, Clone, PartialEq)]
pub enum AttrValue {
    Unsigned(u64),
    Signed(i64),
    Text(String),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub record_flags: u32,
    pub source_probe: u32,
    pub sequence: u64,
    pub timestamp_realtime_ns: u64,
    pub timestamp_monotonic_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub start_time: u64,
    pub event_type: u32,
    pub payload_bytes: u32,
    pub session_id: u64,
    pub correlation_id: u64,
    pub conversation_id: u64,
    pub tool_call_id: u64,
    pub attrs: BTreeMap<String, AttrValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostInfo {
    pub hostname: String,
    pub boot_id: String,
    pub kernel: String,
    pub architecture: String,
}

impl HostInfo {
    pub fn detect() -> Self {
        Self {
            hostname: read_trimmed("/proc/sys/kernel/hostname").unwrap_or_else(|| "unknown".into()),
            boot_id: read_trimmed("/proc/sys/kernel/random/boot_id")
                .unwrap_or_else(|| "unknown".into()),
            kernel: read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".into()),
            architecture: std::env::consts::ARCH.to_string(),
        }
    }

    #[cfg(test)]
    pub fn test_host() -> Self {
        Self {
            hostname: "ubuntu-lab".into(),
            boot_id: "00000000-0000-0000-0000-000000000000".into(),
            kernel: "6.8.0-149-generic".into(),
            architecture: "x86_64".into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EventContext {
    pub event_id: String,
    pub exe: Option<String>,
    pub argv: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventTime {
    pub realtime_ns: u64,
    pub monotonic_ns: u64,
    pub utc: String,
}

impl Event {
    pub fn raw_event_type_name(&self) -> &'static str {
        event_type_name(self.event_type)
    }

    pub fn event_type_name(&self) -> &'static str {
        self.raw_event_type_name()
    }

    pub fn normalized_event_type(&self) -> String {
        match self.event_type {
            EVENT_THREAD_EXIT if self.tid == self.tgid => "process.exit".to_string(),
            EVENT_NET_FLOW_STATE => match self.attr_u64("state") {
                Some(1) => "net.flow_established".to_string(),
                Some(7) | Some(8) => "net.flow_closed".to_string(),
                _ => "net.flow_state".to_string(),
            },
            _ => self.raw_event_type_name().to_string(),
        }
    }

    pub fn attr_u64(&self, name: &str) -> Option<u64> {
        match self.attrs.get(name) {
            Some(AttrValue::Unsigned(value)) => Some(*value),
            Some(AttrValue::Signed(value)) => u64::try_from(*value).ok(),
            _ => None,
        }
    }

    pub fn attr_i64(&self, name: &str) -> Option<i64> {
        match self.attrs.get(name) {
            Some(AttrValue::Signed(value)) => Some(*value),
            Some(AttrValue::Unsigned(value)) => i64::try_from(*value).ok(),
            _ => None,
        }
    }

    pub fn attr_text(&self, name: &str) -> Option<&str> {
        match self.attrs.get(name) {
            Some(AttrValue::Text(value)) => Some(value),
            _ => None,
        }
    }

    pub fn attr_ip(&self, name: &str) -> Option<IpAddr> {
        let bytes = match self.attrs.get(name) {
            Some(AttrValue::Bytes(value)) => value.as_slice(),
            _ => return None,
        };
        let family = self.attr_u64("family").unwrap_or(0);
        match (family, bytes.len()) {
            (2, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ))),
            (10, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            (_, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            ))),
            (_, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        }
    }

    pub fn format_ip(&self, name: &str) -> Option<String> {
        self.attr_ip(name).map(|ip| ip.to_string())
    }

    pub fn to_json(&self, ctx: &EventContext, host: &HostInfo) -> String {
        let event_type = self.normalized_event_type();
        let comm = self.attr_text("comm");
        let exe = ctx.exe.as_deref().or_else(|| {
            if self.event_type == EVENT_PROCESS_EXEC {
                self.attr_text("path")
            } else {
                None
            }
        });
        let process = ProcessLog {
            pid: self.pid,
            tgid: self.tgid,
            tid: self.tid,
            ppid: self.ppid,
            uid: self.uid,
            gid: self.gid,
            start_time: self.start_time,
            comm,
            exe,
            argv: ctx.argv.as_deref(),
            agent_session_id: self.session_id,
            correlation_id: self.correlation_id,
            conversation_id: self.conversation_id,
            tool_call_id: self.tool_call_id,
        };

        let mut consumed: Vec<&str> = vec!["comm", "result"];
        let file = match self.event_type {
            EVENT_FILE_OPEN | EVENT_FILE_WRITE | EVENT_FILE_READ | EVENT_FILE_CREATE
            | EVENT_FILE_DELETE | EVENT_FILE_CHMOD | EVENT_FILE_CHOWN | EVENT_FILE_MOUNT
            | EVENT_FILE_RENAME => {
                consumed.extend([
                    "path",
                    "old_path",
                    "new_path",
                    "flags",
                    "offset",
                    "length",
                    "inode",
                    "dev",
                    "mode",
                    "new_uid",
                    "new_gid",
                    "mount_type",
                ]);
                let result = self.attr_i64("result");
                Some(FileLog {
                    path: self.attr_text("path"),
                    old_path: self.attr_text("old_path"),
                    new_path: self.attr_text("new_path"),
                    flags: self.attr_u64("flags"),
                    offset: self.attr_u64("offset"),
                    length: self.attr_u64("length"),
                    bytes_written: if self.event_type == EVENT_FILE_WRITE {
                        result.filter(|value| *value >= 0).map(|value| value as u64)
                    } else {
                        None
                    },
                    bytes_read: if self.event_type == EVENT_FILE_READ {
                        result.filter(|value| *value >= 0).map(|value| value as u64)
                    } else {
                        None
                    },
                    inode: self.attr_u64("inode"),
                    dev: self.attr_u64("dev"),
                    mode: self.attr_u64("mode"),
                    uid: self.attr_u64("new_uid"),
                    gid: self.attr_u64("new_gid"),
                    mount_type: self.attr_text("mount_type"),
                })
            }
            _ => None,
        };

        let image = match self.event_type {
            EVENT_IMAGE_ELF | EVENT_IMAGE_MPROTECT | EVENT_IMAGE_MEMFD | EVENT_IMAGE_MODULE => {
                consumed.extend(["path", "name", "flags"]);
                Some(ImageLog {
                    path: self.attr_text("path"),
                    name: self.attr_text("name"),
                    prot: if self.event_type == EVENT_IMAGE_MPROTECT {
                        self.attr_u64("flags")
                    } else {
                        None
                    },
                    flags: if matches!(self.event_type, EVENT_IMAGE_MEMFD | EVENT_IMAGE_MODULE) {
                        self.attr_u64("flags")
                    } else {
                        None
                    },
                })
            }
            _ => None,
        };

        let network = match self.event_type {
            EVENT_NET_CONNECT | EVENT_NET_FLOW_STATE | EVENT_NET_BIND | EVENT_NET_ACCEPT
            | EVENT_NET_UDP | EVENT_NET_DNS => {
                consumed.extend([
                    "family",
                    "protocol",
                    "local_addr",
                    "local_port",
                    "remote_addr",
                    "remote_port",
                    "state",
                    "bytes",
                    "dns_name",
                ]);
                let state = self.attr_u64("state");
                Some(NetworkLog {
                    family: self.attr_u64("family"),
                    protocol: self.attr_u64("protocol"),
                    local_ip: self.format_ip("local_addr"),
                    local_port: self.attr_u64("local_port"),
                    remote_ip: self.format_ip("remote_addr"),
                    remote_port: self.attr_u64("remote_port"),
                    state,
                    state_name: state.and_then(tcp_state_name),
                    bytes: self.attr_u64("bytes"),
                    dns_name: self.attr_text("dns_name"),
                })
            }
            _ => None,
        };

        let credential = if self.event_type == EVENT_CREDENTIAL_CHANGE {
            consumed.extend([
                "old_uid", "new_uid", "old_gid", "new_gid", "old_caps", "new_caps",
            ]);
            Some(CredentialLog {
                old_uid: self.attr_u64("old_uid"),
                new_uid: self.attr_u64("new_uid"),
                old_gid: self.attr_u64("old_gid"),
                new_gid: self.attr_u64("new_gid"),
                old_caps: self.attr_u64("old_caps"),
                new_caps: self.attr_u64("new_caps"),
            })
        } else {
            None
        };

        let ptrace = if self.event_type == EVENT_PTRACE {
            consumed.extend(["target_pid", "request"]);
            Some(PtraceLog {
                target_pid: self.attr_u64("target_pid"),
                request: self.attr_u64("request"),
            })
        } else {
            None
        };

        if self.event_type == EVENT_PROCESS_EXEC {
            consumed.push("path");
        }

        let mut attributes = BTreeMap::new();
        for (key, value) in &self.attrs {
            if consumed.contains(&key.as_str()) {
                continue;
            }
            attributes.insert(key.clone(), attribute_to_json(self, key, value));
        }

        let log = EventLog {
            schema: EVENT_SCHEMA,
            event_id: &ctx.event_id,
            event_type: &event_type,
            sequence: self.sequence,
            flags: self.record_flags,
            host,
            time: EventTime {
                realtime_ns: self.timestamp_realtime_ns,
                monotonic_ns: self.timestamp_monotonic_ns,
                utc: format_utc_ns(self.timestamp_realtime_ns),
            },
            process,
            file,
            image,
            network,
            credential,
            ptrace,
            result: self.result_log(),
            source: SourceLog {
                probe: source_probe_name(self.source_probe),
                probe_id: self.source_probe,
                probe_version: PROBE_VERSION,
            },
            attributes,
        };
        serde_json::to_string(&log).expect("event serialization cannot fail")
    }

    fn result_log(&self) -> ResultLog {
        let raw = self.attr_i64("result");
        match self.event_type {
            EVENT_FILE_WRITE | EVENT_FILE_READ => ResultLog {
                errno: raw
                    .map(|value| if value < 0 { value } else { 0 })
                    .unwrap_or(0),
                exit_code: None,
            },
            EVENT_THREAD_EXIT => ResultLog {
                errno: 0,
                exit_code: raw,
            },
            _ => ResultLog {
                errno: raw.unwrap_or(0),
                exit_code: None,
            },
        }
    }
}

#[derive(Serialize)]
struct EventLog<'a> {
    schema: &'static str,
    event_id: &'a str,
    event_type: &'a str,
    sequence: u64,
    flags: u32,
    host: &'a HostInfo,
    time: EventTime,
    process: ProcessLog<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<FileLog<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<ImageLog<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<NetworkLog<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<CredentialLog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ptrace: Option<PtraceLog>,
    result: ResultLog,
    source: SourceLog<'a>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, JsonValue>,
}

#[derive(Serialize)]
struct ProcessLog<'a> {
    pid: u32,
    tgid: u32,
    tid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    start_time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    comm: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exe: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    argv: Option<&'a [String]>,
    agent_session_id: u64,
    correlation_id: u64,
    conversation_id: u64,
    tool_call_id: u64,
}

#[derive(Serialize)]
struct FileLog<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes_read: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dev: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mount_type: Option<&'a str>,
}

#[derive(Serialize)]
struct ImageLog<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prot: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    flags: Option<u64>,
}

#[derive(Serialize)]
struct NetworkLog<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    family: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_port: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_port: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_name: Option<&'a str>,
}

#[derive(Serialize)]
struct CredentialLog {
    #[serde(skip_serializing_if = "Option::is_none")]
    old_uid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_uid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_gid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_gid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    old_caps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_caps: Option<u64>,
}

#[derive(Serialize)]
struct PtraceLog {
    #[serde(skip_serializing_if = "Option::is_none")]
    target_pid: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<u64>,
}

#[derive(Serialize)]
struct ResultLog {
    errno: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<i64>,
}

#[derive(Serialize)]
struct SourceLog<'a> {
    probe: &'a str,
    probe_id: u32,
    probe_version: u32,
}

#[derive(Debug, Clone, Default)]
pub struct EventIdGenerator {
    last_ms: u64,
    random: u128,
}

const ULID_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RANDOM_80_MASK: u128 = (1u128 << 80) - 1;
const TIMESTAMP_48_MASK: u64 = (1u64 << 48) - 1;
static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

impl EventIdGenerator {
    pub fn new() -> Self {
        let mut seed = [0u8; 10];
        let random = match File::open("/dev/urandom") {
            Ok(mut file) => {
                if file.read_exact(&mut seed).is_ok() {
                    let mut value = 0u128;
                    for byte in seed {
                        value = (value << 8) | u128::from(byte);
                    }
                    value
                } else {
                    fallback_random_seed()
                }
            }
            Err(_) => fallback_random_seed(),
        };
        let random = random & RANDOM_80_MASK;
        Self {
            last_ms: 0,
            random: if random == 0 { 1 } else { random },
        }
    }

    pub fn next_id(&mut self) -> String {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| (duration.as_millis() as u64) & TIMESTAMP_48_MASK)
            .unwrap_or(0);
        if now_ms > self.last_ms {
            self.last_ms = now_ms;
        }
        self.random = (self.random.wrapping_add(1)) & RANDOM_80_MASK;
        let value = (u128::from(self.last_ms) << 80) | self.random;
        encode_ulid(value)
    }
}

fn fallback_random_seed() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = u128::from(FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed));
    nanos ^ (u128::from(std::process::id()) << 64) ^ counter
}

fn encode_ulid(value: u128) -> String {
    let mut output = String::with_capacity(26);
    for index in 0..26 {
        let shift = 125usize.saturating_sub(index * 5);
        let digit = ((value >> shift) & 0x1f) as usize;
        output.push(char::from(ULID_ALPHABET[digit]));
    }
    output
}

pub fn format_utc_ns(timestamp_ns: u64) -> String {
    let seconds = (timestamp_ns / 1_000_000_000) as i64;
    let nanos = timestamp_ns % 1_000_000_000;
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let hour = (second_of_day / 3_600) as u32;
    let minute = ((second_of_day % 3_600) / 60) as u32;
    let second = (second_of_day % 60) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let day_of_year = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
}

pub fn telemetry_gap_json(
    event_id: &str,
    host: &HostInfo,
    expected_sequence: u64,
    received_sequence: u64,
) -> String {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let missing = received_sequence.saturating_sub(expected_sequence);
    let value = serde_json::json!({
        "schema": EVENT_SCHEMA,
        "event_id": event_id,
        "event_type": "telemetry.gap",
        "sequence": expected_sequence,
        "flags": 1,
        "host": host,
        "time": {
            "realtime_ns": now_ns,
            "monotonic_ns": 0,
            "utc": format_utc_ns(now_ns),
        },
        "process": {
            "pid": 0,
            "tgid": 0,
            "tid": 0,
            "ppid": 0,
            "uid": 0,
            "gid": 0,
            "start_time": 0,
            "agent_session_id": 0,
            "correlation_id": 0,
            "conversation_id": 0,
            "tool_call_id": 0,
        },
        "result": { "errno": 0 },
        "gap": {
            "expected_sequence": expected_sequence,
            "received_sequence": received_sequence,
            "missing": missing,
        },
        "source": {
            "probe": "reader",
            "probe_id": 0,
            "probe_version": PROBE_VERSION,
        },
    });
    serde_json::to_string(&value).expect("gap serialization cannot fail")
}

pub fn source_probe_name(probe_id: u32) -> &'static str {
    match probe_id {
        1 => "process.create",
        2 => "process.exec",
        3 => "thread.exit",
        4 => "file.open",
        5 => "file.write",
        6 => "image.elf_exec",
        7 => "image.mprotect_exec",
        8 => "net.connect.ipv4",
        9 => "net.flow_state",
        10 => "file.read",
        11 => "file.rename",
        12 => "file.delete.unlink",
        13 => "file.chmod",
        14 => "file.chown",
        15 => "file.mount",
        16 => "net.bind.ipv4",
        17 => "net.accept",
        18 => "net.udp.connect.ipv4",
        19 => "net.connect.ipv6",
        20 => "image.memfd",
        21 => "image.module_load.finit",
        22 => "credential.change",
        23 => "system.ptrace",
        24 => "file.delete.rmdir",
        25 => "net.bind.ipv6",
        26 => "net.udp.connect.ipv6",
        27 => "net.udp.sendmsg",
        28 => "image.module_load.init",
        29 => "process.execveat",
        30 => "net.udp6.sendmsg",
        _ => "unknown",
    }
}

fn tcp_state_name(state: u64) -> Option<&'static str> {
    match state {
        1 => Some("established"),
        2 => Some("syn_sent"),
        3 => Some("syn_recv"),
        4 => Some("fin_wait1"),
        5 => Some("fin_wait2"),
        6 => Some("time_wait"),
        7 => Some("closed"),
        8 => Some("close_wait"),
        9 => Some("last_ack"),
        10 => Some("listen"),
        11 => Some("closing"),
        12 => Some("new_syn_recv"),
        _ => None,
    }
}

fn attribute_to_json(event: &Event, key: &str, value: &AttrValue) -> JsonValue {
    match value {
        AttrValue::Unsigned(number) => JsonValue::from(*number),
        AttrValue::Signed(number) => JsonValue::from(*number),
        AttrValue::Text(text) => JsonValue::String(text.clone()),
        AttrValue::Bytes(bytes) => {
            if key.ends_with("_addr") {
                if let Some(ip) = event.attr_ip(key) {
                    return JsonValue::String(ip.to_string());
                }
            }
            JsonValue::String(hex(bytes))
        }
    }
}

fn hex(value: &[u8]) -> String {
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value {
        write!(&mut output, "{byte:02x}").expect("String write");
    }
    output
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub fn event_type_name(event_type: u32) -> &'static str {
    match event_type {
        EVENT_PROCESS_CREATE => "process.create",
        EVENT_THREAD_CREATE => "thread.create",
        EVENT_PROCESS_EXEC => "process.exec",
        EVENT_THREAD_EXIT => "thread.exit",
        EVENT_FILE_OPEN => "file.open",
        EVENT_FILE_WRITE => "file.write",
        EVENT_IMAGE_ELF => "image.elf_exec",
        EVENT_IMAGE_MPROTECT => "image.mprotect_exec",
        EVENT_NET_CONNECT => "net.connect",
        EVENT_NET_FLOW_STATE => "net.flow_state",
        EVENT_FILE_CREATE => "file.create",
        EVENT_FILE_READ => "file.read",
        EVENT_FILE_RENAME => "file.rename",
        EVENT_FILE_DELETE => "file.delete",
        EVENT_FILE_CHMOD => "file.chmod",
        EVENT_FILE_CHOWN => "file.chown",
        EVENT_FILE_MOUNT => "file.mount",
        EVENT_NET_BIND => "net.bind",
        EVENT_NET_ACCEPT => "net.accept",
        EVENT_NET_UDP => "net.udp",
        EVENT_NET_DNS => "net.dns_query",
        EVENT_IMAGE_MEMFD => "image.memfd",
        EVENT_IMAGE_MODULE => "image.module_load",
        EVENT_CREDENTIAL_CHANGE => "credential.change",
        EVENT_PTRACE => "system.ptrace",
        _ => "unknown",
    }
}

pub fn parse_batch(data: &[u8]) -> Result<Vec<Event>, String> {
    let mut events = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        if data.len() - offset < RECORD_HEADER_LEN {
            return Err(format!("truncated record header at offset {offset}"));
        }
        let size = read_u32(data, offset)? as usize;
        if !(MIN_RECORD_LEN..=MAX_RECORD_SIZE).contains(&size) || (size & 7) != 0 {
            return Err(format!("invalid record size {size} at offset {offset}"));
        }
        if size > data.len() - offset {
            return Err(format!("truncated record at offset {offset}"));
        }
        let record = &data[offset..offset + size];
        if let Some(event) = parse_record(record)? {
            events.push(event);
        }
        offset += size;
    }
    Ok(events)
}

pub fn parse_record(record: &[u8]) -> Result<Option<Event>, String> {
    if record.len() < MIN_RECORD_LEN {
        return Err("record is shorter than the fixed headers".into());
    }
    let version = read_u16(record, 4)?;
    let record_type = read_u16(record, 6)?;
    if version != PROTOCOL_VERSION {
        return Err(format!("unsupported protocol version {version}"));
    }
    if record_type != RECORD_EVENT {
        return Ok(None);
    }

    let record_flags = read_u32(record, 8)?;
    let source_probe = read_u32(record, 12)?;
    let sequence = read_u64(record, 16)?;
    let event_base = RECORD_HEADER_LEN;
    let payload_size = read_u32(record, event_base + 52)? as usize;
    let event_end = MIN_RECORD_LEN
        .checked_add(payload_size)
        .ok_or_else(|| "payload size overflow".to_string())?;
    if event_end > record.len() {
        return Err("event payload exceeds record boundary".into());
    }

    let mut attrs = BTreeMap::new();
    let mut cursor = MIN_RECORD_LEN;
    while cursor < event_end {
        if event_end - cursor < ATTR_HEADER_LEN {
            return Err(format!("truncated attribute header at offset {cursor}"));
        }
        let attr_type = read_u16(record, cursor)?;
        let length = read_u32(record, cursor + 4)? as usize;
        let value_start = cursor + ATTR_HEADER_LEN;
        let value_end = value_start
            .checked_add(length)
            .ok_or_else(|| "attribute length overflow".to_string())?;
        if value_end > event_end {
            return Err(format!("attribute at offset {cursor} exceeds payload"));
        }
        if let Some(name) = attribute_name(attr_type) {
            let value = parse_attribute(record, attr_type, value_start, value_end)?;
            attrs.insert(name.to_string(), value);
        }
        let aligned = align8(value_end);
        if aligned <= cursor {
            return Err("attribute cursor did not advance".into());
        }
        cursor = aligned;
    }

    Ok(Some(Event {
        record_flags,
        source_probe,
        sequence,
        timestamp_realtime_ns: read_u64(record, event_base)?,
        timestamp_monotonic_ns: read_u64(record, event_base + 8)?,
        pid: read_u32(record, event_base + 16)?,
        tgid: read_u32(record, event_base + 20)?,
        tid: read_u32(record, event_base + 24)?,
        ppid: read_u32(record, event_base + 28)?,
        uid: read_u32(record, event_base + 32)?,
        gid: read_u32(record, event_base + 36)?,
        start_time: read_u64(record, event_base + 40)?,
        event_type: read_u32(record, event_base + 48)?,
        payload_bytes: payload_size as u32,
        session_id: read_u64(record, event_base + 56)?,
        correlation_id: read_u64(record, event_base + 64)?,
        conversation_id: read_u64(record, event_base + 72)?,
        tool_call_id: read_u64(record, event_base + 80)?,
        attrs,
    }))
}

fn parse_attribute(
    record: &[u8],
    attr_type: u16,
    value_start: usize,
    value_end: usize,
) -> Result<AttrValue, String> {
    let value = &record[value_start..value_end];
    match attr_type {
        ATTR_COMM | ATTR_PATH | ATTR_NAME | ATTR_OLD_PATH | ATTR_NEW_PATH | ATTR_DNS_NAME
        | ATTR_MOUNT_TYPE => {
            let bytes = value
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<_>>();
            Ok(AttrValue::Text(
                String::from_utf8_lossy(&bytes).into_owned(),
            ))
        }
        ATTR_INODE | ATTR_DEV | ATTR_LENGTH | ATTR_OFFSET | ATTR_OLD_UID | ATTR_NEW_UID
        | ATTR_OLD_GID | ATTR_NEW_GID | ATTR_OLD_CAPS | ATTR_NEW_CAPS | ATTR_BYTES => {
            if value_end - value_start < 8 {
                return Err("u64 attribute is too short".into());
            }
            Ok(AttrValue::Unsigned(read_u64(record, value_start)?))
        }
        ATTR_MODE | ATTR_FLAGS | ATTR_LOCAL_PORT | ATTR_REMOTE_PORT | ATTR_PROTOCOL
        | ATTR_FAMILY | ATTR_STATE | ATTR_TARGET_PID | ATTR_REQUEST | ATTR_ACCESS_MASK => {
            if value_end - value_start < 4 {
                return Err("u32 attribute is too short".into());
            }
            Ok(AttrValue::Unsigned(read_u32(record, value_start)? as u64))
        }
        ATTR_RESULT => {
            if value_end - value_start < 8 {
                return Err("s64 attribute is too short".into());
            }
            Ok(AttrValue::Signed(read_i64(record, value_start)?))
        }
        ATTR_LOCAL_ADDR | ATTR_REMOTE_ADDR => Ok(AttrValue::Bytes(value.to_vec())),
        _ => Ok(AttrValue::Bytes(value.to_vec())),
    }
}

fn attribute_name(attr_type: u16) -> Option<&'static str> {
    match attr_type {
        ATTR_COMM => Some("comm"),
        ATTR_PATH => Some("path"),
        ATTR_NAME => Some("name"),
        ATTR_INODE => Some("inode"),
        ATTR_DEV => Some("dev"),
        ATTR_MODE => Some("mode"),
        ATTR_FLAGS => Some("flags"),
        ATTR_LENGTH => Some("length"),
        ATTR_OFFSET => Some("offset"),
        ATTR_RESULT => Some("result"),
        ATTR_LOCAL_ADDR => Some("local_addr"),
        ATTR_REMOTE_ADDR => Some("remote_addr"),
        ATTR_LOCAL_PORT => Some("local_port"),
        ATTR_REMOTE_PORT => Some("remote_port"),
        ATTR_PROTOCOL => Some("protocol"),
        ATTR_FAMILY => Some("family"),
        ATTR_STATE => Some("state"),
        ATTR_OLD_PATH => Some("old_path"),
        ATTR_NEW_PATH => Some("new_path"),
        ATTR_TARGET_PID => Some("target_pid"),
        ATTR_REQUEST => Some("request"),
        ATTR_OLD_UID => Some("old_uid"),
        ATTR_NEW_UID => Some("new_uid"),
        ATTR_OLD_GID => Some("old_gid"),
        ATTR_NEW_GID => Some("new_gid"),
        ATTR_OLD_CAPS => Some("old_caps"),
        ATTR_NEW_CAPS => Some("new_caps"),
        ATTR_BYTES => Some("bytes"),
        ATTR_ACCESS_MASK => Some("access_mask"),
        ATTR_DNS_NAME => Some("dns_name"),
        ATTR_MOUNT_TYPE => Some("mount_type"),
        _ => None,
    }
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or_else(|| format!("short u16 at offset {offset}"))?
        .try_into()
        .expect("slice length checked");
    Ok(u16::from_ne_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes: [u8; 4] = data
        .get(offset..offset + 4)
        .ok_or_else(|| format!("short u32 at offset {offset}"))?
        .try_into()
        .expect("slice length checked");
    Ok(u32::from_ne_bytes(bytes))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let bytes: [u8; 8] = data
        .get(offset..offset + 8)
        .ok_or_else(|| format!("short u64 at offset {offset}"))?
        .try_into()
        .expect("slice length checked");
    Ok(u64::from_ne_bytes(bytes))
}

fn read_i64(data: &[u8], offset: usize) -> Result<i64, String> {
    Ok(read_u64(data, offset)? as i64)
}

#[cfg(test)]
fn format_address_attribute(key: &str, family: u64, value: &[u8]) -> String {
    if !key.ends_with("_addr") {
        return hex(value);
    }
    match (family, value.len()) {
        (2, 4) => Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string(),
        (10, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(value);
            Ipv6Addr::from(octets).to_string()
        }
        _ => hex(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn append_attr(record: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
        record.extend_from_slice(&attr_type.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&(value.len() as u32).to_ne_bytes());
        record.extend_from_slice(value);
        while (record.len() & 7) != 0 {
            record.push(0);
        }
    }

    fn append_u32(record: &mut Vec<u8>, attr_type: u16, value: u32) {
        append_attr(record, attr_type, &value.to_ne_bytes());
    }

    fn append_i64(record: &mut Vec<u8>, attr_type: u16, value: i64) {
        append_attr(record, attr_type, &value.to_ne_bytes());
    }

    fn sample_record() -> Vec<u8> {
        let mut record = vec![0u8; MIN_RECORD_LEN];
        record[4..6].copy_from_slice(&PROTOCOL_VERSION.to_ne_bytes());
        record[6..8].copy_from_slice(&RECORD_EVENT.to_ne_bytes());
        record[8..12].copy_from_slice(&1u32.to_ne_bytes());
        record[12..16].copy_from_slice(&2u32.to_ne_bytes());
        record[16..24].copy_from_slice(&42u64.to_ne_bytes());
        record[24..32].copy_from_slice(&100u64.to_ne_bytes());
        record[32..40].copy_from_slice(&90u64.to_ne_bytes());
        record[40..44].copy_from_slice(&123u32.to_ne_bytes());
        record[44..48].copy_from_slice(&123u32.to_ne_bytes());
        record[48..52].copy_from_slice(&123u32.to_ne_bytes());
        record[52..56].copy_from_slice(&1u32.to_ne_bytes());
        record[72..76].copy_from_slice(&EVENT_PROCESS_EXEC.to_ne_bytes());
        record[80..88].copy_from_slice(&7001u64.to_ne_bytes());
        record[88..96].copy_from_slice(&990012u64.to_ne_bytes());
        record[96..104].copy_from_slice(&33u64.to_ne_bytes());
        record[104..112].copy_from_slice(&44u64.to_ne_bytes());
        append_attr(&mut record, ATTR_COMM, b"tool\0");
        append_attr(&mut record, ATTR_PATH, b"/tmp/tool\0");
        append_i64(&mut record, ATTR_RESULT, 0);
        let payload = (record.len() - MIN_RECORD_LEN) as u32;
        record[76..80].copy_from_slice(&payload.to_ne_bytes());
        let size = record.len() as u32;
        record[0..4].copy_from_slice(&size.to_ne_bytes());
        record
    }

    fn network_record() -> Vec<u8> {
        let mut record = vec![0u8; MIN_RECORD_LEN];
        record[4..6].copy_from_slice(&PROTOCOL_VERSION.to_ne_bytes());
        record[6..8].copy_from_slice(&RECORD_EVENT.to_ne_bytes());
        record[16..24].copy_from_slice(&77u64.to_ne_bytes());
        record[72..76].copy_from_slice(&EVENT_NET_CONNECT.to_ne_bytes());
        append_u32(&mut record, ATTR_FAMILY, 2);
        append_u32(&mut record, ATTR_PROTOCOL, 6);
        append_attr(&mut record, ATTR_LOCAL_ADDR, &[10, 0, 0, 2]);
        append_attr(&mut record, ATTR_REMOTE_ADDR, &[1, 2, 3, 4]);
        append_u32(&mut record, ATTR_LOCAL_PORT, 40000);
        append_u32(&mut record, ATTR_REMOTE_PORT, 443);
        append_i64(&mut record, ATTR_RESULT, -115);
        let payload = (record.len() - MIN_RECORD_LEN) as u32;
        record[76..80].copy_from_slice(&payload.to_ne_bytes());
        let size = record.len() as u32;
        record[0..4].copy_from_slice(&size.to_ne_bytes());
        record
    }

    fn event(event_type: u32, attrs: Vec<(&str, AttrValue)>) -> Event {
        Event {
            record_flags: 0,
            source_probe: 1,
            sequence: 1,
            timestamp_realtime_ns: 1_700_000_000_000_000_000,
            timestamp_monotonic_ns: 1,
            pid: 10,
            tgid: 10,
            tid: 10,
            ppid: 1,
            uid: 0,
            gid: 0,
            start_time: 1,
            event_type,
            payload_bytes: 0,
            session_id: 1,
            correlation_id: 2,
            conversation_id: 3,
            tool_call_id: 4,
            attrs: attrs
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        }
    }

    #[test]
    fn rejects_truncated_batch() {
        assert!(parse_batch(&[0u8; 12]).is_err());
    }

    #[test]
    fn parses_event_and_attributes() {
        let events = parse_batch(&sample_record()).expect("sample record should parse");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type_name(), "process.exec");
        assert_eq!(events[0].session_id, 7001);
        assert_eq!(events[0].correlation_id, 990012);
        assert_eq!(events[0].conversation_id, 33);
        assert_eq!(events[0].tool_call_id, 44);
        let host = HostInfo::test_host();
        let ctx = EventContext {
            event_id: "01TESTEVENTID000000000000".into(),
            exe: Some("/tmp/tool".into()),
            argv: Some(vec!["/tmp/tool".into(), "--demo".into()]),
        };
        let json: Value = serde_json::from_str(&events[0].to_json(&ctx, &host)).unwrap();
        assert_eq!(json["schema"], EVENT_SCHEMA);
        assert_eq!(json["event_type"], "process.exec");
        assert_eq!(json["sequence"], 42);
        assert_eq!(json["process"]["pid"], 123);
        assert_eq!(json["process"]["agent_session_id"], 7001);
        assert_eq!(json["process"]["conversation_id"], 33);
        assert_eq!(json["source"]["probe"], "process.exec");
    }

    #[test]
    fn formats_ipv4_addresses() {
        assert_eq!(
            format_address_attribute("remote_addr", 2, &[127, 0, 0, 1]),
            "127.0.0.1"
        );
    }

    #[test]
    fn parses_network_tuple() {
        let events = parse_batch(&network_record()).expect("network record should parse");
        let event = &events[0];
        assert_eq!(event.format_ip("remote_addr").as_deref(), Some("1.2.3.4"));
        let host = HostInfo::test_host();
        let ctx = EventContext {
            event_id: "01TESTNETWORK000000000000".into(),
            ..Default::default()
        };
        let json: Value = serde_json::from_str(&event.to_json(&ctx, &host)).unwrap();
        assert_eq!(json["event_type"], "net.connect");
        assert_eq!(json["network"]["remote_ip"], "1.2.3.4");
        assert_eq!(json["network"]["remote_port"], 443);
        assert_eq!(json["result"]["errno"], -115);
    }

    #[test]
    fn normalizes_process_exit_and_tcp_flow_states() {
        let base = event(EVENT_THREAD_EXIT, Vec::new());
        assert_eq!(base.normalized_event_type(), "process.exit");
        let mut thread = base.clone();
        thread.tid = 11;
        assert_eq!(thread.normalized_event_type(), "thread.exit");
        let mut flow = event(
            EVENT_NET_FLOW_STATE,
            vec![("state", AttrValue::Unsigned(1))],
        );
        assert_eq!(flow.normalized_event_type(), "net.flow_established");
        flow.attrs.insert("state".into(), AttrValue::Unsigned(7));
        assert_eq!(flow.normalized_event_type(), "net.flow_closed");
        flow.attrs.insert("state".into(), AttrValue::Unsigned(2));
        assert_eq!(flow.normalized_event_type(), "net.flow_state");
    }

    #[test]
    fn serializes_new_event_groups() {
        let host = HostInfo::test_host();
        let ctx = EventContext {
            event_id: "01TESTNEWEVENT00000000000".into(),
            ..Default::default()
        };
        let rename = event(
            EVENT_FILE_RENAME,
            vec![
                ("old_path", AttrValue::Text("/tmp/a".into())),
                ("new_path", AttrValue::Text("/tmp/b".into())),
                ("result", AttrValue::Signed(0)),
            ],
        );
        let json: Value = serde_json::from_str(&rename.to_json(&ctx, &host)).unwrap();
        assert_eq!(json["event_type"], "file.rename");
        assert_eq!(json["file"]["old_path"], "/tmp/a");
        assert_eq!(json["file"]["new_path"], "/tmp/b");

        let credential = event(
            EVENT_CREDENTIAL_CHANGE,
            vec![
                ("old_uid", AttrValue::Unsigned(1000)),
                ("new_uid", AttrValue::Unsigned(0)),
                ("old_gid", AttrValue::Unsigned(1000)),
                ("new_gid", AttrValue::Unsigned(0)),
                ("old_caps", AttrValue::Unsigned(0)),
                ("new_caps", AttrValue::Unsigned(0x1ff)),
                ("result", AttrValue::Signed(0)),
            ],
        );
        let json: Value = serde_json::from_str(&credential.to_json(&ctx, &host)).unwrap();
        assert_eq!(json["event_type"], "credential.change");
        assert_eq!(json["credential"]["new_uid"], 0);
        assert_eq!(json["credential"]["new_caps"], 0x1ff);

        let ptrace = event(
            EVENT_PTRACE,
            vec![
                ("target_pid", AttrValue::Unsigned(123)),
                ("request", AttrValue::Unsigned(16)),
                ("result", AttrValue::Signed(0)),
            ],
        );
        let json: Value = serde_json::from_str(&ptrace.to_json(&ctx, &host)).unwrap();
        assert_eq!(json["event_type"], "system.ptrace");
        assert_eq!(json["ptrace"]["target_pid"], 123);
        assert_eq!(json["ptrace"]["request"], 16);
    }

    #[test]
    fn formats_utc_and_generates_unique_event_ids() {
        assert_eq!(format_utc_ns(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_utc_ns(86_400 * 1_000_000_000),
            "1970-01-02T00:00:00.000000000Z"
        );
        let mut generator = EventIdGenerator::new();
        let first = generator.next_id();
        let second = generator.next_id();
        assert_eq!(first.len(), 26);
        assert_eq!(second.len(), 26);
        assert_ne!(first, second);
    }
}
