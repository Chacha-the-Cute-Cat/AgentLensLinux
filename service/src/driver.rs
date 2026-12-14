use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

const AGL_IOC_MAGIC: u8 = b'A';
const IOC_WRITE: u64 = 1;
const IOC_READ: u64 = 2;
const O_NONBLOCK: i32 = 0o4000;
const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const EINTR: i32 = 4;
const MAX_PROBES: usize = 40;
const MAX_FILTER_PREFIXES: usize = 64;
const FILTER_PREFIX_BYTES: usize = 4096;

const fn ioc(direction: u64, magic: u8, number: u8, size: usize) -> u64 {
    (direction << 30) | ((size as u64) << 16) | ((magic as u64) << 8) | number as u64
}

const AGL_IOC_GET_VERSION: u64 = ioc(IOC_READ, AGL_IOC_MAGIC, 0x00, 80);
const AGL_IOC_GET_STATS: u64 = ioc(IOC_READ, AGL_IOC_MAGIC, 0x01, 96);
const AGL_IOC_GET_PROBES: u64 = ioc(IOC_READ, AGL_IOC_MAGIC, 0x02, 3208);
const AGL_IOC_SET_EVENT_MASK: u64 = ioc(IOC_WRITE, AGL_IOC_MAGIC, 0x10, 8);
const AGL_IOC_LOAD_FAST_FILTER: u64 = ioc(IOC_WRITE, AGL_IOC_MAGIC, 0x11, 4640);
const AGL_IOC_CLEAR_FAST_FILTER: u64 = ioc(0, AGL_IOC_MAGIC, 0x12, 0);
const AGL_IOC_UPDATE_PROC_CTX: u64 = ioc(IOC_WRITE, AGL_IOC_MAGIC, 0x21, 48);
const AGL_IOC_SET_AGENT_TAG: u64 = ioc(IOC_WRITE, AGL_IOC_MAGIC, 0x22, 40);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VersionInfo {
    pub protocol_version: u32,
    pub abi_version: u32,
    pub hook_count: u32,
    pub event_count: u32,
    pub kernel_release: [u8; 64],
}

impl Default for VersionInfo {
    fn default() -> Self {
        Self {
            protocol_version: 0,
            abi_version: 0,
            hook_count: 0,
            event_count: 0,
            kernel_release: [0; 64],
        }
    }
}

impl VersionInfo {
    pub fn kernel_release(&self) -> String {
        let length = self
            .kernel_release
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.kernel_release.len());
        String::from_utf8_lossy(&self.kernel_release[..length]).into_owned()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub produced: u64,
    pub consumed: u64,
    pub dropped: u64,
    pub bytes_used: u64,
    pub bytes_total: u64,
    pub owner_active: u32,
    pub reserved: u32,
    pub produced_critical: u64,
    pub produced_normal: u64,
    pub dropped_critical: u64,
    pub dropped_normal: u64,
    pub filtered: u64,
    pub rate_limited: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProbeInfo {
    pub id: u32,
    pub result: i32,
    pub active: u32,
    pub flags: u32,
    pub symbol: [u8; 64],
}

impl ProbeInfo {
    pub const FLAG_PRIMARY: u32 = 1;
    pub const FLAG_FALLBACK: u32 = 2;
}

impl Default for ProbeInfo {
    fn default() -> Self {
        Self {
            id: 0,
            result: 0,
            active: 0,
            flags: 0,
            symbol: [0; 64],
        }
    }
}

impl ProbeInfo {
    pub fn symbol(&self) -> String {
        let length = self.symbol.iter().position(|byte| *byte == 0).unwrap_or(64);
        String::from_utf8_lossy(&self.symbol[..length]).into_owned()
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProbeBatch {
    pub count: u32,
    pub reserved: u32,
    pub probes: [ProbeInfo; MAX_PROBES],
}

impl Default for ProbeBatch {
    fn default() -> Self {
        Self {
            count: 0,
            reserved: 0,
            probes: [ProbeInfo::default(); MAX_PROBES],
        }
    }
}

#[repr(C)]
struct EventMask {
    mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct FilterPrefix {
    pub offset: u32,
    pub length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FastFilter {
    pub event_mask: u64,
    pub pid: u32,
    pub uid: u32,
    pub rate_per_sec: u32,
    pub burst: u32,
    pub prefix_count: u32,
    pub reserved: u32,
    pub prefixes: [FilterPrefix; MAX_FILTER_PREFIXES],
    pub prefix_data: [u8; FILTER_PREFIX_BYTES],
}

impl Default for FastFilter {
    fn default() -> Self {
        Self {
            event_mask: 0,
            pid: 0,
            uid: 0,
            rate_per_sec: 0,
            burst: 0,
            prefix_count: 0,
            reserved: 0,
            prefixes: [FilterPrefix::default(); MAX_FILTER_PREFIXES],
            prefix_data: [0; FILTER_PREFIX_BYTES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcCtx {
    pub pid: u32,
    pub flags: u32,
    pub start_time: u64,
    pub agent_session_id: u64,
    pub correlation_id: u64,
    pub conversation_id: u64,
    pub tool_call_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AgentTag {
    pub pid: u32,
    pub reserved: u32,
    pub start_time: u64,
    pub agent_session_id: u64,
    pub conversation_id: u64,
    pub tool_call_id: u64,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollStatus {
    pub readable: bool,
    pub error: bool,
    pub hangup: bool,
}

impl PollStatus {
    pub fn disconnected(self) -> bool {
        self.error || self.hangup
    }
}

const _: () = assert!(std::mem::size_of::<VersionInfo>() == 80);
const _: () = assert!(std::mem::size_of::<Stats>() == 96);
const _: () = assert!(std::mem::size_of::<ProbeInfo>() == 80);
const _: () = assert!(std::mem::size_of::<ProbeBatch>() == 3208);
const _: () = assert!(std::mem::size_of::<EventMask>() == 8);
const _: () = assert!(std::mem::size_of::<FastFilter>() == 4640);
const _: () = assert!(std::mem::size_of::<ProcCtx>() == 48);
const _: () = assert!(std::mem::size_of::<AgentTag>() == 40);

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
}

pub struct Driver {
    file: File,
}

impl Driver {
    pub fn open(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)?;
        Ok(Self { file })
    }

    pub fn open_control(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .custom_flags(O_NONBLOCK)
            .open(path)?;
        Ok(Self { file })
    }

    fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    pub fn version(&self) -> io::Result<VersionInfo> {
        let mut info = VersionInfo::default();
        let result = unsafe { ioctl(self.fd(), AGL_IOC_GET_VERSION, &mut info) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(info)
        }
    }

    pub fn stats(&self) -> io::Result<Stats> {
        let mut stats = Stats::default();
        let result = unsafe { ioctl(self.fd(), AGL_IOC_GET_STATS, &mut stats) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(stats)
        }
    }

    pub fn probes(&self) -> io::Result<ProbeBatch> {
        let mut batch = ProbeBatch::default();
        let result = unsafe { ioctl(self.fd(), AGL_IOC_GET_PROBES, &mut batch) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(batch)
        }
    }

    pub fn set_event_mask(&self, mask: u64) -> io::Result<()> {
        let mut request = EventMask { mask };
        let result = unsafe { ioctl(self.fd(), AGL_IOC_SET_EVENT_MASK, &mut request) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn load_fast_filter(&self, filter: &FastFilter) -> io::Result<()> {
        let result = unsafe { ioctl(self.fd(), AGL_IOC_LOAD_FAST_FILTER, filter) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn clear_fast_filter(&self) -> io::Result<()> {
        let result = unsafe { ioctl(self.fd(), AGL_IOC_CLEAR_FAST_FILTER) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn update_proc_ctx(&self, context: &ProcCtx) -> io::Result<()> {
        let result = unsafe { ioctl(self.fd(), AGL_IOC_UPDATE_PROC_CTX, context) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn set_agent_tag(&self, tag: &AgentTag) -> io::Result<()> {
        let result = unsafe { ioctl(self.fd(), AGL_IOC_SET_AGENT_TAG, tag) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn poll(&self, timeout_ms: i32) -> io::Result<PollStatus> {
        let mut descriptor = PollFd {
            fd: self.fd(),
            events: POLLIN,
            revents: 0,
        };

        loop {
            let result = unsafe { poll(&mut descriptor, 1, timeout_ms) };
            if result >= 0 {
                return Ok(PollStatus {
                    readable: result > 0 && (descriptor.revents & POLLIN) != 0,
                    error: result > 0 && (descriptor.revents & (POLLERR | POLLNVAL)) != 0,
                    hangup: result > 0 && (descriptor.revents & POLLHUP) != 0,
                });
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(error);
        }
    }

    pub fn read_events(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}
