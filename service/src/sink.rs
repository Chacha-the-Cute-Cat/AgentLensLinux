use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_LOG_BACKUPS: usize = 10;
pub const DEFAULT_QUEUE_CAPACITY: usize = 8192;

pub const SINK_MASK_EVENT: u8 = 1 << 0;
pub const SINK_MASK_ALERT: u8 = 1 << 1;
pub const SINK_MASK_ALL: u8 = SINK_MASK_EVENT | SINK_MASK_ALERT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    Event,
    Alert,
}

impl SinkKind {
    fn bit(self) -> u8 {
        match self {
            SinkKind::Event => SINK_MASK_EVENT,
            SinkKind::Alert => SINK_MASK_ALERT,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SinkKind::Event => "event",
            SinkKind::Alert => "alert",
        }
    }
}

pub trait Sink: Send {
    fn write_line(&mut self, kind: SinkKind, line: &str) -> io::Result<()>;
    fn flush(&mut self) -> io::Result<()>;
}

pub struct RotatingFile {
    path: PathBuf,
    file: File,
    size: u64,
    max_bytes: u64,
    max_backups: usize,
}

impl RotatingFile {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_with_limits(path, DEFAULT_MAX_LOG_BYTES, DEFAULT_LOG_BACKUPS)
    }

    pub fn open_with_limits(path: &Path, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        ensure_parent_dir(path).map_err(io::Error::other)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            file,
            size,
            max_bytes,
            max_backups,
        })
    }

    fn rotated_path(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    }

    fn rotate(&mut self) -> io::Result<()> {
        if self.max_backups == 0 {
            return Ok(());
        }
        let oldest = self.rotated_path(&format!(".{}.gz", self.max_backups));
        ignore_not_found(fs::remove_file(&oldest))?;

        for index in (1..self.max_backups).rev() {
            let source = self.rotated_path(&format!(".{index}.gz"));
            let destination = self.rotated_path(&format!(".{}.gz", index + 1));
            match fs::rename(&source, &destination) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }

        let plain_backup = self.rotated_path(".1");
        fs::rename(&self.path, &plain_backup)?;
        let new_file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;

        let compressed = self.rotated_path(".1.gz");
        if compress_file(&plain_backup, &compressed).is_ok() {
            let _ = fs::remove_file(&plain_backup);
        }

        self.file = new_file;
        self.size = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.max_bytes > 0
            && self.size > 0
            && self.size.saturating_add(buffer.len() as u64) > self.max_bytes
        {
            self.rotate()?;
        }
        let written = self.file.write(buffer)?;
        self.size = self.size.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn compress_file(source: &Path, destination: &Path) -> io::Result<()> {
    let mut input = File::open(source)?;
    let output = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(destination)?;
    let mut encoder = GzEncoder::new(output, Compression::default());
    io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

fn ignore_not_found(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() || parent.exists() {
        return Ok(());
    }
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    builder.mode(0o750);
    builder
        .create(parent)
        .map_err(|error| format!("failed to create {}: {error}", parent.display()))
}

pub struct JsonlSink {
    writer: Box<dyn Write + Send>,
}

impl JsonlSink {
    pub fn file(path: &Path, max_bytes: u64, max_backups: usize) -> io::Result<Self> {
        let file = RotatingFile::open_with_limits(path, max_bytes, max_backups)?;
        Ok(Self {
            writer: Box::new(file),
        })
    }

    pub fn stdout() -> Self {
        Self {
            writer: Box::new(io::stdout()),
        }
    }

    pub fn stderr() -> Self {
        Self {
            writer: Box::new(io::stderr()),
        }
    }
}

impl Sink for JsonlSink {
    fn write_line(&mut self, _kind: SinkKind, line: &str) -> io::Result<()> {
        self.writer.write_all(line.as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub struct JournaldSink {
    socket: UnixDatagram,
    identifier: String,
    priority: u8,
}

impl JournaldSink {
    pub fn open(identifier: &str) -> io::Result<Self> {
        let socket = UnixDatagram::unbound()?;
        socket.connect("/run/systemd/journal/socket")?;
        Ok(Self {
            socket,
            identifier: identifier.to_string(),
            priority: 4,
        })
    }
}

pub fn journald_datagram(identifier: &str, priority: u8, kind: SinkKind, line: &str) -> Vec<u8> {
    let sanitized = line.replace('\n', " ");
    format!(
        "SYSLOG_IDENTIFIER={identifier}\nPRIORITY={priority}\nSYSLOG_FACILITY=4\nAGENTLENS_RECORD_TYPE={}\nMESSAGE={sanitized}\n",
        kind.as_str()
    )
    .into_bytes()
}

impl Sink for JournaldSink {
    fn write_line(&mut self, kind: SinkKind, line: &str) -> io::Result<()> {
        let payload = journald_datagram(&self.identifier, self.priority, kind, line);
        self.socket.send(&payload)?;
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SinkStats {
    pub name: String,
    pub delivered: u64,
    pub errors: u64,
    pub max_pending: usize,
}

struct SinkMessage {
    kind: SinkKind,
    line: String,
}

struct Worker {
    name: String,
    mask: u8,
    tx: Option<SyncSender<SinkMessage>>,
    pending: Arc<AtomicUsize>,
    max_pending: Arc<AtomicUsize>,
    delivered: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
    join: Option<JoinHandle<()>>,
}

/// A bounded writer worker pool. Each configured sink has one dedicated writer
/// thread and bounded queue, preserving record order for that sink while
/// allowing independent event, alert, and journald persistence to make progress.
pub struct SinkPool {
    workers: Vec<Worker>,
    status_tx: SyncSender<String>,
    status_rx: Receiver<String>,
}

impl SinkPool {
    pub fn new(status_capacity: usize) -> Self {
        let (status_tx, status_rx) = mpsc::sync_channel(status_capacity.max(1));
        Self {
            workers: Vec::new(),
            status_tx,
            status_rx,
        }
    }

    pub fn add_sink(
        &mut self,
        name: &str,
        mask: u8,
        queue_capacity: usize,
        mut sink: Box<dyn Sink>,
    ) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel::<SinkMessage>(queue_capacity.max(1));
        let pending = Arc::new(AtomicUsize::new(0));
        let max_pending = Arc::new(AtomicUsize::new(0));
        let delivered = Arc::new(AtomicU64::new(0));
        let errors = Arc::new(AtomicU64::new(0));
        let status_tx = self.status_tx.clone();
        let worker_name = name.to_string();
        let thread_name = format!("agentlens-sink-{name}");

        let worker_pending = Arc::clone(&pending);
        let worker_delivered = Arc::clone(&delivered);
        let worker_errors = Arc::clone(&errors);
        let join = thread::Builder::new().name(thread_name).spawn(move || {
            let mut last_error_report: Option<Instant> = None;
            while let Ok(message) = rx.recv() {
                match sink.write_line(message.kind, &message.line) {
                    Ok(()) => {
                        worker_delivered.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        let should_report = last_error_report
                            .map(|last| last.elapsed() >= Duration::from_secs(1))
                            .unwrap_or(true);
                        if should_report {
                            last_error_report = Some(Instant::now());
                            // Best effort: never block the sink worker on diagnostics.
                            let _ = status_tx
                                .try_send(format!("sink {worker_name} write failed: {error}"));
                        }
                    }
                }
                worker_pending.fetch_sub(1, Ordering::Relaxed);
            }
            if let Err(error) = sink.flush() {
                worker_errors.fetch_add(1, Ordering::Relaxed);
                let _ =
                    status_tx.try_send(format!("sink {worker_name} final flush failed: {error}"));
            }
        })?;

        self.workers.push(Worker {
            name: name.to_string(),
            mask,
            tx: Some(tx),
            pending,
            max_pending,
            delivered,
            errors,
            join: Some(join),
        });
        Ok(())
    }

    pub fn dispatch(&self, kind: SinkKind, line: &str) -> io::Result<()> {
        for worker in &self.workers {
            if worker.mask & kind.bit() == 0 {
                continue;
            }
            let Some(tx) = worker.tx.as_ref() else {
                continue;
            };
            let queued = worker.pending.fetch_add(1, Ordering::Relaxed) + 1;
            worker.max_pending.fetch_max(queued, Ordering::Relaxed);
            let message = SinkMessage {
                kind,
                line: line.to_string(),
            };
            if tx.send(message).is_err() {
                worker.pending.fetch_sub(1, Ordering::Relaxed);
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("sink worker `{}` stopped", worker.name),
                ));
            }
        }
        Ok(())
    }

    pub fn drain_statuses(&self) -> Vec<String> {
        self.status_rx.try_iter().collect()
    }

    pub fn stats(&self) -> Vec<SinkStats> {
        self.workers
            .iter()
            .map(|worker| SinkStats {
                name: worker.name.clone(),
                delivered: worker.delivered.load(Ordering::Relaxed),
                errors: worker.errors.load(Ordering::Relaxed),
                max_pending: worker.max_pending.load(Ordering::Relaxed),
            })
            .collect()
    }

    pub fn shutdown(mut self) -> Vec<SinkStats> {
        self.close_and_join();
        self.stats()
    }

    fn close_and_join(&mut self) {
        for worker in &mut self.workers {
            worker.tx.take();
        }
        for worker in &mut self.workers {
            if let Some(join) = worker.join.take() {
                let _ = join.join();
            }
        }
    }
}

impl Drop for SinkPool {
    fn drop(&mut self) {
        self.close_and_join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;
    use std::sync::Mutex;

    struct MemorySink {
        lines: Arc<Mutex<Vec<String>>>,
    }

    impl Sink for MemorySink {
        fn write_line(&mut self, _kind: SinkKind, line: &str) -> io::Result<()> {
            self.lines.lock().unwrap().push(line.to_string());
            Ok(())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn rotates_and_gzips_log_files() {
        let dir =
            std::env::temp_dir().join(format!("agentlens-rotate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");

        let mut file = RotatingFile::open_with_limits(&path, 40, 2).unwrap();
        let first = vec![b'a'; 30];
        let second = vec![b'b'; 30];
        file.write_all(&first).unwrap();
        file.write_all(&second).unwrap();
        file.flush().unwrap();
        drop(file);

        let active = fs::read(&path).unwrap();
        assert_eq!(active, second);
        let backup = dir.join("events.jsonl.1.gz");
        assert!(backup.exists());
        let mut decoder = GzDecoder::new(File::open(&backup).unwrap());
        let mut restored = Vec::new();
        decoder.read_to_end(&mut restored).unwrap();
        assert_eq!(restored, first);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn worker_pool_preserves_order_within_sink() {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let mut pool = SinkPool::new(16);
        pool.add_sink(
            "test",
            SINK_MASK_ALL,
            8,
            Box::new(MemorySink {
                lines: Arc::clone(&lines),
            }),
        )
        .unwrap();
        for index in 0..200 {
            pool.dispatch(SinkKind::Event, &format!("line-{index}\n"))
                .unwrap();
        }
        let stats = pool.shutdown();
        assert_eq!(stats[0].delivered, 200);
        assert_eq!(stats[0].errors, 0);
        let captured = lines.lock().unwrap();
        for (index, line) in captured.iter().enumerate() {
            assert_eq!(line, &format!("line-{index}\n"));
        }
    }

    #[test]
    fn journald_datagram_contains_security_metadata() {
        let payload = journald_datagram(
            "agentlensd",
            4,
            SinkKind::Alert,
            "{\"schema\":\"agentlens.alert.v1\"}",
        );
        let text = String::from_utf8(payload).unwrap();
        assert!(text.contains("SYSLOG_IDENTIFIER=agentlensd\n"));
        assert!(text.contains("AGENTLENS_RECORD_TYPE=alert\n"));
        assert!(text.contains("SYSLOG_FACILITY=4\n"));
        assert!(text.contains("MESSAGE={\"schema\":\"agentlens.alert.v1\"}\n"));
    }
}
