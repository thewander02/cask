use crate::protocol::wire::LogStreamKind;
use bytes::Bytes;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Paginated log query parameters (matching production control-plane log streaming contracts).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogQuery {
    pub after_seq: u64,
    pub since_ns: Option<u64>,
    pub until_ns: Option<u64>,
    pub stream: Option<LogStreamKind>,
    pub limit: usize,
}

/// Persisted / serialized log record returned in paginated queries.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedLogRecord {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub stream: LogStreamKind,
    pub message: String,
}

/// Cursor-paginated log page returned by `LogRingBuffer::query_page` / `query_disk_logs`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LogPage {
    pub entries: Vec<PersistedLogRecord>,
    pub next_cursor: Option<u64>,
    pub truncated: bool,
}

/// Single structured binary log entry stored with zero JSON overhead.
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub stream: LogStreamKind,
    pub message: Bytes,
}

/// Bounded, power-of-two ring buffer for Box logs.
///
/// Lazily allocates its slot array on first log entry so Box startup pays zero memory overhead
/// until logs are emitted, then uses fixed-slot bitwise indexing (`idx & mask`) with zero JSON formatting.
#[derive(Debug)]
pub struct LogRingBuffer {
    max_entries: usize,
    max_bytes: usize,
    disk_path: Option<PathBuf>,
    seq: AtomicU64,
    inner: Mutex<RingInner>,
}

struct DiskSinkState {
    path: PathBuf,
    writer: Option<BufWriter<File>>,
    bytes_written: u64,
    line_buf: Vec<u8>,
}

impl std::fmt::Debug for DiskSinkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiskSinkState")
            .field("path", &self.path)
            .field("bytes_written", &self.bytes_written)
            .finish_non_exhaustive()
    }
}

impl DiskSinkState {
    const MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;

    fn new(path: PathBuf) -> Self {
        let existing_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Self {
            path,
            writer: None,
            bytes_written: existing_bytes,
            line_buf: Vec::with_capacity(512),
        }
    }

    fn append(&mut self, seq: u64, timestamp_ns: u64, stream: LogStreamKind, msg: &[u8]) {
        #[derive(Serialize)]
        struct BorrowedLogRecord<'a> {
            seq: u64,
            timestamp_ns: u64,
            stream: LogStreamKind,
            message: std::borrow::Cow<'a, str>,
        }
        if self.bytes_written >= Self::MAX_LOG_BYTES {
            if let Some(mut w) = self.writer.take() {
                let _ = w.flush();
            }
            let rotated = self.path.with_extension("jsonl.1");
            let _ = std::fs::rename(&self.path, rotated);
            self.bytes_written = 0;
        }
        if self.writer.is_none() {
            if let Ok(f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                self.writer = Some(BufWriter::with_capacity(64 * 1024, f));
            }
        }
        let Some(ref mut w) = self.writer else {
            return;
        };
        let rec = BorrowedLogRecord {
            seq,
            timestamp_ns,
            stream,
            message: String::from_utf8_lossy(msg),
        };
        self.line_buf.clear();
        if serde_json::to_writer(&mut self.line_buf, &rec).is_ok() {
            self.line_buf.push(b'\n');
            if w.write_all(&self.line_buf).is_ok() {
                self.bytes_written += self.line_buf.len() as u64;
            }
        }
    }

    fn flush(&mut self) {
        if let Some(ref mut w) = self.writer {
            let _ = w.flush();
        }
    }
}

#[derive(Debug)]
struct RingInner {
    slots: Vec<Option<LogEntry>>,
    mask: usize,
    head: usize,
    len: usize,
    current_bytes: usize,
    dropped: u64,
    disk_sink: Option<DiskSinkState>,
}

impl RingInner {
    #[inline]
    fn ensure_allocated(&mut self, max_entries: usize) {
        if self.slots.is_empty() {
            let cap = max_entries.max(16).next_power_of_two();
            self.slots = vec![None; cap];
            self.mask = cap - 1;
        }
    }
}

impl LogRingBuffer {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(16).next_power_of_two(),
            max_bytes: max_bytes.max(4096),
            disk_path: None,
            seq: AtomicU64::new(0),
            inner: Mutex::new(RingInner {
                slots: Vec::new(),
                mask: 0,
                head: 0,
                len: 0,
                current_bytes: 0,
                dropped: 0,
                disk_sink: None,
            }),
        }
    }

    /// Creates a ring buffer that also mirrors every pushed entry to an append-only NDJSON disk log
    /// (with automatic 16 MiB rotation) so logs survive engine restarts and support cursor pagination.
    pub fn with_disk_sink(max_entries: usize, max_bytes: usize, disk_path: PathBuf) -> Self {
        let mut ring = Self::new(max_entries, max_bytes);
        ring.inner.get_mut().disk_sink = Some(DiskSinkState::new(disk_path.clone()));
        ring.disk_path = Some(disk_path);
        ring
    }

    /// Pushes a raw log chunk into the fixed ring buffer in O(1) time.
    #[inline]
    pub fn push(&self, timestamp_ns: u64, stream: LogStreamKind, message: Bytes) -> u64 {
        let msg_len = message.len();
        let mut guard = self.inner.lock();
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(ref mut sink) = guard.disk_sink {
            sink.append(seq, timestamp_ns, stream, &message);
        }
        guard.ensure_allocated(self.max_entries);
        let mask = guard.mask;
        let cap = mask + 1;

        if guard.len == cap {
            let head = guard.head;
            if let Some(old) = guard.slots[head].take() {
                guard.current_bytes = guard.current_bytes.saturating_sub(old.message.len());
                guard.dropped += 1;
            }
            guard.head = (head + 1) & mask;
            guard.len -= 1;
        }

        while guard.current_bytes.saturating_add(msg_len) > self.max_bytes && guard.len > 0 {
            let head = guard.head;
            if let Some(old) = guard.slots[head].take() {
                guard.current_bytes = guard.current_bytes.saturating_sub(old.message.len());
                guard.dropped += 1;
            }
            guard.head = (head + 1) & mask;
            guard.len -= 1;
        }

        let tail = (guard.head + guard.len) & mask;
        guard.current_bytes += msg_len;
        guard.slots[tail] = Some(LogEntry {
            seq,
            timestamp_ns,
            stream,
            message,
        });
        guard.len += 1;
        seq
    }

    /// Pushes a batch of log entries under a single lock acquisition for high-rate bursts.
    pub fn push_batch(
        &self,
        entries: impl IntoIterator<Item = (u64, LogStreamKind, Bytes)>,
    ) -> u64 {
        let mut guard = self.inner.lock();
        guard.ensure_allocated(self.max_entries);
        let mask = guard.mask;
        let cap = mask + 1;
        let mut last_seq = self.seq.load(Ordering::Relaxed);

        for (timestamp_ns, stream, message) in entries {
            last_seq += 1;
            if let Some(ref mut sink) = guard.disk_sink {
                sink.append(last_seq, timestamp_ns, stream, &message);
            }
            let msg_len = message.len();
            if guard.len == cap {
                let head = guard.head;
                if let Some(old) = guard.slots[head].take() {
                    guard.current_bytes = guard.current_bytes.saturating_sub(old.message.len());
                    guard.dropped += 1;
                }
                guard.head = (head + 1) & mask;
                guard.len -= 1;
            }
            while guard.current_bytes.saturating_add(msg_len) > self.max_bytes && guard.len > 0 {
                let head = guard.head;
                if let Some(old) = guard.slots[head].take() {
                    guard.current_bytes = guard.current_bytes.saturating_sub(old.message.len());
                    guard.dropped += 1;
                }
                guard.head = (head + 1) & mask;
                guard.len -= 1;
            }
            let tail = (guard.head + guard.len) & mask;
            guard.current_bytes += msg_len;
            guard.slots[tail] = Some(LogEntry {
                seq: last_seq,
                timestamp_ns,
                stream,
                message,
            });
            guard.len += 1;
        }
        self.seq.store(last_seq, Ordering::Relaxed);
        last_seq
    }

    /// Reads up to `limit` entries strictly after `after_seq`.
    pub fn read_after(&self, after_seq: u64, limit: usize) -> Vec<LogEntry> {
        let guard = self.inner.lock();
        if guard.len == 0 {
            return Vec::new();
        }
        let mask = guard.mask;
        let mut out = Vec::with_capacity(limit.min(guard.len));
        for i in 0..guard.len {
            let idx = (guard.head + i) & mask;
            if let Some(entry) = &guard.slots[idx] {
                if entry.seq > after_seq {
                    out.push(entry.clone());
                    if out.len() >= limit {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Returns the most recent `tail` entries.
    pub fn tail(&self, tail: usize) -> Vec<LogEntry> {
        let guard = self.inner.lock();
        if guard.len == 0 {
            return Vec::new();
        }
        let mask = guard.mask;
        let count = tail.min(guard.len);
        let skip = guard.len - count;
        let mut out = Vec::with_capacity(count);
        for i in skip..guard.len {
            let idx = (guard.head + i) & mask;
            if let Some(entry) = &guard.slots[idx] {
                out.push(entry.clone());
            }
        }
        out
    }

    pub fn total_written(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    pub fn dropped(&self) -> u64 {
        self.inner.lock().dropped
    }

    /// Queries a cursor-paginated slice of logs (preferring the disk log when attached, else in-memory ring).
    pub fn query_page(&self, query: &LogQuery) -> LogPage {
        if let Some(ref path) = self.disk_path {
            {
                let mut guard = self.inner.lock();
                if let Some(ref mut sink) = guard.disk_sink {
                    sink.flush();
                }
            }
            if path.is_file() {
                return query_disk_logs(path, query);
            }
        }
        let limit = query.limit.clamp(1, 2000);
        let guard = self.inner.lock();
        let mut entries = Vec::new();
        let mut truncated = false;
        if guard.len > 0 {
            let mask = guard.mask;
            for i in 0..guard.len {
                let idx = (guard.head + i) & mask;
                if let Some(e) = &guard.slots[idx] {
                    if !matches_query(e.seq, e.timestamp_ns, e.stream, query) {
                        continue;
                    }
                    if entries.len() >= limit {
                        truncated = true;
                        break;
                    }
                    entries.push(PersistedLogRecord {
                        seq: e.seq,
                        timestamp_ns: e.timestamp_ns,
                        stream: e.stream,
                        message: String::from_utf8_lossy(&e.message).into_owned(),
                    });
                }
            }
        }
        let next_cursor = entries.last().map(|e| e.seq);
        LogPage {
            entries,
            next_cursor,
            truncated,
        }
    }
}

/// Queries a persisted NDJSON box log file on disk with cursor, time-window, and stream filters.
pub fn query_disk_logs(path: &Path, query: &LogQuery) -> LogPage {
    let limit = query.limit.clamp(1, 2000);
    let Ok(file) = File::open(path) else {
        return LogPage::default();
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::with_capacity(512);
    let mut entries = Vec::new();
    let mut truncated = false;
    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let Ok(rec) = serde_json::from_str::<PersistedLogRecord>(&line) else {
            continue;
        };
        if !matches_query(rec.seq, rec.timestamp_ns, rec.stream, query) {
            continue;
        }
        if entries.len() >= limit {
            truncated = true;
            break;
        }
        entries.push(rec);
    }
    let next_cursor = entries.last().map(|e| e.seq);
    LogPage {
        entries,
        next_cursor,
        truncated,
    }
}

fn matches_query(seq: u64, ts: u64, stream: LogStreamKind, q: &LogQuery) -> bool {
    if seq <= q.after_seq {
        return false;
    }
    if let Some(since) = q.since_ns {
        if ts < since {
            return false;
        }
    }
    if let Some(until) = q.until_ns {
        if ts > until {
            return false;
        }
    }
    if let Some(st) = q.stream {
        if stream != st {
            return false;
        }
    }
    true
}
