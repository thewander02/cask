use crate::error::{CaskError, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 4-byte protocol magic.
pub const WIRE_MAGIC: [u8; 4] = *b"CASK";
/// Current binary wire protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Fixed header size in bytes.
pub const HEADER_LEN: usize = 20;
/// Maximum payload size per frame (16 MiB).
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Optional CRC32C payload integrity checksum flag.
pub const FLAG_CRC32C: u16 = 0x0001;
/// Optional LZ4 block compression flag for large payloads.
pub const FLAG_COMPRESSED_LZ4: u16 = 0x0002;

/// Compact 1-byte control & streaming opcodes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OpCode {
    Hello = 1,
    Ready = 2,
    Start = 3,
    Exec = 4,
    ExecResult = 5,
    LogFrame = 6,
    InjectSecrets = 7,
    Signal = 8,
    Freeze = 9,
    Thaw = 10,
    MetricsReq = 11,
    MetricsResp = 12,
    Ping = 13,
    Pong = 14,
    Shutdown = 15,
    ConfigureNet = 16,
    FsFreeze = 17,
    FsThaw = 18,
    Error = 255,
}

impl OpCode {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Hello),
            2 => Some(Self::Ready),
            3 => Some(Self::Start),
            4 => Some(Self::Exec),
            5 => Some(Self::ExecResult),
            6 => Some(Self::LogFrame),
            7 => Some(Self::InjectSecrets),
            8 => Some(Self::Signal),
            9 => Some(Self::Freeze),
            10 => Some(Self::Thaw),
            11 => Some(Self::MetricsReq),
            12 => Some(Self::MetricsResp),
            13 => Some(Self::Ping),
            14 => Some(Self::Pong),
            15 => Some(Self::Shutdown),
            16 => Some(Self::ConfigureNet),
            17 => Some(Self::FsFreeze),
            18 => Some(Self::FsThaw),
            255 => Some(Self::Error),
            _ => None,
        }
    }
}

/// Fixed 20-byte frame header encoded in little-endian wire format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    pub op: OpCode,
    pub flags: u16,
    pub stream_id: u32,
    pub payload_len: u32,
    pub checksum: u32,
}

impl FrameHeader {
    #[inline]
    pub fn encode_into(&self, dst: &mut [u8; HEADER_LEN]) {
        dst[0..4].copy_from_slice(&WIRE_MAGIC);
        dst[4] = WIRE_VERSION;
        dst[5] = self.op as u8;
        dst[6..8].copy_from_slice(&self.flags.to_le_bytes());
        dst[8..12].copy_from_slice(&self.stream_id.to_le_bytes());
        dst[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        dst[16..20].copy_from_slice(&self.checksum.to_le_bytes());
    }

    #[inline]
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < HEADER_LEN {
            return Err(CaskError::Protocol("truncated frame header".to_owned()));
        }
        if src[0..4] != WIRE_MAGIC {
            return Err(CaskError::Protocol("invalid frame magic".to_owned()));
        }
        if src[4] != WIRE_VERSION {
            return Err(CaskError::Protocol(format!(
                "unsupported wire version {}",
                src[4]
            )));
        }
        let op = OpCode::from_u8(src[5])
            .ok_or_else(|| CaskError::Protocol(format!("unknown opcode {}", src[5])))?;
        let flags = u16::from_le_bytes([src[6], src[7]]);
        let stream_id = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        let payload_len = u32::from_le_bytes([src[12], src[13], src[14], src[15]]);
        if (payload_len as usize) > MAX_PAYLOAD_LEN {
            return Err(CaskError::Protocol(format!(
                "payload length {payload_len} exceeds limit {MAX_PAYLOAD_LEN}"
            )));
        }
        let checksum = u32::from_le_bytes([src[16], src[17], src[18], src[19]]);
        Ok(Self {
            op,
            flags,
            stream_id,
            payload_len,
            checksum,
        })
    }
}

/// Zero-copy binary frame carrying an opcode, multiplexed stream id, and byte payload.
///
/// # Example
/// ```
/// use bytes::{Bytes, BytesMut};
/// use cask_runtime::protocol::wire::{Frame, OpCode};
///
/// let frame = Frame::new(OpCode::Ping, 7, Bytes::from_static(b"hello")).with_crc();
/// let mut buf = BytesMut::new();
/// frame.encode_into(&mut buf).unwrap();
/// let decoded = Frame::decode_from(&mut buf).unwrap().unwrap();
/// assert_eq!(decoded, frame);
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub op: OpCode,
    pub flags: u16,
    pub stream_id: u32,
    pub payload: Bytes,
}

impl Frame {
    #[inline]
    pub fn new(op: OpCode, stream_id: u32, payload: impl Into<Bytes>) -> Self {
        Self {
            op,
            flags: 0,
            stream_id,
            payload: payload.into(),
        }
    }

    #[inline]
    #[must_use]
    pub fn with_crc(mut self) -> Self {
        self.flags |= FLAG_CRC32C;
        self
    }

    pub fn json<T: Serialize>(op: OpCode, stream_id: u32, value: &T) -> Result<Self> {
        let bytes = serde_json::to_vec(value)?;
        Ok(Self::new(op, stream_id, bytes))
    }

    pub fn parse_json<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.payload)?)
    }

    /// Encodes header + payload directly into `dst` with zero intermediate allocations.
    #[inline]
    pub fn encode_into(&self, dst: &mut BytesMut) -> Result<()> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(CaskError::Protocol(format!(
                "payload size {} exceeds max {MAX_PAYLOAD_LEN}",
                self.payload.len()
            )));
        }
        let checksum = if (self.flags & FLAG_CRC32C) != 0 {
            crc32fast::hash(&self.payload)
        } else {
            0
        };
        let header = FrameHeader {
            op: self.op,
            flags: self.flags,
            stream_id: self.stream_id,
            payload_len: self.payload.len() as u32,
            checksum,
        };
        dst.reserve(HEADER_LEN + self.payload.len());
        let mut hdr = [0u8; HEADER_LEN];
        header.encode_into(&mut hdr);
        dst.put_slice(&hdr);
        dst.put_slice(&self.payload);
        Ok(())
    }

    /// Peeks the total encoded byte length (`HEADER_LEN + payload_len`) if a complete header
    /// is available in `src`, allowing callers to reserve exact capacity upfront.
    #[inline]
    pub fn peek_total_len(src: &[u8]) -> Result<Option<usize>> {
        if src.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&src[..HEADER_LEN])?;
        Ok(Some(HEADER_LEN + header.payload_len as usize))
    }

    /// Attempts to decode a complete frame from `src` in-place, returning `Ok(None)` if more bytes are needed.
    #[inline]
    pub fn decode_from(src: &mut BytesMut) -> Result<Option<Self>> {
        if src.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&src[..HEADER_LEN])?;
        let payload_len = header.payload_len as usize;
        let total = HEADER_LEN + payload_len;
        if src.len() < total {
            return Ok(None);
        }
        let payload = if payload_len == 0 {
            src.advance(HEADER_LEN);
            Bytes::new()
        } else {
            let mut raw = src.split_to(total);
            raw.split_off(HEADER_LEN).freeze()
        };
        if (header.flags & FLAG_CRC32C) != 0 {
            let actual = crc32fast::hash(&payload);
            if actual != header.checksum {
                return Err(CaskError::Protocol(format!(
                    "CRC32C mismatch: expected {:#x}, got {:#x}",
                    header.checksum, actual
                )));
            }
        }
        Ok(Some(Self {
            op: header.op,
            flags: header.flags,
            stream_id: header.stream_id,
            payload,
        }))
    }
    /// Encodes a complete `LogFrame` (20B header + 9B log metadata + message) directly into `dst`
    /// in a single pass with zero intermediate heap allocations.
    #[inline]
    pub fn encode_log_into(
        dst: &mut BytesMut,
        stream_id: u32,
        timestamp_ns: u64,
        stream: LogStreamKind,
        message: &[u8],
    ) {
        let payload_len = (9 + message.len()) as u32;
        dst.reserve(HEADER_LEN + payload_len as usize);
        let mut hdr = [0u8; HEADER_LEN];
        FrameHeader {
            op: OpCode::LogFrame,
            flags: 0,
            stream_id,
            payload_len,
            checksum: 0,
        }
        .encode_into(&mut hdr);
        dst.put_slice(&hdr);
        dst.put_u64_le(timestamp_ns);
        dst.put_u8(stream as u8);
        dst.put_slice(message);
    }

    /// Decodes a `LogFrame` directly from `src` in-place with zero intermediate `Bytes` copies.
    #[inline]
    pub fn decode_log_from(src: &mut BytesMut) -> Result<Option<(u64, LogStreamKind, Bytes)>> {
        if src.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = FrameHeader::decode(&src[..HEADER_LEN])?;
        let total = HEADER_LEN + header.payload_len as usize;
        if src.len() < total {
            return Ok(None);
        }
        if header.payload_len < 9 {
            return Err(CaskError::Protocol("truncated binary log frame".to_owned()));
        }
        let mut raw = src.split_to(total);
        let ts_bytes: [u8; 8] = raw[HEADER_LEN..HEADER_LEN + 8].try_into().unwrap();
        let timestamp_ns = u64::from_le_bytes(ts_bytes);
        let stream = LogStreamKind::from_u8(raw[HEADER_LEN + 8]);
        let payload = raw.split_off(HEADER_LEN + 9).freeze();
        Ok(Some((timestamp_ns, stream, payload)))
    }
}

/// Binary log stream discriminator (1 byte).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStreamKind {
    Stdout = 1,
    Stderr = 2,
    System = 3,
}

impl LogStreamKind {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Stdout,
            2 => Self::Stderr,
            _ => Self::System,
        }
    }
}

/// Zero-JSON structured log record encoded in 9 bytes + raw message slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogRecord {
    pub timestamp_ns: u64,
    pub stream: LogStreamKind,
    pub payload: Bytes,
}

impl LogRecord {
    /// Encodes `[timestamp_ns: 8B LE][stream: 1B][payload: NB]` directly into `dst`.
    #[inline]
    pub fn encode_into(&self, dst: &mut BytesMut) {
        dst.reserve(9 + self.payload.len());
        dst.put_u64_le(self.timestamp_ns);
        dst.put_u8(self.stream as u8);
        dst.put_slice(&self.payload);
    }

    #[inline]
    pub fn decode(mut bytes: Bytes) -> Result<Self> {
        if bytes.len() < 9 {
            return Err(CaskError::Protocol("truncated log record".to_owned()));
        }
        let ts_bytes: [u8; 8] = bytes[0..8].try_into().unwrap();
        let timestamp_ns = u64::from_le_bytes(ts_bytes);
        let stream = LogStreamKind::from_u8(bytes[8]);
        let payload = bytes.split_off(9);
        Ok(Self {
            timestamp_ns,
            stream,
            payload,
        })
    }
}

/// Control payload sent from host to `cask-init` to start the primary workload.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StartPayload {
    pub box_id: String,
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: BTreeMap<String, String>,
    pub memory_limit_bytes: Option<u64>,
    pub max_pids: Option<u32>,
}

/// Control payload to execute an ad-hoc command inside a running Box.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecPayload {
    pub command: Vec<String>,
    pub workdir: Option<String>,
    pub env: BTreeMap<String, String>,
}

impl ExecPayload {
    /// Zero-JSON compact binary encoding for ultra-low-latency `Exec` frames.
    pub fn encode_binary(&self) -> Bytes {
        let mut cap = 12 + self.command.iter().map(|s| 4 + s.len()).sum::<usize>();
        if let Some(wd) = &self.workdir {
            cap += 4 + wd.len();
        }
        for (k, v) in &self.env {
            cap += 8 + k.len() + v.len();
        }
        let mut buf = BytesMut::with_capacity(cap);
        buf.put_u32_le(self.command.len() as u32);
        for arg in &self.command {
            buf.put_u32_le(arg.len() as u32);
            buf.put_slice(arg.as_bytes());
        }
        match &self.workdir {
            Some(wd) => {
                buf.put_u8(1);
                buf.put_u32_le(wd.len() as u32);
                buf.put_slice(wd.as_bytes());
            }
            None => buf.put_u8(0),
        }
        buf.put_u32_le(self.env.len() as u32);
        for (k, v) in &self.env {
            buf.put_u32_le(k.len() as u32);
            buf.put_slice(k.as_bytes());
            buf.put_u32_le(v.len() as u32);
            buf.put_slice(v.as_bytes());
        }
        buf.freeze()
    }

    pub fn decode_binary(src: &[u8]) -> Result<Self> {
        let mut cur = 0usize;
        let cmd_count = read_u32(src, &mut cur)? as usize;
        let mut command = Vec::with_capacity(cmd_count);
        for _ in 0..cmd_count {
            command.push(read_string(src, &mut cur)?);
        }
        let has_wd = read_u8(src, &mut cur)?;
        let workdir = if has_wd == 1 {
            Some(read_string(src, &mut cur)?)
        } else {
            None
        };
        let env_count = read_u32(src, &mut cur)? as usize;
        let mut env = BTreeMap::new();
        for _ in 0..env_count {
            let k = read_string(src, &mut cur)?;
            let v = read_string(src, &mut cur)?;
            env.insert(k, v);
        }
        Ok(Self {
            command,
            workdir,
            env,
        })
    }
}

/// Result returned from `cask-init` after an `Exec` completes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecResultPayload {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration_us: u64,
}

impl ExecResultPayload {
    /// Zero-JSON raw binary encoding — avoids JSON `[u8]` array expansion (~3.5x bloat).
    pub fn encode_binary(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(20 + self.stdout.len() + self.stderr.len());
        buf.put_i32_le(self.exit_code);
        buf.put_u64_le(self.duration_us);
        buf.put_u32_le(self.stdout.len() as u32);
        buf.put_u32_le(self.stderr.len() as u32);
        buf.put_slice(&self.stdout);
        buf.put_slice(&self.stderr);
        buf.freeze()
    }

    pub fn decode_binary(src: &[u8]) -> Result<Self> {
        if src.len() < 20 {
            return Err(CaskError::Protocol(
                "truncated binary ExecResultPayload".to_owned(),
            ));
        }
        let exit_code = i32::from_le_bytes(src[0..4].try_into().unwrap());
        let duration_us = u64::from_le_bytes(src[4..12].try_into().unwrap());
        let stdout_len = u32::from_le_bytes(src[12..16].try_into().unwrap()) as usize;
        let stderr_len = u32::from_le_bytes(src[16..20].try_into().unwrap()) as usize;
        let expected = 20usize
            .checked_add(stdout_len)
            .and_then(|v| v.checked_add(stderr_len))
            .ok_or_else(|| CaskError::Protocol("ExecResultPayload length overflow".to_owned()))?;
        if src.len() < expected {
            return Err(CaskError::Protocol(
                "truncated ExecResultPayload body".to_owned(),
            ));
        }
        let stdout = src[20..20 + stdout_len].to_vec();
        let stderr = src[20 + stdout_len..expected].to_vec();
        Ok(Self {
            exit_code,
            stdout,
            stderr,
            duration_us,
        })
    }
}

#[inline]
fn read_u8(src: &[u8], cur: &mut usize) -> Result<u8> {
    if *cur >= src.len() {
        return Err(CaskError::Protocol("unexpected EOF reading u8".to_owned()));
    }
    let v = src[*cur];
    *cur += 1;
    Ok(v)
}

#[inline]
fn read_u32(src: &[u8], cur: &mut usize) -> Result<u32> {
    if *cur + 4 > src.len() {
        return Err(CaskError::Protocol("unexpected EOF reading u32".to_owned()));
    }
    let v = u32::from_le_bytes(src[*cur..*cur + 4].try_into().unwrap());
    *cur += 4;
    Ok(v)
}

#[inline]
fn read_string(src: &[u8], cur: &mut usize) -> Result<String> {
    let len = read_u32(src, cur)? as usize;
    if *cur + len > src.len() {
        return Err(CaskError::Protocol(
            "unexpected EOF reading string".to_owned(),
        ));
    }
    let s = std::str::from_utf8(&src[*cur..*cur + len])
        .map_err(|e| CaskError::Protocol(format!("invalid utf8 in binary frame: {e}")))?
        .to_owned();
    *cur += len;
    Ok(s)
}

/// Guest resource metrics sampled directly by `cask-init` without shelling out.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct MetricsPayload {
    pub uptime_ms: u64,
    pub rss_bytes: u64,
    pub cpu_user_us: u64,
    pub cpu_sys_us: u64,
    pub active_children: u32,
}

/// Guest network configuration frame sent over `AF_VSOCK` / `AF_UNIX` (`OpCode::ConfigureNet`).
///
/// Allows zero-DHCP, sub-millisecond guest `lo` + `eth0` bringup via raw Linux ioctls.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ConfigureNetPayload {
    pub iface: String,
    pub ip: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 4]>,
    pub mtu: Option<u32>,
    pub dns: Vec<[u8; 4]>,
}

impl ConfigureNetPayload {
    /// Zero-JSON compact binary encoding for `OpCode::ConfigureNet`.
    pub fn encode_binary(&self) -> Bytes {
        let cap = 4 + self.iface.len() + 4 + 1 + 5 + 5 + 4 + self.dns.len() * 4;
        let mut buf = BytesMut::with_capacity(cap);
        buf.put_u32_le(self.iface.len() as u32);
        buf.put_slice(self.iface.as_bytes());
        buf.put_slice(&self.ip);
        buf.put_u8(self.prefix_len);
        match self.gateway {
            Some(gw) => {
                buf.put_u8(1);
                buf.put_slice(&gw);
            }
            None => buf.put_u8(0),
        }
        match self.mtu {
            Some(mtu) => {
                buf.put_u8(1);
                buf.put_u32_le(mtu);
            }
            None => buf.put_u8(0),
        }
        buf.put_u32_le(self.dns.len() as u32);
        for d in &self.dns {
            buf.put_slice(d);
        }
        buf.freeze()
    }

    pub fn decode_binary(src: &[u8]) -> Result<Self> {
        let mut cur = 0usize;
        let iface = read_string(src, &mut cur)?;
        let ip = read_ipv4_bytes(src, &mut cur)?;
        let prefix_len = read_u8(src, &mut cur)?;
        let has_gw = read_u8(src, &mut cur)?;
        let gateway = if has_gw == 1 {
            Some(read_ipv4_bytes(src, &mut cur)?)
        } else {
            None
        };
        let has_mtu = read_u8(src, &mut cur)?;
        let mtu = if has_mtu == 1 {
            Some(read_u32(src, &mut cur)?)
        } else {
            None
        };
        let dns_count = read_u32(src, &mut cur)? as usize;
        if dns_count > 16 {
            return Err(CaskError::Protocol(format!(
                "ConfigureNetPayload dns_count {dns_count} exceeds limit"
            )));
        }
        let mut dns = Vec::with_capacity(dns_count);
        for _ in 0..dns_count {
            dns.push(read_ipv4_bytes(src, &mut cur)?);
        }
        Ok(Self {
            iface,
            ip,
            prefix_len,
            gateway,
            mtu,
            dns,
        })
    }
}

#[inline]
fn read_ipv4_bytes(src: &[u8], cur: &mut usize) -> Result<[u8; 4]> {
    if *cur + 4 > src.len() {
        return Err(CaskError::Protocol(
            "unexpected EOF reading ipv4 bytes".to_owned(),
        ));
    }
    let out = [src[*cur], src[*cur + 1], src[*cur + 2], src[*cur + 3]];
    *cur += 4;
    Ok(out)
}
