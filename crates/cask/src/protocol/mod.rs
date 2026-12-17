pub mod transport;
pub mod wire;

#[cfg(target_os = "linux")]
pub use transport::{VsockListener, VsockStream};
pub use transport::{WireClient, WireServer, WireStream, DEFAULT_VSOCK_PORT};
pub use wire::{
    ConfigureNetPayload, ExecPayload, ExecResultPayload, Frame, FrameHeader, LogRecord,
    LogStreamKind, MetricsPayload, OpCode, StartPayload, FLAG_COMPRESSED_LZ4, FLAG_CRC32C,
    HEADER_LEN, MAX_PAYLOAD_LEN, WIRE_MAGIC, WIRE_VERSION,
};
