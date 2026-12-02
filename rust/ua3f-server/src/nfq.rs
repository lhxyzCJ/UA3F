//! Reusable NFQUEUE server (port of `internal/server/base/nfqueue.go`).
//!
//! The Go implementation opens a `florianl/go-nfqueue` queue and fans packets
//! out to a worker pool keyed by conntrack id / flow hash. This port keeps a
//! single receive thread (which preserves per-flow ordering and keeps the
//! synchronous rewriter simple); the queue is owned by the thread and the
//! handler returns a verdict that the thread applies.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use ua3f_core::common::packet::NfAttribute;
use ua3f_core::common::Packet;
use ua3f_nfq::{Message, Queue, Verdict};

/// CTA_ID (conntrack id).
const CTA_ID: u32 = 12;
/// CTA_MARK (conntrack mark).
const CTA_MARK: u32 = 8;
/// `MaxQueueLen` from the Go nfqueue server.
const MAX_QUEUE_LEN: u32 = 4000;
/// `MaxPacketLen` from the Go nfqueue server (copy range).
const MAX_PACKET_LEN: u16 = 1600;
/// Initial netlink read buffer (2 MiB, like Go's `SetReadBuffer`).
const INITIAL_READ_BUFFER: usize = 2 * 1024 * 1024;
/// Read buffer used after the kernel reports `ENOBUFS` (5 MiB, like Go).
const GROWN_READ_BUFFER: usize = 5 * 1024 * 1024;

/// What the handler wants done with the packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfqVerdict {
    /// Replacement IP packet (set when the packet was modified).
    pub payload: Option<Vec<u8>>,
    /// Conntrack mark to set on the verdict (`nfq.WithConnMark`).
    pub ct_mark: Option<u32>,
    /// Whether to accept (true) or drop (false) the packet.
    pub accept: bool,
}

impl NfqVerdict {
    pub fn accept() -> Self {
        Self {
            payload: None,
            ct_mark: None,
            accept: true,
        }
    }

    pub fn drop() -> Self {
        Self {
            payload: None,
            ct_mark: None,
            accept: false,
        }
    }
}

/// Synchronous packet handler.
pub type PacketHandler = Arc<dyn Fn(&mut Packet) -> NfqVerdict + Send + Sync>;

/// One NFQUEUE bound to a queue number.
pub struct NfqueueServer {
    queue_num: u16,
    handler: Option<PacketHandler>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl NfqueueServer {
    pub fn new(queue_num: u16) -> Self {
        Self {
            queue_num,
            handler: None,
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        }
    }

    pub fn queue_num(&self) -> u16 {
        self.queue_num
    }

    pub fn set_handler(&mut self, handler: PacketHandler) {
        self.handler = Some(handler);
    }

    /// Open the queue and start the receive thread.
    ///
    /// `nfq.Open`/`bind` failures are reported synchronously (the Go server
    /// returns them from `Start`), so a caller never ends up with firewall
    /// rules installed but no queue reader.
    pub fn start(&mut self) -> io::Result<()> {
        if self.queue_num == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NfqueueServer.QueueNum is 0",
            ));
        }
        let Some(handler) = self.handler.clone() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NfqueueServer.Handler is nil",
            ));
        };
        let mut queue = Queue::open()?;
        queue.bind(self.queue_num)?;
        let _ = queue.set_copy_range(self.queue_num, MAX_PACKET_LEN);
        let _ = queue.set_recv_conntrack(self.queue_num, true);
        let _ = queue.set_queue_max_len(self.queue_num, MAX_QUEUE_LEN);
        let _ = queue.set_read_buffer(INITIAL_READ_BUFFER);
        queue.set_nonblocking(true);

        self.stop.store(false, Ordering::SeqCst);
        let stop = self.stop.clone();
        let queue_num = self.queue_num;
        self.thread = Some(
            std::thread::Builder::new()
                .name(format!("nfqueue-{queue_num}"))
                .spawn(move || run_queue(queue, queue_num, handler, stop))?,
        );
        Ok(())
    }

    /// Stop the receive thread and close the queue.
    pub fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run_queue(
    mut queue: Queue,
    queue_num: u16,
    handler: PacketHandler,
    stop: Arc<AtomicBool>,
) {
    log::debug!("nfqueue started queue={queue_num}");
    let mut grown = false;

    while !stop.load(Ordering::SeqCst) {
        match queue.recv() {
            Ok(msg) => process_message(&mut queue, &handler, msg),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(error) if is_no_buffer_space(&error) => {
                if !grown {
                    grown = true;
                    log::warn!(
                        "No buffer space available, growing the netlink read buffer to prevent packet drops"
                    );
                    let _ = queue.set_read_buffer(GROWN_READ_BUFFER);
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => {
                log::warn!("nfqueue recv error={error}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    log::debug!("nfqueue stopped queue={queue_num}");
}

fn is_no_buffer_space(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::ENOSPC))
        || error.to_string().contains("No buffer space")
}

fn process_message(queue: &mut Queue, handler: &PacketHandler, mut msg: Message) {
    let payload = msg.get_payload().to_vec();
    let ct = ct_bytes(&msg);
    let packet_id = msg.get_packet_id();
    let attribute = NfAttribute {
        payload,
        ct,
        packet_id,
    };
    let mut packet = match Packet::new(attribute) {
        Ok(packet) => packet,
        Err(error) => {
            log::warn!("NewPacket error={error} packet_id={packet_id}");
            msg.set_verdict(Verdict::Accept);
            let _ = queue.verdict(msg);
            return;
        }
    };
    let verdict = handler(&mut packet);
    if let Some(payload) = verdict.payload {
        msg.set_payload(payload);
    }
    if let Some(mark) = verdict.ct_mark {
        msg.set_conntrack_mark(mark);
    }
    msg.set_verdict(if verdict.accept {
        Verdict::Accept
    } else {
        Verdict::Drop
    });
    if let Err(error) = queue.verdict(msg) {
        log::warn!("nfqueue verdict error={error}");
    }
}

/// Encode the conntrack id/mark as `CTA_*` attributes for `Packet::get_ct_*`.
fn ct_bytes(msg: &Message) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(conntrack) = msg.get_conntrack() {
        push_u32_attr(&mut out, CTA_ID, conntrack.get_id());
    }
    if let Some(mark) = msg.get_conntrack_mark() {
        push_u32_attr(&mut out, CTA_MARK, mark);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn push_u32_attr(out: &mut Vec<u8>, ty: u32, value: u32) {
    out.extend_from_slice(&8u16.to_ne_bytes());
    out.extend_from_slice(&(ty as u16).to_ne_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_bytes_decode_through_packet() {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45; // IPv4, IHL 5
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[8] = 64;
        payload[9] = 6; // TCP
        payload[12..16].copy_from_slice(&[10, 0, 0, 1]);
        payload[16..20].copy_from_slice(&[10, 0, 0, 2]);
        payload[32] = 0x50; // TCP data offset 5
        let mut ct = Vec::new();
        push_u32_attr(&mut ct, CTA_ID, 7);
        push_u32_attr(&mut ct, CTA_MARK, 201);
        let packet = Packet::new(NfAttribute {
            payload,
            ct: Some(ct),
            packet_id: 1,
        })
        .expect("packet");
        assert_eq!(packet.get_ct_id(), Some(7));
        assert_eq!(packet.get_ct_mark(), Some(201));
    }

    #[test]
    fn verdict_constructors() {
        assert!(NfqVerdict::accept().accept);
        assert!(!NfqVerdict::drop().accept);
    }
}
