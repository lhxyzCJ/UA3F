//! Reusable NFQUEUE server (port of `internal/server/base/nfqueue.go`).
//!
//! The Go implementation opens a `florianl/go-nfqueue` queue and fans packets
//! out to a bounded worker pool keyed by conntrack id / flow hash. This port
//! follows the same shape: one receive thread owns the netlink queue and
//! dispatches packets to `max(available_parallelism, 2)` workers through
//! bounded (2000-entry) channels. Packets for the same flow always hash to the
//! same worker, which preserves per-flow ordering. When a worker channel is
//! full the packet is accepted without processing, exactly like Go's
//! fail-open dispatch.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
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
/// Per-worker dispatch channel length (`WorkerChanLen` in Go).
const WORKER_CHAN_LEN: usize = 2000;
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

/// The queue operations used by [`NfqueueServer`]. The production
/// implementation wraps [`ua3f_nfq::Queue`]; tests substitute a mock so queue
/// configuration failures can be exercised without CAP_NET_ADMIN.
pub(crate) trait QueueBackend: Send {
    fn bind(&mut self, queue_num: u16) -> io::Result<()>;
    fn set_copy_range(&mut self, queue_num: u16, range: u16) -> io::Result<()>;
    fn set_recv_conntrack(&mut self, queue_num: u16, enabled: bool) -> io::Result<()>;
    fn set_queue_max_len(&mut self, queue_num: u16, len: u32) -> io::Result<()>;
    fn set_read_buffer(&mut self, size: usize) -> io::Result<()>;
    fn set_nonblocking(&mut self, nonblocking: bool);
    fn recv(&mut self) -> io::Result<Message>;
    fn verdict(&mut self, msg: Message) -> io::Result<()>;
}

impl QueueBackend for Queue {
    fn bind(&mut self, queue_num: u16) -> io::Result<()> {
        Queue::bind(self, queue_num)
    }

    fn set_copy_range(&mut self, queue_num: u16, range: u16) -> io::Result<()> {
        Queue::set_copy_range(self, queue_num, range)
    }

    fn set_recv_conntrack(&mut self, queue_num: u16, enabled: bool) -> io::Result<()> {
        Queue::set_recv_conntrack(self, queue_num, enabled)
    }

    fn set_queue_max_len(&mut self, queue_num: u16, len: u32) -> io::Result<()> {
        Queue::set_queue_max_len(self, queue_num, len)
    }

    fn set_read_buffer(&mut self, size: usize) -> io::Result<()> {
        Queue::set_read_buffer(self, size)
    }

    fn set_nonblocking(&mut self, nonblocking: bool) {
        Queue::set_nonblocking(self, nonblocking);
    }

    fn recv(&mut self) -> io::Result<Message> {
        Queue::recv(self)
    }

    fn verdict(&mut self, msg: Message) -> io::Result<()> {
        Queue::verdict(self, msg)
    }
}

type QueueFactory = Arc<dyn Fn() -> io::Result<Box<dyn QueueBackend>> + Send + Sync>;

/// One NFQUEUE bound to a queue number.
pub struct NfqueueServer {
    queue_num: u16,
    handler: Option<PacketHandler>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    queue_factory: QueueFactory,
}

impl NfqueueServer {
    pub fn new(queue_num: u16) -> Self {
        Self {
            queue_num,
            handler: None,
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            queue_factory: Arc::new(|| Ok(Box::new(Queue::open()?))),
        }
    }

    pub fn queue_num(&self) -> u16 {
        self.queue_num
    }

    pub fn set_handler(&mut self, handler: PacketHandler) {
        self.handler = Some(handler);
    }

    /// Open the queue and start the receive/worker threads.
    ///
    /// `nfq.Open`/`bind`/queue-configuration failures are reported
    /// synchronously (the Go server returns them from `Start`), so a caller
    /// never ends up with firewall rules installed but no queue reader. The
    /// read-buffer tuning is best-effort, exactly like Go's
    /// `nf.Con.SetReadBuffer` log-and-continue.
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
        let mut queue = (self.queue_factory)()?;
        queue.bind(self.queue_num)?;
        queue.set_copy_range(self.queue_num, MAX_PACKET_LEN)?;
        queue.set_recv_conntrack(self.queue_num, true)?;
        queue.set_queue_max_len(self.queue_num, MAX_QUEUE_LEN)?;
        if let Err(error) = queue.set_read_buffer(INITIAL_READ_BUFFER) {
            log::warn!("nfqueue set_read_buffer error={error}");
        }
        queue.set_nonblocking(true);

        let (result_tx, result_rx) = mpsc::channel::<WorkResult>();
        let pool = spawn_workers(worker_count(), handler, result_tx)?;

        self.stop.store(false, Ordering::SeqCst);
        let stop = self.stop.clone();
        let queue_num = self.queue_num;
        self.thread = Some(
            std::thread::Builder::new()
                .name(format!("nfqueue-{queue_num}"))
                .spawn(move || {
                    run_queue(
                        queue,
                        queue_num,
                        stop,
                        pool.senders,
                        pool.workers,
                        result_rx,
                    )
                })?,
        );
        Ok(())
    }

    /// Stop the receive thread, drain the workers and close the queue.
    pub fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A verdict produced by a worker, applied by the receive thread (which owns
/// the netlink socket).
struct WorkResult {
    message: Message,
    verdict: NfqVerdict,
}

/// `max(runtime.NumCPU(), 2)` from Go.
fn worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .max(2)
}

struct WorkerPool {
    senders: Vec<SyncSender<Message>>,
    workers: Vec<JoinHandle<()>>,
}

fn spawn_workers(
    count: usize,
    handler: PacketHandler,
    result_tx: Sender<WorkResult>,
) -> io::Result<WorkerPool> {
    let mut senders = Vec::with_capacity(count);
    let mut workers = Vec::with_capacity(count);
    for worker_id in 0..count {
        let (sender, receiver) = mpsc::sync_channel::<Message>(WORKER_CHAN_LEN);
        let result_tx = result_tx.clone();
        let handler = handler.clone();
        match std::thread::Builder::new()
            .name(format!("nfqueue-worker-{worker_id}"))
            .spawn(move || worker_loop(worker_id, receiver, result_tx, handler))
        {
            Ok(worker) => {
                senders.push(sender);
                workers.push(worker);
            }
            Err(error) => {
                // Drop the senders already handed to workers so they exit,
                // then reap the threads before reporting the failure.
                drop(senders);
                for worker in workers {
                    let _ = worker.join();
                }
                return Err(error);
            }
        }
    }
    Ok(WorkerPool { senders, workers })
}

fn worker_loop(
    worker_id: usize,
    receiver: Receiver<Message>,
    result_tx: Sender<WorkResult>,
    handler: PacketHandler,
) {
    log::debug!("nfqueue worker started id={worker_id}");
    while let Ok(mut message) = receiver.recv() {
        let verdict = process_packet(&mut message, &handler);
        if result_tx
            .send(WorkResult {
                message,
                verdict,
            })
            .is_err()
        {
            break;
        }
    }
    log::debug!("nfqueue worker stopped id={worker_id}");
}

fn process_packet(message: &mut Message, handler: &PacketHandler) -> NfqVerdict {
    let payload = message.get_payload().to_vec();
    let ct = ct_bytes(message);
    let packet_id = message.get_packet_id();
    let attribute = NfAttribute {
        payload,
        ct,
        packet_id,
    };
    let mut packet = match Packet::new(attribute) {
        Ok(packet) => packet,
        Err(error) => {
            log::warn!("NewPacket error={error} packet_id={packet_id}");
            return NfqVerdict::accept();
        }
    };
    handler(&mut packet)
}

fn run_queue(
    mut queue: Box<dyn QueueBackend>,
    queue_num: u16,
    stop: Arc<AtomicBool>,
    senders: Vec<SyncSender<Message>>,
    workers: Vec<JoinHandle<()>>,
    result_rx: Receiver<WorkResult>,
) {
    log::debug!("nfqueue started queue={queue_num}");
    let mut grown = false;

    while !stop.load(Ordering::SeqCst) {
        drain_results(&mut *queue, &result_rx);
        match queue.recv() {
            Ok(message) => dispatch(&mut *queue, &senders, message),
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

    // Closing the dispatch channels lets the workers drain their queues and
    // exit; join before applying the remaining verdicts so the receive thread
    // is the last owner of the netlink socket.
    drop(senders);
    for worker in workers {
        let _ = worker.join();
    }
    drain_results(&mut *queue, &result_rx);
    log::debug!("nfqueue stopped queue={queue_num}");
}

fn is_no_buffer_space(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::ENOSPC))
        || error.to_string().contains("No buffer space")
}

fn dispatch(queue: &mut dyn QueueBackend, senders: &[SyncSender<Message>], message: Message) {
    let index = worker_index(&message, senders.len());
    match senders[index].try_send(message) {
        Ok(()) => {}
        Err(TrySendError::Full(message)) => {
            log::warn!("Worker channel full, accepting packet without processing");
            accept_without_processing(queue, message);
        }
        Err(TrySendError::Disconnected(message)) => {
            log::warn!("Worker channel closed, accepting packet without processing");
            accept_without_processing(queue, message);
        }
    }
}

fn accept_without_processing(queue: &mut dyn QueueBackend, mut message: Message) {
    message.set_verdict(Verdict::Accept);
    if let Err(error) = queue.verdict(message) {
        log::warn!("nfqueue verdict error={error}");
    }
}

fn drain_results(queue: &mut dyn QueueBackend, result_rx: &Receiver<WorkResult>) {
    while let Ok(result) = result_rx.try_recv() {
        apply_verdict(queue, result);
    }
}

fn apply_verdict(queue: &mut dyn QueueBackend, result: WorkResult) {
    let mut message = result.message;
    let verdict = result.verdict;
    if let Some(payload) = verdict.payload {
        message.set_payload(payload);
    }
    if let Some(mark) = verdict.ct_mark {
        message.set_conntrack_mark(mark);
    }
    message.set_verdict(if verdict.accept {
        Verdict::Accept
    } else {
        Verdict::Drop
    });
    if let Err(error) = queue.verdict(message) {
        log::warn!("nfqueue verdict error={error}");
    }
}

/// `computeWorkerIndex`: conntrack id when present, otherwise the TCP 4-tuple
/// flow hash.
fn worker_index(message: &Message, num_workers: usize) -> usize {
    let flow_id = flow_id_for(
        message.get_conntrack().map(|conntrack| conntrack.get_id()),
        message.get_payload(),
    );
    (flow_id % num_workers as u32) as usize
}

/// `CTA_ID` when conntrack info is present, otherwise the packet flow hash.
fn flow_id_for(ct_id: Option<u32>, payload: &[u8]) -> u32 {
    match ct_id {
        Some(id) => id,
        None => compute_flow_hash(payload),
    }
}

/// FNV-1a hash of the TCP 4-tuple (`computeFlowHash` in Go).
fn compute_flow_hash(packet: &[u8]) -> u32 {
    if packet.is_empty() {
        return 0;
    }
    let version = (packet[0] >> 4) & 0x0F;
    let mut hash = FNV_OFFSET_BASIS;

    match version {
        4 => {
            // IPv4: IP header is at least 20 bytes.
            if packet.len() < 20 {
                return 0;
            }
            // Source IP (12..16) and destination IP (16..20).
            fnv1a_update(&mut hash, &packet[12..20]);

            // TCP (protocol 6): IHL (lower 4 bits of byte 0) * 4, then the
            // TCP source/destination ports.
            let protocol = packet[9];
            if protocol == 6 {
                let ihl = ((packet[0] & 0x0F) as usize) * 4;
                if packet.len() >= ihl + 4 {
                    fnv1a_update(&mut hash, &packet[ihl..ihl + 4]);
                }
            }
        }
        6 => {
            // IPv6: IP header is at least 40 bytes; addresses are 8..40.
            if packet.len() < 40 {
                return 0;
            }
            fnv1a_update(&mut hash, &packet[8..40]);
            let next_header = packet[6];
            if next_header == 6 && packet.len() >= 44 {
                fnv1a_update(&mut hash, &packet[40..44]);
            }
        }
        _ => {}
    }

    hash
}

const FNV_OFFSET_BASIS: u32 = 2_166_136_261;
const FNV_PRIME: u32 = 16_777_619;

fn fnv1a_update(hash: &mut u32, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u32::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME);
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

/// Queue configuration failures injected by tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestQueueFailure {
    Open,
    Bind,
    CopyRange,
    Conntrack,
    MaxLen,
    ReadBuffer,
}

#[cfg(test)]
impl NfqueueServer {
    /// Replace the real netlink queue with a mock that fails at `failure`.
    pub(crate) fn set_test_queue_failure(&mut self, failure: TestQueueFailure) {
        self.queue_factory = Arc::new(move || {
            if failure == TestQueueFailure::Open {
                return Err(io::Error::other("mock queue open failure"));
            }
            Ok(Box::new(MockQueue { failure }))
        });
    }
}

#[cfg(test)]
struct MockQueue {
    failure: TestQueueFailure,
}

#[cfg(test)]
impl QueueBackend for MockQueue {
    fn bind(&mut self, _queue_num: u16) -> io::Result<()> {
        if self.failure == TestQueueFailure::Bind {
            Err(io::Error::other("mock bind failure"))
        } else {
            Ok(())
        }
    }

    fn set_copy_range(&mut self, _queue_num: u16, _range: u16) -> io::Result<()> {
        if self.failure == TestQueueFailure::CopyRange {
            Err(io::Error::other("mock copy range failure"))
        } else {
            Ok(())
        }
    }

    fn set_recv_conntrack(&mut self, _queue_num: u16, _enabled: bool) -> io::Result<()> {
        if self.failure == TestQueueFailure::Conntrack {
            Err(io::Error::other("mock conntrack failure"))
        } else {
            Ok(())
        }
    }

    fn set_queue_max_len(&mut self, _queue_num: u16, _len: u32) -> io::Result<()> {
        if self.failure == TestQueueFailure::MaxLen {
            Err(io::Error::other("mock queue max len failure"))
        } else {
            Ok(())
        }
    }

    fn set_read_buffer(&mut self, _size: usize) -> io::Result<()> {
        if self.failure == TestQueueFailure::ReadBuffer {
            Err(io::Error::other("mock read buffer failure"))
        } else {
            Ok(())
        }
    }

    fn set_nonblocking(&mut self, _nonblocking: bool) {}

    fn recv(&mut self) -> io::Result<Message> {
        Err(io::ErrorKind::WouldBlock.into())
    }

    fn verdict(&mut self, _msg: Message) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accept_handler() -> PacketHandler {
        Arc::new(|_packet: &mut Packet| NfqVerdict::accept())
    }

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

    #[test]
    fn start_propagates_copy_range_failure() {
        let mut server = NfqueueServer::new(10201);
        server.set_handler(accept_handler());
        server.set_test_queue_failure(TestQueueFailure::CopyRange);
        assert!(server.start().is_err());
    }

    #[test]
    fn start_propagates_conntrack_failure() {
        let mut server = NfqueueServer::new(10201);
        server.set_handler(accept_handler());
        server.set_test_queue_failure(TestQueueFailure::Conntrack);
        assert!(server.start().is_err());
    }

    #[test]
    fn start_propagates_queue_max_len_failure() {
        let mut server = NfqueueServer::new(10201);
        server.set_handler(accept_handler());
        server.set_test_queue_failure(TestQueueFailure::MaxLen);
        assert!(server.start().is_err());
    }

    #[test]
    fn start_propagates_bind_and_open_failures() {
        for failure in [TestQueueFailure::Open, TestQueueFailure::Bind] {
            let mut server = NfqueueServer::new(10201);
            server.set_handler(accept_handler());
            server.set_test_queue_failure(failure);
            assert!(server.start().is_err(), "failure={failure:?}");
        }
    }

    #[test]
    fn read_buffer_failure_is_non_fatal() {
        let mut server = NfqueueServer::new(10201);
        server.set_handler(accept_handler());
        server.set_test_queue_failure(TestQueueFailure::ReadBuffer);
        server.start().expect("read buffer tuning is best-effort");
        server.close();
    }

    fn tcp_flow_payload(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut payload = vec![0u8; 40];
        payload[0] = 0x45;
        payload[2..4].copy_from_slice(&40u16.to_be_bytes());
        payload[8] = 64;
        payload[9] = 6;
        payload[12..16].copy_from_slice(&src);
        payload[16..20].copy_from_slice(&dst);
        payload[20..22].copy_from_slice(&sport.to_be_bytes());
        payload[22..24].copy_from_slice(&dport.to_be_bytes());
        payload[32] = 0x50;
        payload
    }

    #[test]
    fn flow_hash_keys_the_tcp_four_tuple() {
        let base = tcp_flow_payload([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80);
        let same_flow = tcp_flow_payload([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80);
        let other_port = tcp_flow_payload([10, 0, 0, 1], [10, 0, 0, 2], 1234, 443);
        let other_host = tcp_flow_payload([10, 0, 0, 3], [10, 0, 0, 2], 1234, 80);
        assert_eq!(compute_flow_hash(&base), compute_flow_hash(&same_flow));
        assert_ne!(compute_flow_hash(&base), compute_flow_hash(&other_port));
        assert_ne!(compute_flow_hash(&base), compute_flow_hash(&other_host));
    }

    #[test]
    fn flow_hash_matches_go_fnv_vectors() {
        // Expected value computed with Go's `hash/fnv.New32a()` over the same
        // byte ranges (`computeFlowHash`).
        let payload = tcp_flow_payload([192, 168, 1, 10], [8, 8, 8, 8], 54321, 443);
        assert_eq!(compute_flow_hash(&payload), 0x30bb_8079);
    }

    #[test]
    fn flow_selection_prefers_the_conntrack_id() {
        let payload = tcp_flow_payload([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80);
        assert_eq!(flow_id_for(Some(17), &payload), 17);
        assert_eq!(
            flow_id_for(None, &payload),
            compute_flow_hash(&payload)
        );
    }

    #[test]
    fn same_flow_hashes_to_the_same_worker() {
        let first = tcp_flow_payload([10, 0, 0, 1], [10, 0, 0, 2], 1234, 80);
        let mut second = first.clone();
        second[32] = 0x50;
        second.extend_from_slice(b"payload does not change the tuple");
        assert_eq!(
            flow_id_for(None, &first) % 8,
            flow_id_for(None, &second) % 8
        );
    }

    #[test]
    fn short_and_unknown_packets_match_go_hash_fallbacks() {
        assert_eq!(compute_flow_hash(&[]), 0);
        // IPv4/IPv6 shorter than their fixed header.
        assert_eq!(compute_flow_hash(&[0x45, 0, 0]), 0);
        assert_eq!(compute_flow_hash(&[0x60; 20]), 0);
        // Unknown IP version: Go's FNV object has no bytes written yet.
        assert_eq!(compute_flow_hash(&[0x00; 40]), FNV_OFFSET_BASIS);
    }
}
