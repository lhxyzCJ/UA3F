//! Port of `internal/bpf/sockmap`: a `sockhash` plus a peer-cookie map and
//! the `sk_skb/stream_parser` / `sk_skb/stream_verdict` programs.
//!
//! `Add` inserts both socket descriptors into the sockhash (keyed by
//! `SO_COOKIE`) and records the peer cookies; `stream_verdict` then redirects
//! buffers between the two sockets entirely in the kernel. `Delete` removes
//! the cookies again when a connection finishes.
//!
//! The object is the unmodified Go `sockmap_bpf{el,be}.o`. Programs are
//! attached to the sockhash with [`SkSkb::attach`] first (BPF_LINK_CREATE on
//! kernels >= 6.10, BPF_PROG_ATTACH inside aya otherwise). If aya's link
//! attach fails, the setup retries both programs with a raw
//! `bpf(BPF_PROG_ATTACH)` call, mirroring Go's `attachSockmapLink` ->
//! `attachSockmapProgAttach` fallback. Raw attachments are detached explicitly
//! with `bpf(BPF_PROG_DETACH)` before the [`Ebpf`] handle is dropped; the aya
//! links detach through their RAII link table.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

use aya::maps::hash_map::HashMap;
use aya::maps::sock::SockMapFd;
use aya::maps::{MapData, MapError, SockHash};
use aya::programs::sk_skb::SkSkbLinkId;
use aya::programs::{ProgramError, ProgramFd, SkSkb};
use aya::{Ebpf, EbpfLoader};
use thiserror::Error;

#[cfg(target_endian = "little")]
const SOCKMAP_OBJECT: &[u8] = aya::include_bytes_aligned!("../../obj/sockmap_bpfel.o");
#[cfg(target_endian = "big")]
const SOCKMAP_OBJECT: &[u8] = aya::include_bytes_aligned!("../../obj/sockmap_bpfeb.o");

const SOCKHASH: &str = "sockhash";
const PEER: &str = "peer";
const STREAM_PARSER: &str = "stream_parser";
const STREAM_VERDICT: &str = "stream_verdict";

/// `enum bpf_cmd` values used by the raw fallback (`linux/bpf.h`).
const BPF_PROG_ATTACH: libc::c_int = 8;
const BPF_PROG_DETACH: libc::c_int = 9;
/// `enum bpf_attach_type::BPF_SK_SKB_STREAM_{PARSER,VERDICT}` (stable UAPI).
const BPF_SK_SKB_STREAM_PARSER: u32 = 4;
const BPF_SK_SKB_STREAM_VERDICT: u32 = 5;

/// Errors from loading/attaching/updating the sockmap object.
#[derive(Debug, Error)]
pub enum SockmapError {
    #[error("load sockmap object: {0}")]
    LoadObject(#[from] aya::EbpfError),
    #[error("sockmap map {name} not present in object")]
    MissingMap { name: &'static str },
    #[error("sockmap map {name}: {source}")]
    Map {
        name: &'static str,
        #[source]
        source: MapError,
    },
    #[error("sockmap map fd: {0}")]
    MapFd(#[source] std::io::Error),
    #[error("sockmap program {name} not present in object")]
    MissingProgram { name: &'static str },
    #[error("load sockmap program {name}: {source}")]
    LoadProgram {
        name: &'static str,
        #[source]
        source: ProgramError,
    },
    #[error("attach sockmap program {name}: {source}")]
    AttachProgram {
        name: &'static str,
        #[source]
        source: ProgramError,
    },
    #[error("raw prog-attach fallback for {name} failed: {source}")]
    RawAttach {
        name: &'static str,
        #[source]
        source: io::Error,
    },
    #[error(
        "link attach failed for {link_program} ({link_error}); \
         raw prog-attach fallback for {name} failed: {source}"
    )]
    RawFallback {
        name: &'static str,
        link_program: &'static str,
        link_error: String,
        #[source]
        source: io::Error,
    },
    #[error("sockmap is closed")]
    Closed,
}

/// The loaded object plus the attachments that aya does not own (the raw
/// `BPF_PROG_ATTACH` fallback).
struct State {
    bpf: Ebpf,
    raw: Vec<RawAttach>,
}

/// The loaded sockmap (`sockmap.Sockmap` in Go).
pub struct Sockmap {
    state: Mutex<Option<State>>,
}

/// A program attached with `bpf(BPF_PROG_ATTACH)`.
///
/// The kernel keeps its own references for the duration of the attachment,
/// but the duplicated descriptors are retained so `close()` can issue the
/// matching `BPF_PROG_DETACH` after the [`Ebpf`] handle has been consumed.
struct RawAttach {
    target_fd: OwnedFd,
    program_fd: OwnedFd,
    attach_type: u32,
}

impl RawAttach {
    fn attach(target: &SockMapFd, program: &ProgramFd, attach_type: u32) -> io::Result<Self> {
        let target_fd = target.as_fd().try_clone_to_owned()?;
        let program_fd = program.as_fd().try_clone_to_owned()?;
        bpf_prog_attach(target_fd.as_raw_fd(), program_fd.as_raw_fd(), attach_type)?;
        Ok(Self {
            target_fd,
            program_fd,
            attach_type,
        })
    }
}

/// `union bpf_attr` prefix used by `BPF_PROG_ATTACH`/`BPF_PROG_DETACH`.
#[repr(C)]
#[derive(Default)]
struct BpfProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
}

fn bpf_call(cmd: libc::c_int, attr: &BpfProgAttachAttr) -> io::Result<()> {
    // SAFETY: `attr` is a valid `union bpf_attr` prefix and the syscall only
    // reads it. `SYS_bpf` exists on every Linux architecture.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *const BpfProgAttachAttr,
            std::mem::size_of::<BpfProgAttachAttr>(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn bpf_prog_attach(target_fd: RawFd, program_fd: RawFd, attach_type: u32) -> io::Result<()> {
    bpf_call(
        BPF_PROG_ATTACH,
        &BpfProgAttachAttr {
            target_fd: target_fd as u32,
            attach_bpf_fd: program_fd as u32,
            attach_type,
            ..Default::default()
        },
    )
}

fn bpf_prog_detach(target_fd: RawFd, program_fd: RawFd, attach_type: u32) -> io::Result<()> {
    bpf_call(
        BPF_PROG_DETACH,
        &BpfProgAttachAttr {
            target_fd: target_fd as u32,
            attach_bpf_fd: program_fd as u32,
            attach_type,
            ..Default::default()
        },
    )
}

/// Detaches every raw attachment, best effort. Kept generic so the
/// bookkeeping (drain order, one syscall per record, continue on error) is
/// unit-testable without capabilities.
fn detach_raw_attaches<F>(attaches: &mut Vec<RawAttach>, mut detach: F)
where
    F: FnMut(RawFd, RawFd, u32) -> io::Result<()>,
{
    for attach in attaches.drain(..) {
        if let Err(error) = detach(
            attach.target_fd.as_raw_fd(),
            attach.program_fd.as_raw_fd(),
            attach.attach_type,
        ) {
            log::warn!(
                "BPF sockmap raw detach failed attach_type={} error={error}",
                attach.attach_type
            );
        }
    }
}

impl Sockmap {
    /// `NewSockmap`: returns `None` when `bpf-offload` is disabled. Any
    /// load/attach failure is returned (the Go server aborts startup).
    pub fn new(enabled: bool) -> Result<Option<Self>, SockmapError> {
        Self::new_with(enabled, false)
    }

    fn new_with(enabled: bool, force_prog_attach: bool) -> Result<Option<Self>, SockmapError> {
        if !enabled {
            return Ok(None);
        }

        let mut bpf = load_object()?;

        // Clone the sockhash fd before borrowing the programs mutably: the
        // programs attach to this map and must keep a valid fd for the
        // lifetime of the object.
        let map_fd = {
            let sockhash: SockHash<&MapData, u64> = SockHash::try_from(
                bpf.map(SOCKHASH)
                    .ok_or(SockmapError::MissingMap { name: SOCKHASH })?,
            )
            .map_err(|source| SockmapError::Map {
                name: SOCKHASH,
                source,
            })?;
            sockhash.fd().try_clone().map_err(SockmapError::MapFd)?
        };

        load_programs(&mut bpf)?;
        let raw = match attach_programs(&mut bpf, &map_fd, force_prog_attach) {
            Ok(raw) => raw,
            Err(error) => {
                // Dropping the object detaches any aya-managed links; raw
                // attachments are rolled back inside attach_programs.
                drop(bpf);
                return Err(error);
            }
        };

        Ok(Some(Self {
            state: Mutex::new(Some(State { bpf, raw })),
        }))
    }

    /// Test-only entry point that skips BPF_LINK_CREATE and exercises the raw
    /// `BPF_PROG_ATTACH` fallback path.
    #[cfg(test)]
    fn new_forced_prog_attach(enabled: bool) -> Result<Option<Self>, SockmapError> {
        Self::new_with(enabled, true)
    }

    /// `Sockmap.Add`: inserts both sockets and their peer cookies. If a step
    /// fails the already inserted entries are rolled back, like Go.
    pub fn add(&self, lfd: RawFd, rfd: RawFd, lc: u64, rc: u64) -> Result<(), SockmapError> {
        let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let state = guard.as_mut().ok_or(SockmapError::Closed)?;
        let bpf = &mut state.bpf;

        {
            let mut sockhash = sockhash_mut(bpf)?;
            sockhash
                .insert(&lc, lfd, 0)
                .map_err(|source| SockmapError::Map {
                    name: SOCKHASH,
                    source,
                })?;
            if let Err(source) = sockhash.insert(&rc, rfd, 0) {
                let _ = sockhash.remove(&lc);
                return Err(SockmapError::Map {
                    name: SOCKHASH,
                    source,
                });
            }
        }

        let peer_result: Result<(), SockmapError> = (|| {
            let mut peer = peer_mut(bpf)?;
            if let Err(source) = peer.insert(&rc, &lc, 0) {
                return Err(SockmapError::Map { name: PEER, source });
            }
            if let Err(source) = peer.insert(&lc, &rc, 0) {
                let _ = peer.remove(&rc);
                return Err(SockmapError::Map { name: PEER, source });
            }
            Ok(())
        })();
        if let Err(error) = peer_result {
            remove_sockhash(bpf, &[lc, rc]);
            return Err(error);
        }

        Ok(())
    }

    /// `Sockmap.Delete`: best-effort removal of both directions.
    pub fn delete(&self, lc: u64, rc: u64) -> Result<(), SockmapError> {
        let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let state = guard.as_mut().ok_or(SockmapError::Closed)?;
        let bpf = &mut state.bpf;

        let mut first_error = None;
        {
            let mut peer = peer_mut(bpf)?;
            for key in [lc, rc] {
                if let Err(source) = peer.remove(&key) {
                    if !is_missing(&source) && first_error.is_none() {
                        first_error = Some(SockmapError::Map { name: PEER, source });
                    }
                }
            }
        }
        {
            let mut sockhash = sockhash_mut(bpf)?;
            for key in [lc, rc] {
                if let Err(source) = sockhash.remove(&key) {
                    if !is_missing(&source) && first_error.is_none() {
                        first_error = Some(SockmapError::Map {
                            name: SOCKHASH,
                            source,
                        });
                    }
                }
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Detaches the programs and closes the maps. Idempotent; the same happens
    /// when the last [`Sockmap`] reference is dropped.
    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(mut state) = guard.take() {
            detach_raw_attaches(&mut state.raw, bpf_prog_detach);
            // Dropping the object detaches every aya-managed link.
            drop(state.bpf);
            log::debug!("BPF sockmap detached");
        }
    }

    /// Test helper: whether the object is still loaded.
    #[cfg(test)]
    fn is_loaded(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }

    /// Test helper: number of attachments handled by the raw fallback.
    #[cfg(test)]
    fn raw_attach_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|state| state.raw.len())
            .unwrap_or(0)
    }
}

impl Drop for Sockmap {
    fn drop(&mut self) {
        self.close();
    }
}

fn load_object() -> Result<Ebpf, SockmapError> {
    EbpfLoader::new()
        .load(SOCKMAP_OBJECT)
        .map_err(SockmapError::LoadObject)
}

fn load_programs(bpf: &mut Ebpf) -> Result<(), SockmapError> {
    for name in [STREAM_PARSER, STREAM_VERDICT] {
        let program = bpf
            .program_mut(name)
            .ok_or(SockmapError::MissingProgram { name })?;
        let sk_skb: &mut SkSkb = program
            .try_into()
            .map_err(|source| SockmapError::LoadProgram { name, source })?;
        sk_skb
            .load()
            .map_err(|source| SockmapError::LoadProgram { name, source })?;
    }
    Ok(())
}

/// Attaches both programs, preferring aya's link-based path.
///
/// Go's `NewSockmap` first tries `BPF_LINK_CREATE` for both programs and, if
/// either call fails, closes what it attached and retries both with
/// `BPF_PROG_ATTACH`. This function does the same: an aya link failure (or a
/// parser that succeeds followed by a failing verdict) rolls back the link and
/// falls back to raw prog-attach for the pair.
fn attach_programs(
    bpf: &mut Ebpf,
    map_fd: &SockMapFd,
    force_prog_attach: bool,
) -> Result<Vec<RawAttach>, SockmapError> {
    if !force_prog_attach {
        match attach_link(bpf, STREAM_PARSER, map_fd) {
            Ok(parser_link) => match attach_link(bpf, STREAM_VERDICT, map_fd) {
                Ok(_) => return Ok(Vec::new()),
                Err(error) => {
                    log::warn!(
                        "BPF sockmap link attach failed program={STREAM_VERDICT} error={error}; \
                         retrying with BPF_PROG_ATTACH"
                    );
                    detach_link(bpf, STREAM_PARSER, parser_link);
                    return attach_raw_pair(bpf, map_fd, Some((STREAM_VERDICT, error.to_string())));
                }
            },
            Err(error) => {
                log::warn!(
                    "BPF sockmap link attach failed program={STREAM_PARSER} error={error}; \
                     retrying with BPF_PROG_ATTACH"
                );
                return attach_raw_pair(bpf, map_fd, Some((STREAM_PARSER, error.to_string())));
            }
        }
    }

    attach_raw_pair(bpf, map_fd, None)
}

fn attach_link(
    bpf: &mut Ebpf,
    name: &'static str,
    map_fd: &SockMapFd,
) -> Result<SkSkbLinkId, SockmapError> {
    let program = bpf
        .program_mut(name)
        .ok_or(SockmapError::MissingProgram { name })?;
    let sk_skb: &mut SkSkb = program
        .try_into()
        .map_err(|source| SockmapError::LoadProgram { name, source })?;
    sk_skb
        .attach(map_fd)
        .map_err(|source| SockmapError::AttachProgram { name, source })
}

fn detach_link(bpf: &mut Ebpf, name: &'static str, link: SkSkbLinkId) {
    let Some(program) = bpf.program_mut(name) else {
        return;
    };
    if let Ok(sk_skb) = TryInto::<&mut SkSkb>::try_into(program) {
        if let Err(error) = sk_skb.detach(link) {
            log::warn!("BPF sockmap link detach failed program={name} error={error}");
        }
    }
}

/// Attaches both programs with raw `BPF_PROG_ATTACH`, rolling back the parser
/// if the verdict cannot be attached.
fn attach_raw_pair(
    bpf: &mut Ebpf,
    map_fd: &SockMapFd,
    link_error: Option<(&'static str, String)>,
) -> Result<Vec<RawAttach>, SockmapError> {
    let mut raw = Vec::with_capacity(2);
    for (name, attach_type) in [
        (STREAM_PARSER, BPF_SK_SKB_STREAM_PARSER),
        (STREAM_VERDICT, BPF_SK_SKB_STREAM_VERDICT),
    ] {
        match raw_attach_one(bpf, map_fd, name, attach_type) {
            Ok(attach) => raw.push(attach),
            Err(source) => {
                detach_raw_attaches(&mut raw, bpf_prog_detach);
                return Err(match &link_error {
                    Some((link_program, link_error)) => SockmapError::RawFallback {
                        name,
                        link_program,
                        link_error: link_error.clone(),
                        source,
                    },
                    None => SockmapError::RawAttach { name, source },
                });
            }
        }
    }
    Ok(raw)
}

fn raw_attach_one(
    bpf: &mut Ebpf,
    map_fd: &SockMapFd,
    name: &'static str,
    attach_type: u32,
) -> io::Result<RawAttach> {
    let program = bpf
        .program_mut(name)
        .ok_or_else(|| io::Error::other(format!("sockmap program {name} not present")))?;
    let program_fd = program
        .fd()
        .map_err(|error| io::Error::other(format!("program {name} fd: {error}")))?;
    RawAttach::attach(map_fd, program_fd, attach_type)
}

fn sockhash_mut(bpf: &mut Ebpf) -> Result<SockHash<&mut MapData, u64>, SockmapError> {
    SockHash::try_from(
        bpf.map_mut(SOCKHASH)
            .ok_or(SockmapError::MissingMap { name: SOCKHASH })?,
    )
    .map_err(|source| SockmapError::Map {
        name: SOCKHASH,
        source,
    })
}

fn peer_mut(bpf: &mut Ebpf) -> Result<HashMap<&mut MapData, u64, u64>, SockmapError> {
    HashMap::try_from(
        bpf.map_mut(PEER)
            .ok_or(SockmapError::MissingMap { name: PEER })?,
    )
    .map_err(|source| SockmapError::Map { name: PEER, source })
}

fn remove_sockhash(bpf: &mut Ebpf, keys: &[u64]) {
    if let Ok(mut sockhash) = sockhash_mut(bpf) {
        for key in keys {
            let _ = sockhash.remove(key);
        }
    }
}

fn is_missing(error: &MapError) -> bool {
    match error {
        MapError::KeyNotFound | MapError::ElementNotFound => true,
        MapError::SyscallError(error) => error.io_error.raw_os_error() == Some(libc::ENOENT),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bpf_available() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn disabled_offload_does_not_load_anything() {
        assert!(Sockmap::new(false).expect("disabled").is_none());
    }

    #[test]
    fn loads_sockmap_object_without_attaching() {
        if !bpf_available() {
            return;
        }
        let bpf = load_object().expect("load sockmap object");
        assert!(bpf.map(SOCKHASH).is_some());
        assert!(bpf.map(PEER).is_some());
        for name in [STREAM_PARSER, STREAM_VERDICT] {
            let program = bpf.program(name).expect("program");
            assert_eq!(program.prog_type(), aya::programs::ProgramType::SkSkb);
        }
    }

    #[test]
    fn attaches_and_closes() {
        if !bpf_available() {
            return;
        }
        let sockmap = Sockmap::new(true)
            .expect("load and attach sockmap")
            .expect("enabled");
        assert!(sockmap.is_loaded());
        assert_eq!(sockmap.raw_attach_count(), 0);
        sockmap.close();
        assert!(!sockmap.is_loaded());
        // Closing twice must stay a no-op.
        sockmap.close();
    }

    #[test]
    fn prog_attach_fallback_attaches_and_detaches() {
        if !bpf_available() {
            return;
        }
        let sockmap = Sockmap::new_forced_prog_attach(true)
            .expect("load and raw-attach sockmap")
            .expect("enabled");
        assert!(sockmap.is_loaded());
        assert_eq!(
            sockmap.raw_attach_count(),
            2,
            "parser and verdict must both use the raw fallback"
        );
        sockmap.close();
        assert!(!sockmap.is_loaded());
        assert_eq!(sockmap.raw_attach_count(), 0);
    }

    #[test]
    fn detach_bookkeeping_drains_every_attachment_best_effort() {
        let mut raw = Vec::new();
        let mut expected = Vec::new();
        for attach_type in [BPF_SK_SKB_STREAM_PARSER, BPF_SK_SKB_STREAM_VERDICT] {
            let target = std::fs::File::open("/dev/null").expect("target fd");
            let program = std::fs::File::open("/dev/null").expect("program fd");
            expected.push((target.as_raw_fd(), program.as_raw_fd(), attach_type));
            raw.push(RawAttach {
                target_fd: target.into(),
                program_fd: program.into(),
                attach_type,
            });
        }

        let mut calls = Vec::new();
        detach_raw_attaches(&mut raw, |target, program, attach_type| {
            calls.push((target, program, attach_type));
            // The first detach fails: the second must still be attempted.
            if calls.len() == 1 {
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            } else {
                Ok(())
            }
        });

        assert!(raw.is_empty(), "every raw attachment must be drained");
        assert_eq!(calls, expected, "one detach per recorded attachment");
    }

    #[test]
    fn add_and_delete_real_socket_cookies() {
        use std::os::fd::AsRawFd;

        if !bpf_available() {
            return;
        }
        let sockmap = Sockmap::new(true)
            .expect("load and attach sockmap")
            .expect("enabled");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        let lc = ua3f_core::common::socket_cookie(client.as_raw_fd()).expect("client cookie");
        let rc = ua3f_core::common::socket_cookie(server.as_raw_fd()).expect("server cookie");
        sockmap
            .add(client.as_raw_fd(), server.as_raw_fd(), lc, rc)
            .expect("map add");
        // The userspace copy tasks close the split read/write halves before
        // DeleteOffload runs; deletion uses only the cookies.
        drop(client);
        drop(server);
        drop(listener);
        sockmap.delete(lc, rc).expect("map delete");
        // Deleting an already removed pair is best-effort.
        sockmap.delete(lc, rc).expect("second delete");
    }
}
