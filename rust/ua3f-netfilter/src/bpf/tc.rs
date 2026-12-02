//! Port of `internal/bpf/tc`: the egress classifiers that rewrite IPv4
//! ID/TTL and the initial TCP SYN window/timestamp, and drop QUIC.
//!
//! The C program is unchanged; the committed object was only patched with
//! `llvm-objcopy --rename-section tc/egress=classifier` because aya rejects the
//! `tc/egress` section spelling. `target_ttl` is set through
//! [`EbpfLoader::override_global`] before the object is loaded, matching the
//! Go `targetTTL.Set` path.
//!
//! Attach uses aya's automatic backend selection: TCX on kernel >= 6.6 and
//! classic `cls_bpf` otherwise. If TCX attachment fails on a new kernel the
//! port explicitly falls back to `cls_bpf` (adding the clsact qdisc first), as
//! the Go code does. Links are owned by the [`Ebpf`] handle, so dropping or
//! closing [`Tc`] detaches every program.

use std::io;

use aya::programs::tc::SchedClassifierLinkId;
use aya::programs::{tc, ProgramError, SchedClassifier, TcAttach, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use thiserror::Error;
use ua3f_core::config::L3RewriteConfig;

use super::iface::{eligible_interfaces, TcInterface};

#[cfg(target_endian = "little")]
const TC_OBJECT: &[u8] = aya::include_bytes_aligned!("../../obj/tc_bpfel.o");
#[cfg(target_endian = "big")]
const TC_OBJECT: &[u8] = aya::include_bytes_aligned!("../../obj/tc_bpfeb.o");

/// Errors from loading/attaching tc programs.
#[derive(Debug, Error)]
pub enum TcError {
    #[error("load tc object: {0}")]
    LoadObject(#[from] aya::EbpfError),
    #[error("no TC program selected")]
    NoProgramSelected,
    #[error("no eligible interfaces for TC")]
    NoEligibleInterfaces,
    #[error("tc program {name} not present in object")]
    MissingProgram { name: &'static str },
    #[error("load tc program {name}: {source}")]
    LoadProgram {
        name: &'static str,
        #[source]
        source: ProgramError,
    },
    #[error("attach tc program {program} on {interface}: {source}")]
    AttachProgram {
        program: &'static str,
        interface: String,
        #[source]
        source: ProgramError,
    },
    #[error("ensure clsact qdisc on {interface}: {source}")]
    Qdisc {
        interface: String,
        #[source]
        source: tc::TcError,
    },
    #[error("list interfaces: {0}")]
    ListInterfaces(#[source] io::Error),
    #[error("list ipv4 default routes: {0}")]
    ListRoutes(#[source] io::Error),
    #[error("tc programs are already detached")]
    Closed,
}

/// The loaded tc object (`tcObjects` in Go).
pub struct Tc {
    bpf: Option<Ebpf>,
    programs: Vec<&'static str>,
    loaded: bool,
}

impl Tc {
    /// Loads the object and selects the programs enabled by `cfg` without
    /// attaching anything (`loadTc` + `selectedPrograms` in Go, split so the
    /// object-loading path can be tested independently).
    pub fn load(cfg: &L3RewriteConfig) -> Result<Self, TcError> {
        let programs = selected_programs(cfg);
        if programs.is_empty() {
            return Err(TcError::NoProgramSelected);
        }

        let mut loader = EbpfLoader::new();
        loader.override_global("target_ttl", &cfg.ttl_value, true);
        let bpf = loader.load(TC_OBJECT)?;

        Ok(Self {
            bpf: Some(bpf),
            programs,
            loaded: false,
        })
    }

    /// `NewTC`: loads the selected programs and attaches them to every
    /// eligible Ethernet/PPPoE interface that has IPv4 and a default route.
    pub fn new(cfg: &L3RewriteConfig) -> Result<Self, TcError> {
        let mut tc = Self::load(cfg)?;
        let interfaces = eligible_interfaces().map_err(TcError::ListInterfaces)?;
        if interfaces.is_empty() {
            return Err(TcError::NoEligibleInterfaces);
        }
        tc.attach_to(&interfaces)?;
        Ok(tc)
    }

    /// Attaches the selected programs to `interfaces`. Kept public for the
    /// root-only integration test (dummy interface) and advanced callers that
    /// have already done their own interface selection.
    pub fn attach_to(&mut self, interfaces: &[TcInterface]) -> Result<(), TcError> {
        if interfaces.is_empty() {
            return Err(TcError::NoEligibleInterfaces);
        }
        self.load_programs()?;

        if kernel_supports_tcx() {
            match self.attach_all(interfaces, false) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    log::warn!("TCX attach failed, falling back to classic cls_bpf error={error}");
                }
            }
        }
        self.attach_all(interfaces, true)
    }

    /// Attaches the selected programs with the classic `cls_bpf` backend
    /// (clsact qdisc + netlink filter). [`Self::attach_to`] normally chooses
    /// TCX/classic automatically; this entry point exists for tests and for
    /// deployments that must pin the netlink path.
    pub fn attach_classic_to(&mut self, interfaces: &[TcInterface]) -> Result<(), TcError> {
        if interfaces.is_empty() {
            return Err(TcError::NoEligibleInterfaces);
        }
        self.load_programs()?;
        self.attach_all(interfaces, true)
    }

    /// Detaches every attached program (via the aya link ownership) and closes
    /// the maps. Idempotent.
    pub fn close(&mut self) {
        if self.bpf.take().is_some() {
            log::debug!("BPF TC detached");
        }
        self.loaded = false;
    }

    /// Whether the object has been loaded (unit-test helper).
    #[cfg(test)]
    fn is_loaded(&self) -> bool {
        self.bpf.is_some()
    }

    fn load_programs(&mut self) -> Result<(), TcError> {
        if self.loaded {
            return Ok(());
        }
        let names = self.programs.clone();
        for name in names {
            let bpf = self.bpf.as_mut().ok_or(TcError::Closed)?;
            let program = bpf
                .program_mut(name)
                .ok_or(TcError::MissingProgram { name })?;
            let classifier: &mut SchedClassifier = program
                .try_into()
                .map_err(|source| TcError::LoadProgram { name, source })?;
            classifier
                .load()
                .map_err(|source| TcError::LoadProgram { name, source })?;
        }
        self.loaded = true;
        Ok(())
    }

    /// `attachAllTCX` / `attachAllClassic`.
    ///
    /// With `classic` the clsact qdisc is installed first (EEXIST is fine) and
    /// `TcAttach::Netlink` is selected explicitly; otherwise each program is
    /// attached through TCX. On failure the links already created by this call
    /// are detached before the error is returned.
    fn attach_all(&mut self, interfaces: &[TcInterface], classic: bool) -> Result<(), TcError> {
        let mut attached: Vec<(String, SchedClassifierLinkId)> = Vec::new();
        let names = self.programs.clone();

        for interface in interfaces {
            if classic {
                if let Err(source) = tc::qdisc_add_clsact(interface.index) {
                    let already_attached = matches!(
                        &source,
                        tc::TcError::NetlinkError(error)
                            if error.raw_os_error() == Some(libc::EEXIST)
                    );
                    if !already_attached {
                        self.detach_links(attached);
                        return Err(TcError::Qdisc {
                            interface: interface.name.clone(),
                            source,
                        });
                    }
                }
            }

            for (program_index, name) in names.iter().enumerate() {
                match self.attach_one(name, interface, classic, program_index) {
                    Ok(link) => attached.push((name.to_string(), link)),
                    Err(error) => {
                        self.detach_links(attached);
                        return Err(error);
                    }
                }
            }
        }

        log::info!(
            "BPF TC attached mode={} interfaces={} programs={}",
            if classic { "cls_bpf" } else { "tcx" },
            interfaces.len(),
            names.len()
        );
        Ok(())
    }

    fn attach_one(
        &mut self,
        name: &'static str,
        interface: &TcInterface,
        classic: bool,
        program_index: usize,
    ) -> Result<SchedClassifierLinkId, TcError> {
        let bpf = self.bpf.as_mut().ok_or(TcError::Closed)?;
        let program = bpf
            .program_mut(name)
            .ok_or(TcError::MissingProgram { name })?;
        let classifier: &mut SchedClassifier =
            program
                .try_into()
                .map_err(|source| TcError::AttachProgram {
                    program: name,
                    interface: interface.name.clone(),
                    source,
                })?;
        let attach = if classic {
            TcAttach::Netlink {
                parent: TcAttachType::Egress.into(),
                options: classic_options(program_index),
            }
        } else {
            TcAttach::Tcx {
                attach_type: TcAttachType::Egress,
                order: Default::default(),
            }
        };
        classifier
            .attach(interface.index, attach)
            .map_err(|source| TcError::AttachProgram {
                program: name,
                interface: interface.name.clone(),
                source,
            })
    }

    fn detach_links(&mut self, links: Vec<(String, SchedClassifierLinkId)>) {
        for (name, link) in links {
            let Some(bpf) = self.bpf.as_mut() else {
                return;
            };
            let Some(program) = bpf.program_mut(&name) else {
                continue;
            };
            if let Ok(classifier) = TryInto::<&mut SchedClassifier>::try_into(program) {
                if let Err(error) = classifier.detach(link) {
                    log::warn!("detach tc program {name} error={error}");
                }
            }
        }
    }
}

impl Drop for Tc {
    fn drop(&mut self) {
        // aya detaches every link still owned by the programs when the Ebpf
        // handle (and therefore the programs' link tables) is dropped.
        self.bpf.take();
    }
}

/// Netlink filter options for the classic `cls_bpf` backend.
///
/// Go `addClsBpfFilter` pins `priority = tcFilterPri + index` and
/// `handle = tcFilterHnd + index` (both start at 1) so the filter can be
/// identified deterministically; aya's netlink encoder derives the same
/// `tcm_info`/`tcm_handle` from these options.
///
/// aya hardcodes the filter protocol to `ETH_P_ALL` in
/// `netlink_qdisc_attach`/`_detach`; Go uses `ETH_P_IP`. The C programs inspect
/// the L2 header and ignore non-IPv4 traffic, so behaviour matches, but the
/// kernel filter matches a wider protocol set. Setting `ETH_P_IP` would need
/// a custom netlink encoder and is deliberately left as a known limitation.
fn classic_options(program_index: usize) -> tc::NlOptions {
    let handle = 1 + u32::try_from(program_index).unwrap_or(u32::MAX);
    tc::NlOptions {
        priority: 1 + u16::try_from(program_index).unwrap_or(u16::MAX),
        handle: tc::TcHandle::from(handle),
        classid: None,
    }
}

/// `selectedPrograms`: same order and log messages as the Go function.
pub fn selected_programs(cfg: &L3RewriteConfig) -> Vec<&'static str> {
    let mut programs = Vec::new();
    if cfg.ipid {
        programs.push("set_ip_id_zero");
        log::info!("Selected TC program Set IP ID=true");
    }
    if cfg.ttl {
        programs.push("set_ip_ttl");
        log::info!(
            "Selected TC program Set TTL=true TTL Value={}",
            cfg.ttl_value
        );
    }
    if cfg.tcpwin {
        programs.push("set_tcp_syn_window");
        log::info!("Selected TC program Set TCP Initial Window=true");
    }
    if cfg.tcpts {
        programs.push("clear_tcp_syn_ts");
        log::info!("Selected TC program Clear TCP Timestamp=true");
    }
    if cfg.block_quic {
        programs.push("block_quic");
        log::info!("Selected TC program Block QUIC=true");
    }
    programs
}

/// aya's automatic attach picks TCX on kernel >= 6.6.0; the explicit retry
/// uses the same boundary.
fn kernel_supports_tcx() -> bool {
    matches!(
        aya::util::KernelVersion::current(),
        Ok(version) if version >= aya::util::KernelVersion::new(6, 6, 0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bpf_available() -> bool {
        // Loading a BPF object needs CAP_BPF (or root on older kernels). The
        // unit tests still exercise the pure helpers when unprivileged.
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    fn all_flags() -> L3RewriteConfig {
        L3RewriteConfig {
            ttl: true,
            ttl_value: 64,
            ipid: true,
            tcpwin: true,
            tcpts: true,
            block_quic: true,
            ..Default::default()
        }
    }

    #[test]
    fn selects_programs_in_go_order() {
        let cfg = all_flags();
        assert_eq!(
            selected_programs(&cfg),
            vec![
                "set_ip_id_zero",
                "set_ip_ttl",
                "set_tcp_syn_window",
                "clear_tcp_syn_ts",
                "block_quic",
            ]
        );
    }

    #[test]
    fn classic_filters_use_go_priority_and_handle() {
        for index in 0..5 {
            let options = classic_options(index);
            assert_eq!(options.priority, 1 + index as u16);
            assert_eq!(u32::from(options.handle), 1 + index as u32);
            assert_eq!(options.classid, None);
        }
    }

    #[test]
    fn no_selected_program_is_an_error() {
        let error = match Tc::load(&L3RewriteConfig::default()) {
            Ok(_) => panic!("must fail"),
            Err(error) => error,
        };
        assert!(matches!(error, TcError::NoProgramSelected));
    }

    #[test]
    fn loads_tc_object_without_attaching() {
        if !bpf_available() {
            return;
        }
        let cfg = all_flags();
        let tc = Tc::load(&cfg).expect("load tc object");
        assert!(tc.is_loaded());
        let bpf = tc.bpf.as_ref().expect("bpf");
        for name in &tc.programs {
            assert!(bpf.program(name).is_some(), "missing program {name}");
        }
        // No link was created: the object has only been parsed/mapped.
        assert!(!tc.loaded);
    }
}
