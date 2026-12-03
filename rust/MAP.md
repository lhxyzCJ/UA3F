# UA3F → Rust: whole-app map

Source: Go module `github.com/sunbk201/ua3f`, branch `rust` at commit `8747234`
(identical to `master`). The Rust rewrite lives in `rust/` on the same branch;
the Go tree stays untouched so the two implementations can be compared.

Generated from `rust-anything analyze . --whole-app` (plan JSON kept at
`/tmp/ua3f-whole.json` during the port).

## Shape and entry point

- Shape: `cli`
- Entry point: `main.go` → `cmd/root.go` (`cobra` command + `viper` flags/env/config)
- Runtime: Linux daemon (OpenWrt-focused) with transparent-proxy modes
  (`SOCKS5`, `HTTP`, `TPROXY`, `REDIRECT`, `NFQUEUE`), optional MITM, HTTP API.

## Rust workspace layout

| Crate | Modules | Go source |
| --- | --- | --- |
| `ua3f-core` | `config`, `sniff`, `common`, `log`, `daemon`, `statistics` | `internal/config`, `internal/sniff`, `internal/common`, `internal/log`, `internal/daemon`, `internal/statistics` |
| `ua3f-rule` | `rule`, `match`, `action::{header, body, redirect}` | `internal/rule/...` |
| `ua3f-rewrite` | `rewrite` | `internal/rewrite` |
| `ua3f-mitm` | `mitm` | `internal/mitm` |
| `ua3f-netfilter` | `netfilter`, `bpf::{sockmap, tc}`, `netlink` | `internal/netfilter`, `internal/bpf/...`, `internal/server/netlink` |
| `ua3f-server` | `base`, `http`, `socks5`, `redirect`, `tproxy`, `nfqueue`, `desync` | `internal/server/...` |
| `ua3f-api` | `api` | `internal/api` |
| `ua3f-cli` | `main`, `cli` | `main.go`, `cmd/` |

The workspace currently contains `ua3f-core` (config, sniff, common, log,
daemon, statistics), `ua3f-paths` (Go-compatible path helpers extracted so the
`rust-anything` gate can read the log port without pulling in process spawning),
`ua3f-rule` (actions, matchers, rule engine), `ua3f-rewrite` (Direct/Global/
Rule/Packet rewriters) and `ua3f-api` (HTTP API server). The other crates are
created when their wave starts.

## Port waves (from `rust-anything analyze --whole-app`)

Status: `[x]` ported + tested, `[~]` in progress, `[ ]` planned, `[!]` deferred
(needs upstream/user work or toolchain unavailable in this environment).

| Wave | Unit | LOC | Rust | Status |
| --- | --- | --- | --- | --- |
| 0 | `internal/config/` | 244 | `ua3f-core::config` | [x] |
| 0 | `internal/sniff/` | 374 | `ua3f-core::sniff` | [x] |
| 1 | `internal/bpf/sockmap/` | 325 | `ua3f-netfilter::bpf::sockmap` | [x] aya 0.16 loader for the unchanged C object; `sockhash` + `peer` maps keyed by `SO_COOKIE`, `stream_parser`/`stream_verdict` attached to the sockhash, RAII detach (DECISIONS A22) |
| 1 | `internal/bpf/tc/` | 482 | `ua3f-netfilter::bpf::tc` | [x] aya 0.16 loader; committed objects patched `tc/egress`→`classifier`; `target_ttl` global, five egress programs, TCX with classic `cls_bpf` fallback, Go-compatible interface/default-route selection, RAII detach (DECISIONS A22) |
| 1 | `internal/common/` | 976 | `ua3f-core::common` | [x] |
| 1 | `internal/daemon/` | 188 | `ua3f-core::daemon` | [x] |
| 1 | `internal/log/` | 261 | `ua3f-core::log` | [x] |
| 2 | `internal/mitm/` | 356 | `ua3f-mitm::mitm` | [x] CA/cert cache/hostname filter/TLS middleman (`openssl` PKCS#12 + `rustls`); prelude replay (DECISIONS A18) |
| 2 | `internal/netfilter/` | 758 | `ua3f-netfilter::{firewall,nftables,iptables}` | [x] shell-out to `nft`/`iptables`/`ipset`/`ip`/`sysctl` through a `Runner` trait (mockable), auto backend detection, LAN/nexthop/GID discovery, tproxy route + skip-IP/domain sets (DECISIONS A20) |
| 2 | `internal/rule/action/redirect/` | 257 | `ua3f-rule::action::redirect` | [x] raw HTTP response written through `ConnLink::write_l`; same-host and cross-host `REDIRECT-HEADER` (per-request ureq with `SO_MARK`, gzip/redirect/User-Agent parity, streamed response, backpressure) (DECISIONS A15/A23) |
| 2 | `internal/statistics/` | 432 | `ua3f-core::statistics` | [x] |
| 3 | `internal/rule/action/body/` | 95 | `ua3f-rule::action::body` | [x] |
| 3 | `internal/rule/action/header/` | 343 | `ua3f-rule::action::header` | [x] |
| 4 | `internal/rule/action/` | 231 | `ua3f-rule::action` | [x] |
| 5 | `internal/rule/match/` | 778 | `ua3f-rule::matcher` | [x] (`match` is a Rust keyword) |
| 5 | `internal/server/base/` | 687 | `ua3f-server::base` | [x] per-direction ordered writer tasks, TLS/HTTP sniffing, request/response rule loop, drop/reject, cache, WebSocket fallback, `SO_MARK` connect + `SO_ORIGINAL_DST`; MitM interception wired before stream split (DECISIONS A21); sockmap offload in Direct mode and on the non-HTTP fallback with cookie-based cleanup (DECISIONS A22) |
| 6 | `internal/rule/` | 108 | `ua3f-rule::engine` | [x] |
| 6 | `internal/server/desync/` | 620 | `ua3f-server::desync` | [x] reorder via NFQUEUE 10901 (`serialize_with_desync`), inject via raw sockets (SYN-ACK+data, TTL check, SO_MARK 0xc91), mangle chains/nft chains (DECISIONS A20) |
| 6 | `internal/server/netlink/` | 534 | `ua3f-server::netlink` | [x] L3 helper: TTL (`TTL` target / nft `ip ttl set`, ingress variant when flow offload is on), TCP timestamp strip, initial window, IPv4 ID zeroing, QUIC block, helper NFQUEUE 10301; with `bpf-offload` the tc egress programs are attached and the firewall/NFQUEUE setup is skipped (DECISIONS A22) |
| 7 | `internal/api/` | 315 | `ua3f-api::api` | [x] axum router on a hyper-util accept loop, Bearer auth, rules JSON via `Rule::to_json`/`Action::to_json`, chunked + WebSocket logs (gorilla token-list upgrade check), 5 s header/10 s read/60 s idle timeouts, `somaxconn` backlog, restart via `ConfigLoader`; pprof routes answer 501 (DECISIONS A16/A23) |
| 7 | `internal/rewrite/` | 589 | `ua3f-rewrite::rewrite` | [x] |
| 8 | `internal/server/http/` | 209 | `ua3f-server::http` | [x] manual HTTP/1.1 proxy loop with head/body streaming, `CONNECT` hijack into the base loop, absolute-form `http`/`https` targets (TLS dial), hop-by-hop filtering, auto-gzip, Go error shapes, deferred 100-continue |
| 8 | `internal/server/nfqueue/` | 487 | `ua3f-server::nfqueue` | [x] NFQUEUE 10201 with conntrack marks 201/202 and sniff marks 10201-10216, cache for NotHTTP destinations, nft `@ih` queue condition, iptables fallback; vendored `ua3f-nfq` adds CTA_MARK support (DECISIONS A20) |
| 8 | `internal/server/redirect/` | 440 | `ua3f-server::redirect` | [x] nat REDIRECT chain + nft `redirect to :port`, `SO_ORIGINAL_DST` recovery, LAN/IP/port/skip sets, `SO_MARK` connect |
| 8 | `internal/server/socks5/` | 353 | `ua3f-server::socks5` | [x] no-auth handshake, `CONNECT`/`BIND`/`UDP ASSOCIATE` (datagram relay, loopback client detection mirrors Go) |
| 8 | `internal/server/tproxy/` | 786 | `ua3f-server::tproxy` | [x] `IP_TRANSPARENT` listener + local_addr original destination, tproxy policy route (fwmark/table 0x1c9), nft PREROUTING/OUTPUT tproxy rules + iptables TPROXY/MARK/owner fallback, sidecar chain for ShellCrash |
| 9 | `internal/server/` | 48 | `ua3f-server::server` | [x] `new_server` dispatch (HTTP/SOCKS5/TPROXY/REDIRECT/NFQUEUE) + recorder/rewriter/MitM/sockmap construction; load failure aborts startup like Go |
| 10 | `cmd/` | 331 | `ua3f-cli::cli` | [x] clap CLI for all documented flags with pflag base-0/width parsing, config file (YAML/JSON/TOML/.env) + `UA3F_*` env + flag precedence, `-v`/`-g`, `cert` and `completion` subcommands, daemon setup, API server, helper/desync/main server wiring, SIGHUP restart |
| 11 | `main.go` | 9 | `ua3f-cli::main` | [x] tokio entry point, signal loop (SIGINT/SIGTERM/SIGHUP), graceful `close_system` |

Implementation order inside a wave: dependency-free units first. In wave 1 the
non-eBPF units (`common`, `log`, `daemon`) were ported before the two `bpf`
units; the eBPF units landed once the aya 0.16 toolchain was validated.

Waves 0-7 are ported and tested (config, sniff, common, log, daemon,
statistics, header/body/redirect actions and the action factories, all
matchers, the rule engine, the Direct/Global/Rule/Packet rewriters, the HTTP
API server, the tc and sockmap eBPF loaders, and the base/netlink servers).
Cross-host `REDIRECT-HEADER` is implemented (DECISIONS A15) and HTTP bodies
stream in both directions. The MitM unit is ported and tested end to end
(handshake interception over duplex streams, fail-open replay, mode/cache
gating). Remaining deviations are recorded in DECISIONS A23.

## Go → Rust dependency replacements

| Go dependency | Rust replacement | Fit |
| --- | --- | --- |
| `spf13/cobra` | `clap` | good |
| `spf13/viper` | hand-rolled `Settings` (defaults < file < env/flags) + `serde_yaml` | partial (viper behavior recorded in tests) |
| `go-playground/validator` | `validator` | good |
| `dlclark/regexp2` | `fancy-regex` | good |
| `go.yaml.in/yaml/v3` | `serde_yaml` | good |
| `net/http` (domain-set download only) | `ureq` (honors `HTTP(S)_PROXY`) | good |
| `go-chi/chi/v5` | `axum` | partial |
| `gopkg.in/natefinch/lumberjack.v2` | custom `log::RollingFile` (`ua3f-core::log`) | good |
| `hashicorp/golang-lru/v2/expirable` | `moka` | good |
| `coreos/go-iptables` | `iptables` crate / `rustables` | research |
| `sigs.k8s.io/knftables` | `rustables` (nftables netlink) | research |
| `vishvananda/netlink`, `mdlayher/netlink` | `rtnetlink`, `netlink-packet-*` | research |
| `google/gopacket` (`/layers`) | `etherparse` / `pnet` | research |
| `florianl/go-nfqueue/v2` | `nfqueue` (libnetfilter_queue binding) | research |
| `cilium/ebpf` (+`/link`, `/rlimit`) | `aya` 0.16 | adopted; loader uses `EbpfLoader`, `SchedClassifier`, `SkSkb`, `SockHash` |
| `gorilla/websocket` | `axum` WebSocket / `tokio-tungstenite` | good |
| `luyuhuang/subsocks/socks` | `tokio-socks` | good |
| `gonetx/ipset` | `ipset` crate / `rustables` | research |
| `software.sslmate.com/src/go-pkcs12` | `pkcs12` crate | good |
| `golang.org/x/sys/unix` | `nix` / `rustix` | good |
| `golang.org/x/net` | `std` / `tokio` | good |

## rust-anything bridgeable units

`rust-anything analyze` reports cgo-bridgeable exports only for:
`internal/daemon/` (6), `internal/log/` (3), `internal/netfilter/` (3),
`internal/server/netlink/` (1). For these units the plan is to validate the
hand-written port with the rust-anything bridge/record/diff/gate flow
(`--end-state bindings`), since `rust-anything go` cannot select any hot
function in this repository (see `DECISIONS.md`, A1).

## Verification per wave

1. `cargo test -p <crate>` — unit + ported tests.
2. `cargo clippy -p <crate> --all-targets` — no warnings.
3. For bridgeable units: `rust-anything bridge/record/diff/gate` against the Go
   original.
4. Integration: build `ua3f` binary, `ua3f --version`, `ua3f -g` template
   generation, `ua3f -c config.yaml -t` (test config), then mode-by-mode smoke
   tests as the servers come online.

## rust-anything gate status (definition of done)

`rust-anything go -- UA3F` cannot be used (see DECISIONS A1): Go profiling needs
`go test`, and the Go bridge only accepts package-level data-only functions.
The unit migration flow (`bridge` -> `record` -> `port` -> `build` -> `diff` ->
`gate`) is used for the bridgeable units instead.

| Unit | Crate | Gate | Cases |
| --- | --- | --- | --- |
| `internal/log/path.go` | `rust/ua3f-log-path` | **passes** (all 18 checks, 2026-12-02) | 213/213 exact |

Reproduce:

```sh
rust-anything build rust/ua3f-log-path
rust-anything diff  rust/ua3f-log-path
rust-anything gate  rust/ua3f-log-path
```

`cases.jsonl` and `recorded-from.json` are committed, so the gate is reproducible
without re-recording. `src/port.rs` delegates to `ua3f-paths`; that crate was
extracted from `ua3f-core::log` so the gate's `runtime` check (which reads path
dependencies as part of the port) does not see the process-spawning code in
`ua3f-core::daemon`.

Next bridgeable units: `internal/daemon/` (blocked at unit level: `SetOOMScoreAdj`
and `GetOSInfo` are defined twice in build-tag files, so bridge one file at a
time), `internal/netfilter/` (3 bridgeable), `internal/server/netlink/` (1).

## Review status (module-by-module review agents)

Two rounds of read-only review agents compared the Rust port against the Go
original (first-round reports in `/tmp/ua3f-review/` and
`/tmp/ua3f-audit/*.md`; second-round reports in
`/tmp/ua3f-audit/round2-*.md`). Every functional finding was fixed and the
remaining differences are recorded in DECISIONS A21-A23. This section records
the outcome so the next reviewer does not re-open settled deviations.

| Report | Findings | Status |
| --- | --- | --- |
| `netfilter.md` | 15 (8 bug) | all fixed; documented deviations: single nfq reader thread (Go has one queue reader too), BPF offload implemented in wave 1 |
| `server.md` | 30 (9 bug) | bugs fixed: MitM wiring, ConnLink attach (NEED-SKIP/IP/port rules), SOCKS5 UDP header, UDP relay lifecycle/idle deadline, HEAD responses, API shutdown, request-target routing, bounded writer queues, Expect: 100-continue, restart listener handover, upstream keep-alive/error responses, dial-all-addresses. Documented deviations: pprof 501, API read/header/idle timeouts now implemented, proxy env/pool/h2/upgrade limits (A23) |
| `core.md` | 19 (2 bug) | bugs fixed: absolute-form host authority + duplicate Host, chunked framing/trailers, CONNECT authority-form, duplicate Content-Length, body-size cap; documented deviations: leading-CRLF tolerance, `$`/lookbehind regex dialect, dest_port packet-mode nuance, log format |
| `cli.md` | 21 (2 bug) | bugs fixed: startup cleanup on errors, secret redaction, `UA3F_CONFIG`, config-file errors fatal, SIGQUIT, helper/desync failures fatal, version injection; documented deviations: bool `--flag=false` |
| `rule.md` | 14 (3 bug) | bugs fixed: DELETE empty header, .NET/regexp2 replacement expansion, replace runtime errors returned (not panicked), canonical CIDR, IPv4-mapped IPv6, domain-set non-2xx body; documented deviations: Go regex dialect/Unicode folding, upstream reason phrase (ureq), header name/value validation |

Every fix carries a regression test in the owning crate (`cargo test` covers the
behaviours the reviewers reproduced). `cargo clippy --workspace --all-targets`
is clean.

Second round (after the first fix wave):

| Report | Findings | Status |
| --- | --- | --- |
| `round2-core-cli.md` | 1 bug + 3 gaps | fixed: pflag base-0/width parsing, empty-YAML section overrides, `.env`/`.dotenv`, `completion`, root-flag/subcommand conflicts, separate statistics channels, LookPath edges. Doc-only: help text, version-build wiring, YAML timestamps |
| `round2-rules.md` | 8 | fixed: streaming redirect request body, blocking ureq moved under `block_in_place`, backpressure instead of `try_send` truncation, IPv6 HBH serialization (gopacket-compatible), `/rules` source regex, auto-gzip HEAD/Range/empty-AE, userinfo/IDN same-host detection. Doc-only: upstream reason phrase |
| `round2-api-netfilter.md` | 4 | fixed: API 5 s header/10 s read/60 s idle deadlines, gorilla WebSocket token lists, `somaxconn` for API/SOCKS5/BIND, TC all-table default routes. Doc-only: ETH_P_ALL (aya) |
