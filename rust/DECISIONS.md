# Decisions: UA3F → Rust

Format: each decision records the question, the choice, and the reason. The
`D*` entries come from `rust-anything analyze . --whole-app`; the `A*` entries
are project decisions taken during the port.

## Project decisions

### A1 — Hand-written Rust rewrite instead of `rust-anything go`

**Question:** `rust-anything go -- UA3F` cannot port this repository. Why, and
what do we do instead?

**Decision:** Port the whole application by hand, wave by wave, in `rust/` on
branch `rust`.

**Reason:**
- `rust-anything go` needs a hot function that is (a) exported by a unit,
  (b) data-only, (c) package-level, (d) profiled from a `go test` run. UA3F has
  none: every hot path is a pointer-receiver method
  (`internal/rewrite.PacketRewriter.RewritePacketUserAgent`,
  `RuleRewriter.RewriteRequest`, `rule.Engine.MatchWithRuleIndex`), and the Go
  bridge only extracts top-level `function_declaration`s (methods are never
  exports).
- `rust-anything analyze` reports `bridgeable = 0` for all core units; the only
  bridgeable units are OS helpers (`daemon`, `log`, `netfilter`, `netlink`).
- The whole-app recording flow (`app record`) cannot faithfully drive a
  transparent-proxy daemon that depends on netfilter/TPROXY/NFQUEUE and kernel
  state, so it cannot produce a full-app equivalence oracle.
- Conclusion: a hand-written rewrite is the only route to a complete Rust UA3F.
  rust-anything is still used for the whole-app plan, for the four bridgeable
  units (bridge/record/diff/gate as an equivalence check), and for its language
  guides.

### A2 — Rust workspace layout

**Decision:** A Cargo workspace in `rust/` with crates split along the Go
packages' dependency direction: `ua3f-core` (config, sniff, common, log,
daemon, statistics), `ua3f-rule`, `ua3f-rewrite`, `ua3f-mitm`,
`ua3f-netfilter`, `ua3f-server`, `ua3f-api`, `ua3f-cli`. See `MAP.md`.

**Reason:** Keeps the rewrite testable per unit, avoids one giant crate, and
mirrors the Go package graph so the map stays readable.

### A3 — Port order

**Decision:** Follow the analyze waves, but inside a wave do dependency-free
units first. Concretely: wave 0 (`config`, `sniff`) done; then wave 1
`common` → `log` → `daemon`; the two `bpf` units were ported later with
`aya` 0.16 (A22) after the rest of wave 1 unblocked the servers; then the rule
engine, rewrite, statistics/mitm, netfilter/netlink, servers, api, cli.

**Reason:** `common`/`log` are imported by almost everything and unblock the
rest; eBPF work needs a different toolchain and landed once aya 0.16 was
validated without blocking the user-space port.

### A4 — Config behavior

**Decision:** Port `internal/config` as a hand-rolled layered `Settings`:
defaults < config file < env/flags, with mapstructure-style weak typing, the
legacy `RULES` → `RULE` alias, the `l3-rewrite` → top-level field merge, and
go-playground/validator-equivalent validation. Template generation writes the
same YAML as the Go version.

**Reason:** viper+mapstructure behavior is the observable contract of the Go
binary (flags, `UA3F_*` env vars, YAML). `figment` covers only part of it, so
the behavior is encoded in `ua3f-core::config` and locked by ported tests.

### A5 — Sniffing API

**Decision:** Rust sniffers take `&[u8]` (the already-buffered bytes) and
return `Result<_, PeekEof>` where Go returns `io.EOF`; `sniff_protocol` returns
the `Protocol` enum.

**Reason:** `bufio.Reader.Peek` has no direct Rust equivalent; call sites own
the buffer anyway. Behavior (including `SniffProtocol` not testing WebSocket)
is preserved and covered by tests.

### A6 — YAML and logging libraries

**Decision:** `serde_yaml` for config/template YAML. For logging, the `log`
crate facade plus a hand-written `Logger` (`log::Log`) that writes to stdout,
to a custom `RollingFile`, and to a `std::sync::mpsc` broadcast channel for the
API log stream. `tracing`/`tracing-appender` were considered and deferred: the
Go log unit is a plain level/message contract (no spans), `log` macros map 1:1
to the Go call sites, and a custom `RollingFile` is required anyway to match
lumberjack's rotation/gzip/pruning behavior.

**Reason:** Closest ecosystem equivalents of `go.yaml.in/yaml/v3` and
`lumberjack`; the log unit's contract (levels, file rotation, broadcast to API)
is what must be preserved. Revisit `tracing` only if structured spans are
needed for the API log stream.

### A7 — Go tree untouched

**Decision:** All Rust code goes under `rust/`; the Go implementation is not
modified (the temporary benchmark used for `rust-anything profile` was deleted).

**Reason:** The Go binary remains the reference oracle for differential tests,
and the user asked for the refactor on the current branch without breaking the
existing project.

### A8 — Error handling

**Decision:** Use `thiserror` for typed errors per unit and keep Go's error
wording where it is user-visible; no `anyhow` in library crates.

**Reason:** Typed errors preserve the ported tests' expectations and make
mapping back to Go call sites straightforward.

## Whole-app decisions from `rust-anything analyze`

Status: `accepted` = the recommendation is adopted as-is.

| ID | Topic | Recommendation | Status |
| --- | --- | --- | --- |
| D1 | shape | Port every entry point as a `clap` front door | accepted |
| D2 | `coreos/go-iptables/iptables` | research crate before porting | accepted (research in wave 2) |
| D3 | `hashicorp/golang-lru/v2/expirable` | research crate | accepted (`moka`) |
| D4 | `sigs.k8s.io/knftables` | research crate | accepted (research in wave 2) |
| D5 | `florianl/go-nfqueue/v2` | research crate | accepted (research in wave 8) |
| D6 | `golang.org/x/sys/unix` | research crate | accepted (`nix`/`rustix`) |
| D7 | `google/gopacket/layers` | research crate | accepted (`etherparse`) |
| D8 | `cilium/ebpf` | research crate | accepted (`aya`) |
| D9 | `cilium/ebpf/link` | research crate | accepted (`aya`) |
| D10 | `cilium/ebpf/rlimit` | research crate | accepted (`aya`) |
| D11 | `google/gopacket` | research crate | accepted (`etherparse`) |
| D12 | `mdlayher/netlink` | research crate | accepted (`netlink-packet-*`) |
| D13 | `go-viper/mapstructure/v2` | research crate | accepted (replaced by `Settings`) |
| D14 | `gonetx/ipset` | research crate | accepted (research in wave 2) |
| D15 | `gorilla/websocket` | research crate | accepted (`axum`/`tokio-tungstenite`) |
| D16 | `luyuhuang/subsocks/socks` | research crate | accepted (`tokio-socks`) |
| D17 | `vishvananda/netlink` | research crate | accepted (`rtnetlink`) |
| D18 | `go.yaml.in/yaml/v3` | research crate | accepted (`serde_yaml`) |
| D19 | `natefinch/lumberjack.v2` | research crate | accepted (`tracing-appender`) |
| D20 | `software.sslmate.com/src/go-pkcs12` | research crate | accepted (`pkcs12`) |
| D21 | `coreos/go-iptables` | research crate | accepted (declared-only) |
| D22 | `hashicorp/golang-lru/v2` | research crate | accepted (declared-only) |
| D23 | `luyuhuang/subsocks` | research crate | accepted (declared-only) |
| D24 | `golang.org/x/net` | research crate | accepted (declared-only) |
| D25 | `golang.org/x/sys` | research crate | accepted (declared-only) |
| D26 | `spf13/viper` → `config`+`figment` (partial) | use it + record uncovered behavior | replaced by A4 (hand-rolled `Settings`) |
| D27 | `go-chi/chi/v5` → `axum` (partial) | use it + record uncovered behavior | accepted (wave 7) |

### A9 — `ua3f-paths` crate for Go filepath behavior

**Decision:** Move `internal/log/path.go` (log dir, log/stats file paths, Go
`filepath.Join`/`Clean`) from `ua3f-core::log` into its own `ua3f-paths` crate;
`ua3f-core::log` re-exports it, and the `internal/log/path.go` bridge crate
depends on it.

**Reason:** rust-anything's gate `runtime` check treats a port's path
dependencies as part of the port and fails a port that "starts a program"; the
first bridge attempt depended on `ua3f-core`, whose `daemon` module runs
`pgrep`/`opkg`/`apk` via `Command`, so the gate failed even though the ported
functions were clean. A small crate without process spawning keeps one
implementation shared by the app and the bridge and passes the check.

The first `diff` also caught a real behavior gap: Go's `filepath.Join` cleans
the path (`./x/**/*.json` -> `x/**/*.json`, empty name drops the trailing
slash), while `Path::join` does not; `ua3f-paths` implements `filepath.Join` +
`Clean` and 7 of 213 cases changed after the fix.

## A10. `match` module is named `matcher`

`match` is a Rust keyword, so `internal/rule/match` becomes
`ua3f_rule::matcher` (`src/matcher/`). The module layout, the matcher structs
and the `new_rule` factory otherwise mirror the Go package one to one.

## A11. Domain-set downloads use `ureq`

`match.DomainSet` loads its list from a local file or a remote URL. The Rust
port uses `ureq` (blocking HTTP client) for the remote case and reads the same
proxy environment variables Go's `net/http` honors (`HTTP_PROXY`/`HTTPS_PROXY`
and their lowercase forms). Loading stays asynchronous (a thread per rule,
like the Go goroutine); `DomainSet::load_domain_set` is public so tests load
synchronously.

## A12. Rule JSON accepts snake_case aliases

The Go `config.Rule` has different json and yaml tags (`match_header` vs
`match-header`). The Rust struct serializes the YAML spelling (used by the
generated template) and accepts both spellings when deserializing, so the
rule engine can parse the JSON rule lists the API serves.

## A13. Redirect actions write through a `ConnWriter` trait

The Go redirect actions write the raw HTTP response to
`metadata.ConnLink.LConn` (`net.Conn.Write`). The Rust `ConnLink` owns
`tokio::net::TcpStream`s behind `&mut self`, while `Metadata` holds an
`Option<Arc<ConnLink>>`, so a `&mut` write is not reachable from an `Action`.
`ConnLink` gained two `Arc<dyn ConnWriter>` slots (`l_writer`/`r_writer`,
`None` in `new()`); the trait is implemented for any
`std::sync::Mutex<W: std::io::Write>`, and the servers will install the real
socket writers when they own the connection. `write_l`/`write_r` return the
Go error strings ("redirect client connection is nil", "server connection is
nil").

## A14. `Metadata.packet` owns the packet (`Box<Packet>`)

The NFQUEUE rewriter must rewrite the User-Agent inside the packet payload in
place. `Metadata.packet` is therefore `Option<Box<Packet>>` (not
`Arc<Packet>`), so `PacketRewriter` can mutate `packet.payload` and then let
the server serialize the packet back to netfilter.

## A15. Cross-host `REDIRECT-HEADER` is implemented

`redirect.Header` either rewrites `Request.URL` in place (same host) or builds a
new request and relays the upstream response through `ConnLink::write_l`, like
Go. Both paths are ported:

* the cross-host client is a per-request `ureq` agent with `SO_MARK 0xc9`, no
  environment proxy, Go's default User-Agent, 10 redirects, and request
  framing (`Content-Length`/chunked/`Content-Length: 0`) preserved;
* gzip is added only when the client did not supply `Accept-Encoding` and the
  method is not HEAD/Range, matching Go's transport; client-supplied encodings
  are relayed untouched;
* response bodies stream to the client, and the blocking exchange runs under
  `block_in_place` on a multi-thread runtime so it does not stall the Tokio
  workers;
* the writer retries a full `ConnLink` queue with backoff instead of silently
  truncating the response;
* same-host detection compares Go's raw `URL.Host` spelling without userinfo
  or IDNA normalization.

Known limitation: `ureq`'s `http::Response` discards the upstream reason
phrase, so a custom reason phrase is replaced with the canonical one (E1c).
The URL-only `REDIRECT-302`/`REDIRECT-307` responses are fully ported.

## A16. pprof routes answer 501

`/debug/pprof`, `/debug/pprof/{*rest}` exist so the route table matches Go,
but they return `501 Not Implemented`. `net/http/pprof` exposes Go runtime
internals (goroutine stacks, heap profiles) that have no faithful Rust
equivalent; a future port can wire `tokio-console` or `pprof-rs` behind the
same routes.

## A17. API server: axum, shared handles, `ConfigLoader`

The Go `api.APIServer` holds concrete `*server.Server`, `*netlink.Server` and
`*desync.Server` pointers and restarts them with a reloaded config. The Rust
port keeps the same shape with `SharedServer = Arc<tokio::sync::Mutex<Box<dyn
Server>>>` and `SharedRestartable` handles (new `common::Restartable` trait for
the netlink helper/desync), so `ua3f-api` does not depend on crates that are
not ported yet. Reloading is injected as a `ConfigLoader` closure (the CLI
builds it from the same settings sources), replacing the global viper reload.
`/logs` streams `log::Broadcaster` messages: WebSocket when the client
upgrades, otherwise a chunked `text/plain` body (Go's two paths); the
`std::sync::mpsc` receiver is drained by a lightweight Tokio task (`try_recv`
plus a 25 ms poll) into a Tokio channel, so `/logs` clients do not consume
blocking-pool threads.

## A18. MitM: `openssl` for certificates, `rustls` for TLS

The Go unit uses `crypto/tls` plus `go-pkcs12` and the standard `crypto/x509`
builder. The Rust port splits the two concerns:

- `openssl` builds and parses the CA (`GenerateCA`/`LoadCA`/`EncodeP12`/
  `CertPEM`) and signs per-host leaf certificates, matching the Go extension
  set (BasicConstraints CA, KeyUsage, SAN DNS/IP, AuthorityKeyIdentifier).
  `openssl` is already a native dependency of the workspace, and it is the
  only mature crate that both parses PKCS#12 and signs X.509 certificates.
- `rustls`/`tokio-rustls` terminate and originate TLS. The CA-signed leaves
  are fed to `ServerConfig::builder().with_no_client_auth().with_single_cert`
  and cached as `Arc<ServerConfig>` per hostname. The upstream side uses a
  `ClientConfig` built from the system trust store, or a custom
  `ServerCertVerifier` that accepts everything when `insecure-skip-verify` is
  set (the Go `InsecureSkipVerify` flag).

`MiddleMan::handle_tls` replays the bytes consumed during ClientHello sniffing
through `PrefixedStream` before handing the stream to the TLS acceptor, which
mirrors Go's `bufio.Reader` prelude handling. The intercepted streams are
`Box<dyn ConnStream>` so the server layer can replace the connection's
plaintext sides exactly like Go replaces `ConnLink.LConn`/`RConn`.

## A19. Server base loop: per-direction tasks with ordered writer channels

Go's `Server.ServeConnLink` runs `ProcessLR` in the serving goroutine and
`ProcessRL` in a second goroutine; both write directly to their destination
connection. The Rust port splits each connection into a read half and a write
half and serializes all writes through an unbounded channel drained by a
dedicated writer task (`ChannelWriter`), which keeps byte order per direction
while allowing the read/rewrite loop to write to the other side. The link
metadata is shared as `Arc<Mutex<Metadata>>`; every lock is scoped inside a
helper that returns owned bytes/decisions so a `std::sync::MutexGuard` never
crosses an await point (required for `tokio::spawn`'s `Send` bound).

`ConnLink` stores its plaintext streams as `Arc<tokio::sync::Mutex<Box<dyn
ConnStream>>>` so the type is `Sync` (a `Box<dyn ConnStream>` alone is only
`Send`); the MitM layer will swap the client-side stream for a TLS stream
through `replace_l`, mirroring Go's `ConnLink.LConn` replacement. The sniff
gate (`with_sniff`) is always installed so `ProcessRL` can wait for the first
sniff result before deciding whether to parse HTTP responses.

HTTP/1.1 message parsing/serialization lives in `ua3f-core::common::http1`
instead of the Go standard library; it preserves Go's header canonicalization
on write and its framing rules (chunked, Content-Length, close-delimited
bodies, `CONNECT` targets).

`TryOffload`/`DeleteOffload` use the sockmap from A22: raw fds and `SO_COOKIE`
values are captured before the streams are split, successful offloads are
recorded in `ConnLink`, and the peer cookies are removed after both copy tasks
finish. MitM interception is wired in `serve_conn_link` before the streams are
split (see A21); MitM-terminated TLS streams are never offloaded.

## A20. Netfilter via system binaries, vendored nfqueue, and the remaining modes

The netfilter layer shells out to the same system tools the Go implementation
drives through `go-iptables`/`knftables`: `iptables`, `ipset`, `nft`, `ip`,
`sysctl` and `ubus`. A `Runner` trait abstracts process execution so every
command sequence is asserted in unit tests with `MockRunner`, and backend
detection (nft vs iptables, OpenWrt kmod packages) mirrors
`internal/netfilter.Setup`.

`ua3f-nfq` is a vendored copy of the `nfq` crate (MIT/Apache-2.0, 0.2.6) with
one patch: `Conntrack`/`Message` expose and set `CTA_MARK`, which the
`nfqueue` mode needs to drive the sniffing state machine through conntrack
marks. Using the crate keeps the netlink wire format in one place; the patch
is small and upstreamable.

`redirect`, `tproxy`, `nfqueue`, `desync` and `netlink` follow the Go structure
one-to-one: each owns a `Firewall` (nft/iptables hooks), reuses `BaseServer`
where Go does, and exposes `Server`/`Restartable`. The `desync` injector uses
raw `SOCK_RAW` sockets and `sendto` with `SO_MARK`/`SO_PRIORITY`, and the
`netlink` helper's TCP-timestamp stripper parses/rebuilds raw TCP options.
The `ua3f cert` helper subcommand remains unported (the Rust MitM generates its
CA in-process through `openssl`; `-g` template generation remains). The tc and
sockmap eBPF units are implemented in A22.

## A21. Review fixes and documented deviations

A module-by-module review (five read-only agents, reports under
`/tmp/ua3f-review/`) found real bugs in the first port. The fixes and the
deviations that remain deliberate:

* **MitM wiring** — `serve_conn_link` now sniffs the ClientHello, calls
  `MiddleMan::handle_tls`, replaces both streams on success and replays the
  sniffed bytes on skip/no-SNI; `ConnLink` is filled with the live socket
  addresses/fds before the split, so `SRC-IP`/`IP-CIDR`/`DEST-PORT` rules and
  `NEED-SKIP` work.
* **HTTP** — `read_response` knows HEAD; chunked bodies keep their framing and
  trailers (new `chunked`/`trailers` fields); duplicate Host/Content-Length
  are rejected; absolute-form requests route by the request-target authority;
  CONNECT serializes authority-form; bodies are capped at 64 MiB; Expect:
  100-continue is answered before the body is read.
* **Regexp replacements** — `ua3f-rule::regex` expands replacements itself to
  match .NET/regexp2 (`$&`, `$$`, `$+`, `$``, `$'`, `${name}`, multi-digit
  group numbers, invalid references kept literal) and returns runtime errors
  instead of panicking; every caller uses the Go fallback (literal replacement
  / original body / error).
* **Deliberate deviations**: cross-host `REDIRECT-HEADER` (needs a new async
  outbound request; in-place same-host redirect is implemented and returns the
  documented `CrossHost` error otherwise); Go regexp dialect differences that
  fancy-regex cannot express (trailing-newline `$`, variable-length lookbehind,
  `\cA` control escapes) — affected rules compile to no match and are logged;
  header name/value validation (Go accepts arbitrary strings, the port uses
  `http` types and returns an action error); pprof endpoints answer 501 (Go
  runtime profiles have no Rust equivalent); `https://` absolute-form requests
  answer 502 (Go's Transport supports them; clients normally use CONNECT);
  bool flags cannot be negated with `--flag=false` (clap limitation);
  SOCKS5 replies use the RFC spelling where Go is loose (`0xFF` no-acceptable-
  methods, reply for unsupported CMD).

## A22. eBPF offload: aya, committed objects, TCX fallback, sockmap

**Question:** how are the two Go eBPF units ported without a clang toolchain and
without changing the C programs?

**Decision:** keep the Go-built ELF objects and load them with `aya = "0.16"`:

* The tc object sections are named `tc/egress`, which aya rejects. Committed
  copies under `ua3f-netfilter/obj/` are produced once with
  `llvm-objcopy --rename-section tc/egress=classifier` for both the little- and
  big-endian objects; `cfg(target_endian)` selects `tc_bpfel.o`/`tc_bpfeb.o`
  at compile time. The sockmap object is unmodified. `aya::include_bytes_aligned!`
  embeds the objects with the 8-byte alignment the loader requires.
* `EbpfLoader::override_global("target_ttl", &ttl, true)` replaces the Go
  `targetTTL.Set` call. Every selected program is explicitly `load()`ed before
  `attach()` (required by aya 0.16).
* Interface selection mirrors `tc.NewTC`: `getifaddrs(3)` for names/flags/IPv4,
  `/sys/class/net/<name>/type` for ARPHRD_ETHER/ARPHRD_PPP and
  `/proc/net/route` for 0.0.0.0/0 routes. `lo` and `br-lan` are skipped
  silently; the other skip messages and the "Eligible interface" log match Go.
* Attach first uses TCX (`TcAttach::Tcx`) on kernel >= 6.6. If any attach
  fails, the links created so far are detached and the code retries with
  classic `cls_bpf` (`qdisc_add_clsact`, EEXIST ignored, `TcAttach::Netlink`).
  Older kernels go straight to cls_bpf. Links stay in the aya program data, so
  `close()`/drop detaches every program; no explicit filter delete is needed.
* `l3-rewrite.bpf-offload` makes `NetlinkServer::start` load/attach tc and
  return without firewall/NFQUEUE setup; `close` drops the loader.
* The sockmap loader attaches `stream_parser` then `stream_verdict` to the
  `sockhash` fd (`SkSkb::attach`, which uses `BPF_LINK_CREATE` on >= 6.10 and
  `BPF_PROG_ATTACH` otherwise). `Add`/`Delete` use `SockHash<_, u64>` and
  `HashMap<_, u64, u64>` keyed by `getsockopt(SO_COOKIE)` values and roll back
  partial inserts like Go. Top-level `bpf-offload` aborts startup on load or
  attach failure; the same `Arc<Sockmap>` is installed on the HTTP, SOCKS5,
  TPROXY and REDIRECT base servers (NFQUEUE does not use it, as in Go).
  `BaseServer` offloads Direct mode immediately and the non-HTTP fallback after
  draining the sniff buffer; failures are logged and the userspace copy path
  still runs. Cookies (not fds) are used for deletion, so cleanup is safe after
  the split read/write halves have closed the socket.
* Tests: `cargo test -p ua3f-netfilter` loads both objects without attaching,
  exercises sockmap `Add`/`Delete` with real socket cookies, and covers the
  iface/default-route helpers; `tests/tc_attach.rs` is an ignored, root-only
  test that creates a dummy interface, verifies five TCX attachments and their
  detach, then repeats the attach/detach through the classic `cls_bpf` path.
  `ua3f-server` tests cover the netlink firewall path and base connection loop
  unchanged.

Known limitations: loading requires `CAP_BPF`/`CAP_NET_ADMIN` (or root), as in
Go; TCX filter ordering uses aya defaults (the Go code also uses default
ordering); the netlink fallback attaches with `ETH_P_ALL` because aya does not
expose the protocol field (the programs ignore non-IPv4 traffic).

## A23. Second review round: streaming, redirects and remaining deviations

A second module-by-module audit (reports under `/tmp/ua3f-audit/round2-*.md`)
re-checked every first-round fix and found the remaining items below. All
functional findings were fixed; the deviations that remain are deliberate or
library-limited.

**Now implemented**

* HTTP request/response bodies are streamed whenever no body rule (and, for
  requests, no redirect rule) needs the bytes: `Content-Length`, raw chunked
  framing with trailers, and close-delimited bodies are copied with
  backpressure. SSE/long-poll responses reach the client before upstream EOF;
  bodies over 64 MiB stream instead of failing.
* Buffered bodies (body rules, cross-host redirects, auto-gzip responses) keep
  the 64 MiB defensive cap and abort before allocating past it.
* `Expect: 100-continue` is answered only after Reject/Drop/Redirect checks and
  only for HTTP/1.1 requests with a framed body; a rejected request never gets
  an interim response. Rust answers the client itself and removes `Expect`
  before forwarding (Go forwards the header and relies on the origin/transport
  handshake) — the observable request/response body flow matches, the
  header-level interleaving is intentionally simpler.
* API connections now have Go's 5 s header-read, 10 s whole-request and 60 s
  idle deadlines via a `TimeoutIo` wrapper around hyper; the 30 s handler
  timeout and `/logs` deadlines remain. `/logs` uses gorilla's two-header
  token-list upgrade predicate.
* All Go `net.Listen` equivalents (API, SOCKS5 CONNECT/BIND, TPROXY,
  REDIRECT) use the host `somaxconn` backlog.
* TC interface selection merges `/proc/net/route` with
  `ip -4 route show table all`, so policy-routed/multi-WAN default routes are
  eligible. If `ip` is unavailable the main-table behavior remains.
* Classic TC filters use Go's `priority = handle = 1 + index`; sockmap falls
  back to raw `BPF_PROG_ATTACH` when `BPF_LINK_CREATE` fails.
* IPv6 Hop-by-Hop packets retain the extension header and serialize it the way
  gopacket does (`NextHeader = 0`, extension included in the payload length,
  HBH next-header rewritten to TCP), including jumbogram lengths.
* `/rules*` reports the configured regex source rather than the internal
  `$`/`\Z` translation, matching `regexp2.Regexp.String()`.
* Rule JSON accepts Viper/`encoding/json` spellings, null fields, top-level
  null and empty sections; numeric CLI flags use pflag's base-0 parsing and
  enforce `uint32`/`uint8` widths; `.env`/`.dotenv` files and the `completion`
  subcommand are supported; root flags conflict with subcommands like Cobra.

**Deliberate/accepted deviations**

* **pprof** (`A16`): index/profile/trace answer 501; `cmdline` and `symbol`
  are minimal. Go runtime profiles have no faithful Rust equivalent.
* **Regex dialect**: constructs that fancy-regex would silently interpret
  differently from regexp2 are rejected with a clear error (`\0`, `\cX`,
  class subtraction, conditionals, balancing groups, POSIX classes, …).
  .NET Unicode case folding still differs (A4); an ignored differential test
  records the five known cases.
* **MitM**: certificate/client-handshake failures replay the ClientHello and
  raw-forward. An upstream **server**-handshake failure closes the connection
  because tokio-rustls has already consumed the stream. In Global mode a
  server-first protocol abandons interception and forwards both directions
  raw, rather than also running `ProcessLR` (the safe subset of F12).
* **Drop actions** consume the buffered/discarded message body instead of
  leaving leftover bytes for the next sniff (Go's behavior is arguably a bug;
  Rust keeps the stream aligned).
* **Plain HTTP proxy** (`F17`): no `ProxyFromEnvironment`, connection pool,
  HTTP/2 ALPN or 101 Upgrade relay in the buffered absolute-form path. CONNECT
  and the marked redirect client are unaffected.
* **Cross-host redirect**: `ureq` drops a custom upstream reason phrase, cannot
  send chunked request **trailers**, and the writer gives up after 30 s when a
  client's queue is still full (Go blocks until the socket drains). Unicode
  replacement hosts are punycoded for the outgoing `Host` like Go's
  `Request.Write`, while the same-host comparison keeps Go's raw spelling.
* **IPv6 extension headers**: ordinary valid Hop-by-Hop+TCP packets serialize
  byte-for-byte like gopacket (HBH retained, `NextHeader=0`, length includes the
  extension, next-header rewritten to TCP so the rewritten UA is reachable).
  Pad1-only HBH, jumbogram and synthetic mismatched-next-header vectors are a
  deliberate RFC-correct superset where gopacket v1.1.19 errors or writes the
  decoded next-header; Go UA3F would accept those packets unchanged. `Frame`
  retains the HBH too.
* **HTTP proxy hop-by-hop filtering** is RFC-correct (drops `Connection`-named
  headers, `Proxy-Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, …).
  Go's `http.Transport` forwards several of these, so this is a deliberate
  safety improvement rather than byte parity.
* **TC**: classic attach keeps `ETH_P_ALL` because aya hardcodes the protocol
  field; TCX is attempted on kernels >= 6.6 rather than unconditionally.
  eBPF loading needs CAP_BPF/CAP_NET_ADMIN, as in Go.
* **Desync nft table**: setup/cleanup use `inet UA3F_DESYNC`, matching Go. The
  generic `Firewall::table()` accessor still reports the default `UA3F`
  because desync binds its own `Nft` table; runtime behavior is unaffected.
* **API edges**: JSON bodies omit Go's trailing newline; `/config` keeps
  accepted key-order/serialization differences; the log header's Go version
  fallback is a build-time constant.
* **Config edges**: Go's Viper result for an explicit empty YAML section is
  nondeterministic (its `AllSettings` map order); Rust deterministically
  applies env/flag/dotted overrides. YAML timestamps stay strings where Go
  decodes `time.Time` and rejects the type.
* **Daemon**: command availability mirrors `exec.LookPath` but uses
  `access(2)` (real IDs) rather than Go's effective-ID `eaccess` behavior.
* **Log directory encoding**: `get_log_dir` returns a UTF-8 `&'static str` for
  the `ua3f-log-path` FFI bridge, so a non-UTF-8 `$HOME`/`%USERPROFILE%` path is
  lossy at that boundary and may differ from Go's
  `internal/log/path.go` (`getUserLogDir`/`os.UserHomeDir`), which keeps the raw
  path.
* `Frame` retains IPv6 Hop-by-Hop headers and serializes them with the same
  gopacket-compatible rules as `Packet`; its tests cover the PadN vector.

## A24. Third review round: parity fixes and remaining deviations

A third module-by-module audit (six read-only agents, one per crate group)
re-checked every Rust source and test file. High/Medium findings were fixed;
the differences below remain deliberate or library-limited.

**Fixed**

* Concatenated gzip members decode in full; HTTP/1 heads accept LF-only and
  mixed line endings (normalized to CRLF before parsing); trailer blocks up to
  16 KiB are accepted like UA3F's 16 KiB Go readers.
* Buffered upstream response failures, including the 64 MiB cap, answer 502 and
  close instead of an empty 200. The HTTP listener uses `SO_REUSEADDR` and the
  kernel `somaxconn` backlog.
* Redirect dialing tries every resolved address; `NO_PROXY` follows Go's
  leading-dot/wildcard `domainMatch` and `ALL_PROXY` is ignored; same-host
  redirects keep `Authorization`.
* `/logs` forwarding is asynchronous and no longer consumes Tokio blocking
  threads; failed helper/desync restarts retain their handle; API setters await
  the shared locks; the API listener selects the first IPv4 address like Go's
  `ListenConfig`.
* Log directories use mode 0755 and empty `HOME` is ignored; ipset < 6 is
  rejected and a failed nft stdin write reaps the child.

**Remaining deviations**

* **Non-ASCII Host**: Go punycodes it in `Request.Write`; the Rust `http`
  header path cannot convert those bytes to a UTF-8 string, so the outgoing
  `Host` value is lost.
* **`(?x)` regex comments**: the validator and .NET-anchor translation scan
  `#` comments as regex syntax, so some x-mode rules are dropped or translated
  differently even though fancy-regex supports x-mode.
* **Cross-host redirect auth**: ureq's `SameHost` keeps `Authorization` only
  for an exact host and a same-or-more-secure scheme; Go also forwards it to
  subdomains, keeps it on an HTTPS→HTTP same-host downgrade, and keeps
  `Cookie`/`Cookie2` across redirects.
* **URL dot segments**: `url::Url` normalizes `.`/`..` path segments; Go sends
  the path as written by `RequestURI`.
* **Trailer cap scope**: the 16 KiB trailer cap is global. Go's plain HTTP
  proxy uses 4 KiB net/http readers, so a trailer block larger than 4 KiB and
  at most 16 KiB is accepted on that path here but rejected by Go; the block is
  fully consumed, so framing stays aligned.
* **Redirect fallback latency**: addresses are tried sequentially rather than
  with Go `net.Dialer`'s 300 ms IPv4/IPv6 Happy Eyeballs race, so a blackholed
  first address can delay a redirect longer.
* **Old ipset**: versions below 6 are reported as unavailable rather than with
  Go's dedicated `ErrVersionNotSupported` error; setup still fails fast.
* **Insecure-skip-verify algorithms**: the ring/webpki verifier cannot check
  P-521 ECDSA or RSA keys outside 2048-8192 bits, so some handshakes that Go's
  `InsecureSkipVerify` accepts are rejected here. Chain and hostname checks
  remain disabled as intended.
