# Glossary

Domain terms used across the Go source and the Rust port.

- **UA / User-Agent** — the HTTP `User-Agent` header. UA3F's core job is
  rewriting it (global mode, direct mode, or rule mode).
- **UA3F** — "User-Agent 3F" (FFF = the default replacement value). A Go
  HTTP/transparent proxy for OpenWrt that rewrites User-Agent headers and can
  redirect/drop/replace HTTP traffic.
- **server-mode** — how UA3F receives traffic: `SOCKS5` (local proxy),
  `HTTP` (HTTP proxy), `TPROXY`, `REDIRECT`, `NFQUEUE` (kernel-side
  transparent interception).
- **rewrite-mode** — UA3F's rewriting policy: `GLOBAL` (rewrite every request
  with the configured UA), `DIRECT` (no rewriting, traffic passes through), or
  `RULE` (evaluate `header-rewrite`/`body-rewrite`/`url-redirect` rules; legacy
  alias `RULES`).
- **MITM** — man-in-the-middle TLS interception: UA3F terminates TLS with its
  own CA, rewrites the request/response, then re-originates the connection.
- **SNI (Server Name Indication)** — TLS ClientHello extension carrying the
  hostname; UA3F sniffs it to classify a connection before MITM decisions.
- **Sniffing** — peeking at the first bytes of a connection without consuming
  them to classify the protocol: HTTP request/response, TLS, SSH, WebSocket.
- **TPROXY / REDIRECT** — Linux netfilter targets that transparently deliver
  connections to a local socket while preserving the original destination
  (`SO_ORIGINAL_DST`/`IP_TRANSPARENT`).
- **NFQUEUE** — netfilter queue; userspace receives raw packets, rewrites them,
  and re-injects them (`nfqnl` verdicts).
- **sockmap** — eBPF map/sock-ops program used to redirect TCP streams between
  sockets without userspace copying.
- **tc (traffic control)** — eBPF `tc` classifier/action programs attached to
  a network interface (e.g. for redirecting packets).
- **L3 rewrite** — packet-level header rewriting: TTL, IP ID, TCP timestamp,
  TCP initial window. Legacy config grouped under `l3-rewrite`, now merged into
  top-level `ttl`/`ipid`/`tcp_timestamp`/`tcp_initial_window`.
- **desync** — TCP desynchronization techniques to defeat DPI: reorder
  (split/reorder segments, `reorder-bytes`, `reorder-packets`) and inject
  (inject a fake segment with `inject-ttl`), applied on `desync-ports`.
- **rule engine** — ordered rule list; each rule has `type` (match kind),
  `match-header`, `match-value`, `action`, optional rewrite fields,
  `rewrite-direction`, `continue`, `enabled`.
- **rule types** — `HEADER-KEYWORD`, `HEADER-REGEX`, `URL-REGEX`,
  `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN`, `IP-CIDR`, `SRC-IP`,
  `DEST-PORT`, `FINAL`.
- **actions** — `DIRECT` (pass through), `DROP`, `REPLACE`, `REPLACE-REGEX`,
  `ADD` (add header), `DELETE` (delete header), `REDIRECT-302`, `REDIRECT-307`,
  `REDIRECT-HEADER` (redirect based on an HTTP header value).
- **rewrite-direction** — which direction an action applies to: `REQUEST`,
  `RESPONSE`, or `BOTH` (default).
- **metadata** — per-connection information UA3F extracts (source/destination
  address and port, host, URL, method, User-Agent, request/response body) and
  passes to the rule engine.
- **daemon** — startup helpers: OpenWrt detection, command availability,
  package installation checks, OOM score adjustment, user/group setup.
- **netfilter rules** — iptables/nftables rules UA3F installs at startup to
  divert traffic to itself (per server mode), plus ipset sets.
- **statistics** — per-rule/per-request counters exposed through the API.
- **API** — UA3F's local HTTP API (default `127.0.0.1:9090` in the Go source;
  secret-protected) with a WebSocket log stream and endpoints for logs, rules,
  stats, and config.
- **Settings precedence** — defaults < config file (`-c`) < environment
  (`UA3F_*`) < command-line flags.
