# Observability

Status: proposal. Once a part is approved it goes into the [decision log](decisions/README.md), like every other settled decision. Implemented so far: the
coordinator's operations metrics on a `[metrics]` listener of its own and
the client service's local `status --metrics`, with a registry and encoder
in acequia until sismo has them (docs/ops/metrics.md; decision log,
2026-12-21).

This document covers four things. First, how every acequia binary is
instrumented with sismo (the `AGENTS.md` rule: "Performance and logs are
instrumented with sismo"). Second, what organizations can see about adoption
and use of their network. Third, how both reach Grafana and other backends.
Fourth, what keeps all of this off the hot paths. It ends with what is
missing in sismo itself and a phased plan.

## 1. What sismo offers today (0.1.2)

Read from the sismo checkout (`OxidShell/sismo`, commit `3c91c68`):

| Capability | Where | Notes |
|---|---|---|
| Scopes: `#[sismo::function]` (sync and async, async from first poll to completion), `scope!`, `instant!`, `marker()`, `frame_mark()` | `crates/sismo/src/lib.rs`, `scope.rs`, `crates/sismo-macros` | Spans carry no fields or attributes, only a callsite id and timestamps |
| `counter!(name, value)` | `lib.rs` (`__private::counter`) | Each call writes **one sample event** (an `f64`). There is no aggregation, no monotonic counter type, no histogram and no labels |
| `tracing` bridge (`SismoLayer`): spans become scopes, events become logs with fields as strings | `tracing_layer.rs` | About 100 ns or more per span (PLAN.md); the own macros are meant for hot code |
| `log` bridge that chains to the app's logger; stdout/stderr capture on Unix (Android included) | `log.rs`, `stdio.rs` | |
| Hot path: one relaxed load of `ACTIVE` when disabled; per-callsite cached filter decision; a thread-local `RefCell<BatchWriter>` of varint events; `Instant::elapsed` per event | `thread.rs`, `registry.rs` (`now`, `Callsite::enabled`) | No allocation per event once the buffer has grown. Overhead target in PLAN.md: 20–40 ns per scope. **No benchmark in the repo backs these figures** |
| Thread buffers flush at 32 KiB or every 50 ms through a bounded `sync_channel` (`queue_batches`, default 4 096). When the channel is full the batch is dropped and counted (`Dropped` event, `Handle::dropped_events`); the app thread never blocks | `thread.rs` (`FLUSH_BYTES`, `FLUSH_INTERVAL_NS`, `DROPPED`), `config.rs` | The queue is bounded in **batches, not bytes**: in the worst case 4 096 × 32 KiB = 128 MiB |
| Collector thread: seals lz4 chunks at 128 KiB or every 100 ms and feeds the sinks | `collector.rs` | Compression never runs on app threads |
| Sinks: rotating files (`record_to`, 64 MB × 8 files), in-memory flight recorder (`flight_recorder`, default 32 MiB) dumped on panic or on demand (`Handle::dump_flight_recorder`) | `sink/file.rs`, `sink/ring.rs`, `panic.rs` | |
| `crash` feature: dumps the flight recorder on `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGABRT` and on unhandled Windows exceptions, without allocating in the handler | `crash.rs`, `fatal.rs`, `unix.rs`, `windows.rs` | Loses at most one seal interval (100 ms) of events still sitting in thread buffers |
| `alloc` feature: a counting `GlobalAlloc`, bytes and allocation count per scope, live heap sampled as `alloc.live_bytes` every 250 ms | `alloc.rs`, `collector.rs` | Changes the global allocator, so it belongs in profiling builds |
| Live mode (`net` feature): zudp Noise XX, UDP broadcast discovery on 7701, viewers served on 7720, 6-digit pairing (`AuthMode::Pairing`) or `Open`. A viewer can change the filter at run time, add markers, pull ring history, start and stop a device recording, and fetch crash reports | `net.rs`, `crates/sismo-format/src/net.rs` | Always advertises on the LAN and binds every interface. No bind address, no way to turn discovery off, no token auth (PLAN.md lists `Token(..)`; it is not implemented). Uses zudp **0.4.2**; acequia uses 0.5 |
| Run-time filter: `RUST_LOG`-style, changed live (`Handle::set_filter`). `SISMO` / `SISMO_FILTER` environment variables | `config.rs` (`from_env`), `registry.rs` | `sample_rate` from PLAN.md is not implemented |
| `istmo` feature: default dump and key directories from `istmo_core::path` | `config.rs` | Pins istmo **0.1.1-alpha.6**; acequia uses alpha.11 |
| Freya plugin: frame, layout, render and present spans plus tree counters | `crates/sismo-freya` | For the app |
| Analysis and CLI: `sismo summary [--json]` (app, build, platform, events, dropped events, threads, frames, App/Framework/Other split, top functions, slow frames, log counts, problems, markers, panics), `functions --sort p95`, `logs -q`, `export -f perfetto\|chrome\|json\|md`, `compare a b --metric p95\|p50\|self\|calls [--json]` (functions matched by name, ±10 % counts as noise), `record`, `tail`, `scan` | `crates/sismo-analysis/src/export/summary.rs`, `compare.rs`, `crates/sismo-viewer/src/cli.rs` | `compare` has no failing exit code for CI and does not compare counters |
| Platforms | `device.rs`, `stdio.rs` | Linux, macOS, Windows and Android are handled explicitly (Android device name, stdio). iOS has no specific code: untested, and there is nothing sized for an extension |
| Exporters to Prometheus, OpenMetrics or OTLP | — | **None.** The only outputs are `.sismo` files and the live zudp protocol. Perfetto and Chrome exports are offline files |

In short: sismo is a strong **diagnostics** tool (timeline, logs, flight
recorder, crash dumps, live viewer, before/after compare). It is not yet a
**metrics** system: nothing aggregates, nothing can be scraped and nothing
can be pushed.

What acequia already counts, with no sismo involved:

- `acequia_tunnel::engine::Counters`: 13 `AtomicU64` (packets sent and
  received, segmented, unroutable, malformed, rejected, filtered, write
  errors, held drops, exit forwarded and refused, local DNS). `sent` and
  `received` are added once per batch. `forwarded`, `exit_refused`,
  `filtered` and the drops are added **once per packet on one shared cache
  line across every TUN queue**.
- `acequia_tunnel::dataplane::zudp::ZudpStats`: drops (unknown, not allowed,
  pending, send) and dials (direct, relayed, failed).
- `acequia_dns::Stats`: 11 counters (queries, mesh, blocked, canary, cache
  hits, forwarded, upstream failures, TCP fallbacks, rejected responses,
  rate limited, dropped).
- `acequia_tunnel::dns::LocalDnsStats`.
- The coordinator keeps atomics in `server.rs` and `service/netmap.rs`.

No byte counters exist anywhere. Nothing records per-path (direct or
relayed) volume, and nothing records latency.

## 2. Design principles

1. **Two planes, one toolkit.** *Diagnostics* (spans, logs, flight recorder,
   crash dumps) answer "why is this slow or broken": they are high volume,
   local and pulled on demand. *Metrics* (counters, gauges, histograms)
   answer "how much, how often, how fast": they are small, aggregated and
   exportable. sismo provides the primitives for both. acequia decides what
   leaves the process.
2. **Business metrics are domain data, not instrumentation.** Active
   devices, invites, approvals and policy changes come from the
   coordinator's database and session state. Traffic aggregates come from
   node reports. They are computed and stored by acequia under its privacy
   model. They are never a side effect of a log line.
3. **Pull by default, nothing leaves a node except to its own coordinator.**
   Push (OTLP) exists only on coordinators, and only when configured.
4. **Hot paths count; they don't time.** Per packet, the only thing allowed
   is an add into a counter local to the batch. Timing happens per batch,
   and only when sampled.

## 3. sismo everywhere

### 3.1 Installation per binary

Each binary calls `sismo::install` once, adds `SismoLayer` next to its
existing `tracing_subscriber` stack (stderr/journald, logcat and oslog stay
as they are), and keeps the `Handle` in its state.

| Binary | Flight recorder | Files | Crash dumps | Live viewer | Default filter |
|---|---|---|---|---|---|
| `acequia-coordinator` | 64 MiB | off (`[diagnostics] record_dir` to turn on) | on, in `state_dir/sismo` (istmo path) | compiled in, off at run time; when on, bound to loopback or the mesh address, discovery off, token or pairing | `info,acequia=debug` spans, `info` logs |
| `acequia-service` (desktop) | 16 MiB | off | on | compiled in, off; turned on by an administrator through IPC (`Request::Diagnostics(Live)`) | `info` |
| `acequia` app (desktop) | 8 MiB, plus `sismo-freya` | off | on (panic only) | off | `info` |
| Android app plus tunnel | 4 MiB | off | panic and `crash` | compiled out of release builds | `info` |
| iOS packet tunnel extension | **1 MiB**, byte-bounded queue of 256 KiB | off | panic only (signal handlers inside an NE extension need a separate check) | compiled out | `warn` logs, control-path spans only |

The iOS figure is a hard constraint. `tests/memory.rs` measures **8.72 MB**
retained for a phone at the mobile budget, against a 10 MB share inside the
50 MiB extension limit (decision log, 2026-12-15). sismo gets about 1 MiB
of the 1.28 MB that remain: thread buffers (32 KiB × threads), the ring and
the collector queue together. The memory test must run with sismo
installed and must still pass.

**"Export diagnostics".** The app's Settings → Diagnostics asks the service
over IPC (`Request::DumpDiagnostics`; on mobile, a provider message to the
extension) to dump its flight recorder. It then dumps its own and offers
both through istmo's file and share plugins. Dumps can contain device names,
group names and DNS names logged at debug level, so the user sees that
before sharing. Nothing is uploaded automatically.

### 3.2 What to instrument

Span names are sismo callsite names: `module::function` from
`#[sismo::function]`, or an explicit `scope!` name in the same form. Metric
names follow Prometheus conventions:
`acequia_<component>_<name>_<unit>[_total]`, with base units (`_seconds`,
`_bytes`).

#### Coordinator

Spans (`#[sismo::function]` unless noted):

- `server::session::handshake`, `server::session::authenticate`,
  `server::session::redeem_invite`
- `service::netmap::sync`, `service::netmap::ack`,
  `service::netmap::catch_up` (applying the change log),
  `service::netmap::reload` (full reload), `service::netmap::encode`
- `policy::Compiler::update`, `policy::Compiler::views_of`,
  `policy::Compiler::allows` (connect checks)
- `service::admin::<call>`: one static name per `AdminCall` variant, through
  a `match` that maps the variant to a `&'static str` scope name
- `server::router::deliver`, `server::replica::forward`,
  `server::relay::admit`
- `oidc::callback`, `web::request` (async)
- `store::tx` (async, one per transaction, with a `scope!` named after the
  operation)
- `blocklist::refresh`, `store::prune_changes`

Metrics:

| Name | Type | Labels (bounded) |
|---|---|---|
| `acequia_coordinator_sessions` | gauge | `state` = identified, unidentified |
| `acequia_coordinator_sessions_closed_total` | counter | `reason` = timeout, revoked, overflow, bye, error |
| `acequia_coordinator_auth_total` | counter | `result` = one value per `AuthRejection` variant, plus ok |
| `acequia_coordinator_control_messages_total` | counter | `direction`, `kind` (`ClientMessage` / `ServerMessage` variant name, a closed enum) |
| `acequia_coordinator_control_frame_bytes` | histogram | `direction` |
| `acequia_coordinator_frames_dropped_total` | counter | `reason` = oversize, queue_full |
| `acequia_coordinator_netmap_sync_total` | counter | `result` = current, delta, snapshot |
| `acequia_coordinator_netmap_sync_seconds` | histogram | — |
| `acequia_coordinator_netmap_snapshot_bytes` | histogram | — |
| `acequia_coordinator_revision` | gauge | — |
| `acequia_coordinator_cache_reloads_total` | counter | `reason` = pruned, limit, error |
| `acequia_policy_update_seconds`, `acequia_policy_views_seconds` | histogram | — |
| `acequia_policy_affected_nodes` | histogram | — |
| `acequia_coordinator_on_demand_total` | counter | `kind` = connect, lookup; `result` |
| `acequia_coordinator_rate_limited_total` | counter | `what` = lookup, join, login, handshake |
| `acequia_coordinator_relay_bytes_total` | counter | `direction` |
| `acequia_coordinator_relay_sessions` | gauge | — |
| `acequia_coordinator_relay_budget_exceeded_total` | counter | — |
| `acequia_coordinator_replicas`, `acequia_coordinator_replica_links_up` | gauge | — |
| `acequia_coordinator_db_seconds` | histogram | `op` (closed set of store operations) |
| `acequia_coordinator_db_pool_connections` | gauge | `state` = idle, used |
| `acequia_coordinator_admin_calls_total` | counter | `call` (`AdminCall` variant), `result` = ok, denied, invalid, stale |
| `acequia_coordinator_web_requests_total` | counter | `route` (fixed list), `status` = 2xx, 3xx, 4xx, 5xx |
| `acequia_coordinator_blocklist_refresh_total` | counter | `result` = unchanged, changed, failed |
| `acequia_process_*` | | resident bytes, CPU seconds, open fds, start time |
| `sismo_dropped_events_total`, `sismo_flight_bytes` | | self-monitoring |

#### Client service and tunnel core (desktop and mobile)

Spans:

- Control path, always on: `daemon::apply_netmap`, `view::apply`,
  `alias::AliasTable::update`, `dns::zone::MeshZones::apply`,
  `netmap::verify_reusing`, `session::driver::connect`,
  `on_demand::connect`, `on_demand::lookup`, `ipc::request` (async),
  `posture::probe`, `dns::forward::exchange` (async),
  `dns::blocklist::load`, `exit::configure`.
- Data path, opt-in and sampled: `engine::outbound_batch` and
  `engine::inbound_batch`, under the filter target `acequia_tunnel::hot`
  (off by default). When it is on, 1 batch in 64 is recorded (see
  §6, sismo gap G3). `dataplane::dial` (one span per dial, low rate,
  always on).

Metrics. The existing `Counters`, `ZudpStats` and `dns::Stats` become sismo
metrics. Byte counters are new.

| Name | Type | Labels |
|---|---|---|
| `acequia_tunnel_packets_total` | counter | `direction` |
| `acequia_tunnel_bytes_total` | counter | `direction`, `path` = direct, relayed; `scope` = mesh, exit |
| `acequia_tunnel_dropped_total` | counter | `reason` = unroutable, malformed, rejected, filtered, write_error, held, exit_refused |
| `acequia_tunnel_segmented_total` | counter | — |
| `acequia_tunnel_peers` | gauge | `kind` = netmap, on_demand |
| `acequia_tunnel_sessions` | gauge | `path` = direct, relayed |
| `acequia_tunnel_dials_total` | counter | `kind` = direct, relayed; `result` |
| `acequia_tunnel_handshake_seconds` | histogram | — |
| `acequia_tunnel_peer_rtt_seconds` | histogram | — (needs zudp to expose the keepalive RTT) |
| `acequia_tunnel_conntrack_flows`, `acequia_tunnel_gate_held_bytes` | gauge | — |
| `acequia_dns_queries_total` | counter | `answer` = mesh, blocked, canary, cache, forwarded, failed, dropped, rate_limited |
| `acequia_session_state` | gauge | `state` = connecting, identified, stopped |
| `acequia_session_reconnects_total` | counter | — |
| `acequia_session_netmap_version` | gauge | — |
| `acequia_session_netmap_apply_seconds` | histogram | `kind` = snapshot, delta |

Where these go: the app reads them over IPC (status and diagnostics
screens); the coordinator receives aggregated usage reports (§4). On
desktop they can optionally be served on loopback
(`[diagnostics] metrics_listen = "127.0.0.1:9448"`, off by default) for
fleets that already scrape their hosts. Phones expose nothing.

#### App

`sismo-freya` covers frames and render phases. Add `backend::request`
spans (IPC round trips) and a `acequia_app_ipc_seconds` histogram. These
are shown in the diagnostics screen and are never exported.

### 3.3 Overhead budget per hot path

| Path | Rate | Allowed | How |
|---|---|---|---|
| Per packet (engine, filter, translate, conntrack, exit) | ~1 M packets/s per queue | **No atomics shared across queues, no allocation, no lock, no clock read.** Plain `u64` adds into a stack struct | `BatchTally { packets, bytes[path][scope], drops[reason] }`, filled during the batch |
| Per batch (up to 64 packets on phones, larger on desktop) | ~16 k/s at 12 Gb/s | ≤ 50 ns in total: fold the tally into **per-queue, cache-padded** counters (`Relaxed` adds on a line only that queue writes) | sismo sharded counter (G1); the exporter sums the shards |
| Batch span (`acequia_tunnel::hot`, opt-in) | 1 in 64 batches | ~60 ns per recorded batch (two clock reads plus about 16 bytes of events) | sampled scope (G3) |
| Per dial or handshake, per DNS query, per IPC request | ≤ 10 k/s | One span (~40–100 ns) plus one histogram observe (~5 ns) | default |
| Control path (netmap apply, sync, compile, admin) | ≤ 100/s per node, ≤ 10 k/s per replica | Spans and logs freely | default |

Volume check for the opt-in data-path spans: at 16 k batches/s, sampling
1 in 64 gives 250 recorded batches/s, about 4 KB/s. Unsampled it would be
about 250 KB/s, which turns a 16 MiB flight recorder over in about a
minute. That is why sampling is the default even though the CPU cost alone
would be acceptable.

The packet engine contract stays: **zero allocations per packet and no
lock per packet**. Today `forwarded`, `exit_refused`, `filtered` and the
drops do a shared `fetch_add` per packet. The batch tally removes that
contention when several TUN queues run. This is the follow-up the "Engine
hot path" entry leaves open ("measure contention with several TUN queues
first").

### 3.4 Compiled in and turned on

| Piece | Default build | At run time |
|---|---|---|
| sismo core, `tracing` bridge, flight recorder, `crash`, `istmo` paths | compiled in everywhere (`crash` not in the iOS extension) | on |
| Metrics registry (G1) and the IPC/scrape readers | compiled in | on (registry); scrape listeners off |
| sismo `file` | compiled in | off |
| sismo `net` (live viewer) | coordinator, desktop service and desktop app; not on mobile release builds | off; turned on by configuration or IPC |
| Data-path spans | compiled in (one `Callsite::enabled` load when off) | off |
| sismo `alloc`, `hotpath` | feature `profiling` of each binary, off in release bundles | — |
| OTLP push (G5) | coordinator feature `otlp`, on in the server bundle | off until `[telemetry.otlp]` is configured |

## 4. Business and usage metrics for organizations

> Superseded by [analytics.md](analytics.md), which keeps the catalog's
> spirit and changes transport (hourly, exact dedup), settings (per domain,
> in the app), thresholds (owners) and access (`/api/v1/analytics`); its §11
> lists the differences. Kept for the record.

The aim is that admins can see adoption and impact (devices joining, people
using the network, exit-node demand, compliance, connection quality). This
supports renewals and internal rollouts, without turning acequia into
employee surveillance.

### 4.1 What

| Metric | Source | Granularity |
|---|---|---|
| Registered, active and revoked devices; by platform and client version | `devices` table and session claims | org, group |
| Active devices and users per day, week and month | new `devices.last_seen_day` (a day number, overwritten), set on authentication | org, group |
| Sessions online (now, peak per hour) | replica session counts | org |
| Invites created, redeemed, expired, revoked; join funnel (link opened → enrolled → approved) | `invites`, `logins`, `enrolled_devices`, web counters | org |
| Approvals: requested, approved, rejected, median time to decision | `change_requests` | org |
| Policy and directory changes by kind and role | `admin_audit` (which already exists) | org |
| Posture compliance: share of devices meeting each required check, non-compliant count | `device_posture` | org, group, check |
| Exit nodes: up time, users, bytes | coordinator exit state plus node reports | exit node |
| Aggregated traffic: bytes in and out, direct vs relayed, mesh vs exit | node usage reports | org, group |
| Top services by destination port (served side) | node usage reports | org, (port, protocol) |
| Connection quality: handshake latency and RTT histograms, relay ratio, dial failures | node usage reports | org, group |
| DNS: queries, blocked share, top blocklists by hits (list, not names) | node usage reports | org, group |

Everything in the first six rows comes from data the coordinator already
holds. It reveals nothing new to the organization's own admins, so it is on
by default. Traffic, ports, quality and DNS need nodes to report, which is
new collection, so it is **opt-in per organization**.

### 4.2 How nodes report

A new control message, `ClientMessage::Usage(UsageReport)`, appended to the
enum like other v1 additions:

```text
UsageReport { seq, period_secs,
              bytes: [[u64; 2 dirs]; path × scope],
              ports: Vec<(Protocol, u16, flows, bytes)>,   // served side only, capped at 32
              handshake_hist, rtt_hist: [u32; 16],         // fixed log buckets
              dials: { direct, relayed, failed },
              dns: { queries, blocked, per_list: Vec<(list hash, hits)> } }
```

- Sent every 15 minutes, with jitter (`[usage] report_secs`). At 1 M
  devices that is about 1.1 k messages/s across all replicas, each under
  1 KB.
- **Deltas** since the last acknowledged report. The node keeps the unacked
  delta and merges it into the next one after a reconnect. The coordinator
  acknowledges after its flush commits. If a replica dies between commit
  and ack, at most one report is counted twice. This is documented and
  accepted, because exact deduplication needs a per-device sequence row
  written about every 15 minutes, which is far more write load.
- Only ports in `0–1023` or named by one of the organization's rules are
  reported. Everything else is folded into `other`. Destinations, peers and
  addresses never appear.
- The service reports only when its netmap says usage reporting is on for
  the organization. The app shows "This network collects aggregated usage"
  on the device screen.

### 4.3 Storage and multi-replica aggregation

- Each replica aggregates reports in memory by `(hour, group, dimension)`.
  It flushes every 60 s with additive upserts
  (`INSERT … ON CONFLICT DO UPDATE SET bytes = bytes + excluded.bytes`).
  This is valid in the shared SQLite/Postgres dialect (decision of
  2026-12-14), so any number of replicas sum correctly without
  coordinating.
- Tables (migration `0009_usage`): `usage_hourly (org, hour, group, dim,
  key, value…, contributors BLOB)` and `usage_daily` (rolled up from hourly
  by the daily loop), plus `activity_daily (org, day, group, active_devices,
  active_users)`. The activity row is written once a day from
  `last_seen_day`, so no per-device history is kept.
- `contributors` is a HyperLogLog sketch (precision 8, 256 bytes) of the
  device ids that contributed to the bucket. Sketches are merged at read
  time (register-wise max), so replicas need no coordination. The sketch
  is what the threshold below is checked against.
- Device-count and DB-derived gauges are computed from the database, so
  every replica sees the same numbers. They are served from one endpoint
  that is not per replica (§5.2), which keeps them from being counted twice.
- The daily loop that already prunes the change log also applies retention:
  hourly rows for 35 days and daily rows for 400 days
  (`[usage] hourly_days`, `daily_days`).

### 4.4 Privacy model

| Rule | Default |
|---|---|
| Node usage reporting | **off** per organization; `[usage] traffic = true` turns it on, recorded in `admin_audit`, shown to every device |
| Breakdown levels | `org` (default when on) or `group`. Never per user. Per device only with `[usage] per_device = true` (exit-node capacity planning, troubleshooting). That is audited and shown to the device |
| k-anonymity threshold | a bucket (group, port, exit node, list) is shown or exported only when its HLL estimate is **≥ 5 distinct devices** (`[usage] min_contributors`, minimum 3); smaller buckets fold into `other` |
| Never collected | underlay IPs and endpoints, overlay peer pairs (who talks to whom), DNS query names, URLs, payloads, packet timestamps |
| Never exported as labels | device, user, IP, DNS name |
| Retention | 35 days hourly, 400 days daily; `last_seen_day` stays only while the device exists |
| Access | new admin permission `ViewUsage` (Owner and NetworkAdmin by default); usage reads are audited |

This follows the same line as the peers-on-demand design: "the database
holds no record of who talks to whom".

### 4.5 Where admins see it

- In the app: a new admin screen ("Actividad" / Insights) through
  `AdminCall::Usage { range, breakdown }`. Charts include adoption curve,
  join funnel, compliance, exits, traffic split and quality. A Penpot board
  is needed before implementation (the design file is the UI contract).
- In Grafana: through `/metrics/usage` (§5.2) and the dashboards in §5.5.
- CSV export from the app for quarterly reports.

## 5. Export to Grafana and alternatives

### 5.1 Recommendation: sismo encodes, acequia serves

**sismo provides** the metrics registry (G1), periodic snapshots of it into
its own stream (G2, so the viewer's Metrics tab and `.sismo` dumps carry
them), and **pure encoders**: Prometheus/OpenMetrics text and OTLP protobuf
(G4, G5). It also provides an optional OTLP/HTTP pusher behind a feature
that takes a transport trait, so sismo does not pick an HTTP client.

**acequia provides** the endpoints and the policy: its listener and its
confex configuration, authentication, the cardinality rules for its own
labels, the business metrics (domain data under the privacy model) and
which backends are allowed.

| Option | For | Against |
|---|---|---|
| **A. sismo exporters run their own servers or pushers** | Every sismo user gets Prometheus/OTLP for free | sismo would need an HTTP server, TLS, auth and a runtime, against its own policy ("no tokio outside `net`, hand-rolled codec"). It would duplicate the coordinator's hyper server and second-guess the app's security model. It cannot hold business metrics anyway |
| **B. acequia hand-rolls everything, sismo only for diagnostics** | No sismo work | Breaks the rule that sismo instruments performance. The registry and encoders would be duplicated in every OxidShell app. The viewer would not see the metrics |
| **C. (recommended) sismo: registry and encoders; acequia: endpoints and domain metrics** | Hot-path primitives live where they are benchmarked. Encoders are reusable and free of I/O. acequia keeps control of exposure. Diagnostics and metrics share names | Two repositories move in step; acequia has to wait for a sismo release (or a git pin) |

### 5.2 Prometheus / OpenMetrics pull

- **Not on the public `[web]` listener.** `[web]` is the plain HTTP listener
  behind the organization's TLS proxy serving `/auth/callback` and
  `/invite` to the internet. A `/metrics` path there is exposed unless every
  proxy filters it. Instead, use a new `[metrics]` section that reuses the
  same hyper server code on another socket:

  ```toml
  [metrics]
  listen = "127.0.0.1:9447"     # off when unset; the mesh address is a good choice
  bearer_token_file = "/etc/acequia-coordinator/metrics.token"   # optional
  usage = true                  # also serve /metrics/usage
  max_series = 5000
  ```

- `/metrics`: process and replica metrics from §3.2, per replica, with a
  `replica` label (the advertised replica id). Prometheus sums replicas
  with `sum by`.
- `/metrics/usage`: business metrics from §4, read from the database and
  cached for 60 s. Every replica serves the same values, so it is scraped
  through **one** target (a load balancer or a single replica) to avoid
  double counting. The organization label is the domain.
- Content negotiation: `text/plain; version=0.0.4`, or
  `application/openmetrics-text` when asked (exemplars later, linked to
  sampled traces).
- **Cardinality rules:** label values come only from closed enums, or from
  admin-named entities capped at the top N by value with the rest folded
  into `other` (groups 50, exit nodes 20, ports 32, blocklists 20, client
  versions 10, platforms closed). No device, user, IP or name labels. A
  hard `max_series` per endpoint, with
  `acequia_metrics_series_dropped_total` when it bites. The scrape
  allocates into a reused buffer and has a target of ≤ 5 ms and ≤ 1 MB.

### 5.3 OTLP push (coordinator only)

```toml
[telemetry.otlp]
endpoint = "http://alloy.internal:4318"   # OTLP/HTTP protobuf
headers_file = "/etc/acequia-coordinator/otlp.headers"   # api keys
signals = ["metrics", "logs"]             # "traces" opt-in
interval_secs = 30
trace_sample = { min_duration_ms = 50, ratio = 0.01 }
```

- Metrics: deltas or cumulative values from the registry, every
  `interval_secs`.
- Logs: records taken from the collector thread (never from app threads),
  `info` and above, with fields passed through a redaction list (G6) that
  drops `endpoint`, `addr` and `ip`.
- Traces: **tail sampling on the collector thread** (G5). Root spans longer
  than `min_duration_ms`, plus a `ratio` of the rest, are converted with
  their child tree into OTLP spans. App threads pay nothing extra.
  Cross-process trace context (node ↔ coordinator) is out of scope at
  first, because control messages carry no trace id.
- Push runs on its own task with a bounded queue in bytes (4 MiB). When the
  backend is slow it drops the oldest batch and counts it
  (`acequia_otlp_dropped_total`). It never blocks the server and does not
  retry beyond one interval.

Nodes never push OTLP. Their data reaches only their coordinator (§4.2).

### 5.4 Backends covered by these two formats

| Backend | Path |
|---|---|
| Grafana stack | Prometheus or Mimir scrape `/metrics`; or Grafana Alloy scrapes, or receives OTLP and fans out to Mimir (metrics), Loki (logs) and Tempo (traces) |
| VictoriaMetrics | scrapes Prometheus format (vmagent) and accepts OTLP metrics |
| Datadog | the Agent's OpenMetrics check scrapes `/metrics`, or the Agent's OTLP ingest receives the push |
| New Relic | native OTLP endpoint (api key in `headers_file`), or Prometheus remote_write through Prometheus or Alloy |
| Elastic, Honeycomb, SigNoz, Uptrace | OTLP |

No vendor-specific exporter is planned.

### 5.5 Grafana dashboards to ship

These would live in `deploy/grafana/*.json`, provisioned by a sample Alloy +
Prometheus + Loki + Tempo compose file in `deploy/observability/`.

1. **Coordinator overview**: replicas, sessions, auth results, control
   message rates and sizes, dropped frames, process resources, sismo
   dropped events.
2. **Netmap and policy engine**: sync results (current, delta, snapshot),
   sync and compile latency, affected nodes, snapshot sizes against the
   frame limit, cache reloads.
3. **Database**: query latency per operation, pool use, change-log size and
   pruning.
4. **Relay and exit nodes**: relay bytes and sessions, budget hits, exit
   up time and users, exit bytes.
5. **Organization adoption** (usage): DAU, WAU and MAU, devices by platform
   and version, the invite and enrollment funnel, approvals and time to
   decision.
6. **Security and compliance**: posture compliance per check and group,
   revocations, auth rejections, rate limiting, policy and directory changes
   (from the audit log).
7. **Network quality**: direct vs relayed ratio, handshake and RTT
   heatmaps, dial failures, traffic split between mesh and exit.
8. **DNS**: queries, blocked share, cache hit ratio, upstream failures, top
   lists.
9. **Logs and traces**: a Loki panel filtered by level and component, and
   Tempo search of slow `service::netmap::sync` and admin calls.

## 6. Gaps

### 6.1 To add in sismo (OxidShell/sismo)

| # | Gap | Why acequia needs it | Effort |
|---|---|---|---|
| G0 | Bump to zudp 0.5 and istmo alpha.11; add divan benchmarks for disabled and enabled scopes, `counter!`, a `tracing` event through `SismoLayer`, and the cost of a flush | A duplicate zudp and istmo in acequia's tree; the overhead claims have no measurements behind them | 1–2 d |
| G1 | **Metrics registry**: `static` `Counter` (sharded, cache-padded, summed on read), `Gauge`, `Histogram` (fixed log-linear buckets, atomic per bucket), labels from `&'static str` sets or a small enum, a `snapshot()` API | There is no aggregating metric type today; `counter!` writes one event per call | 4–6 d |
| G2 | Collector samples the registry into the stream (like `alloc.live_bytes`) every N ms | The viewer's Metrics tab and dumps show metrics at no cost to app threads | 1 d |
| G3 | `scope_sampled!(name, 1 in N)` (a per-thread countdown, no RNG) and scopes with a few `u64` attributes (`bytes`, `packets`) | Data-path spans affordable in time and volume | 2 d |
| G4 | `sismo-export`: Prometheus text and OpenMetrics encoder over a registry snapshot, with no I/O | The `/metrics` endpoints | 2 d |
| G5 | OTLP protobuf encoder (metrics, logs, spans) plus tail sampling on the collector thread plus an optional pusher behind a transport trait | OTLP push for Grafana, New Relic, Datadog and others | 5–8 d |
| G6 | Redaction: field names dropped or hashed before any export or dump | Logs can carry endpoints and names | 1 d |
| G7 | Collector queue bounded in **bytes**; `Config::compact()` preset (1 MiB ring, 256 KiB queue, 8 KiB thread buffers) | The iOS extension has about 1.2 MB to spare; the queue's worst case today is 128 MiB | 1–2 d |
| G8 | `LiveConfig`: bind address, `discovery: bool`, `AuthMode::Token` (pre-shared or pinned viewer key) | A coordinator must not broadcast on its LAN or listen on every interface | 2 d |
| G9 | iOS: device name, the `crash` feature inside a NetworkExtension, a test on the simulator | The mobile tunnel runs there | 2 d |
| G10 | `sismo compare --fail-above <pct>` (exit code for CI) and comparison of counters and histograms, not only functions | Gating performance regressions in CI | 1–2 d |

### 6.2 To add in acequia

- Wire sismo into every binary (§3.1); the `[diagnostics]` config section.
  ("Export diagnostics" exists without sismo: `Request::Diagnostics`,
  `acequia diagnostics` and M21b, see [the decision](decisions/client-service.md#12-21-a-diagnostics-report-a-person-can); the flight
  ring would join that report.)
- Move `engine::Counters`, `ZudpStats`, `dns::Stats` and `LocalDnsStats`
  onto the registry, with the per-batch tally and per-queue shards; add byte
  counters per path and scope.
- Coordinator `[metrics]` listener, `/metrics`, `/metrics/usage`, series
  caps.
- `UsageReport` in the control protocol; per-replica aggregation; migration
  `0009_usage`; `last_seen_day`; the `[usage]` section; the `ViewUsage`
  permission; `AdminCall::Usage`; the app's Insights screen (Penpot first).
- `[telemetry.otlp]` on the coordinator.
- `deploy/grafana` dashboards and the sample observability stack.

### 6.3 Outside both

- zudp: expose per-session RTT and path (direct or relayed) cheaply, so
  `peer_rtt_seconds` and the relay ratio need no probing of their own.
- istmo: nothing new is required. Paths, file and share pickers already
  exist.

## 7. Performance safeguards

- **Pull-only by default.** Nothing listens and nothing pushes until
  configured. Nodes reach only their coordinator.
- **Hot path contract** (§3.3): per packet, only adds into a local tally;
  per batch, one fold into per-queue shards; data-path spans opt-in and
  sampled.
- **Bounded memory everywhere:** flight ring per binary (§3.1), collector
  queue in bytes (G7), OTLP queue 4 MiB with drop-oldest, usage aggregation
  maps capped per replica (`(hour, group, dim)` at most 50 × 64 keys, with
  the rest in `other`), scrape output with `max_series`.
- **Never block:** sismo drops and counts (`sismo_dropped_events_total`);
  the OTLP pusher drops oldest; a usage report that cannot be flushed stays
  unacked and the node resends it.
- **Cardinality caps** (§5.2) are enforced in code, not left to
  documentation.
- **Coordinator cost per scrape** is cached (usage 60 s); scrapes never run
  in a sync transaction.

### Bench plan (before → after, same machine, recorded in the decision log)

| Benchmark | Existing baseline | Acceptance |
|---|---|---|
| Engine divan benches (`translate_inbound_v6` 11.8 ns, `translate_inbound_v4` 33.6 ns, `conntrack_reply_10k_flows` ~50 ns) | decision log, "Engine hot path" | ≤ +1 ns median, 0 allocations per packet |
| New: engine batch with tally and fold, 1 and 4 TUN queues, counters shared vs sharded | — | the sharded fold costs at most as much as today's shared `fetch_add` at 1 queue and scales at 4 |
| `mesh_netns` bulk TCP (median 12.18 Gb/s, range 10.33–13.36, 10 runs) and UDP RTT (19 µs median, 36 µs p99) | "End to end over the zudp data plane" | throughput median within the run-to-run range; RTT p99 ≤ +2 µs. Run with the flight recorder on and data-path spans off, then on |
| `tests/memory.rs` (8 719 219 B) | "A phone at the mobile budget holds 8.7 MB" | stays under 10 MB with sismo installed using `Config::compact()` |
| sismo micro (G0): disabled scope, enabled scope, sampled scope, counter add, histogram observe, `tracing` event | — | disabled ≤ 2 ns, enabled ≤ 40 ns, counter add ≤ 3 ns uncontended |
| Coordinator `admin_scale` (10k devices) and the sync path with 10k sessions plus a scrape every 15 s | "Admin API latency at 10k devices" | p95 within noise; scrape ≤ 5 ms and ≤ 1 MB |
| Usage flush: 1 M simulated devices reporting every 15 min to 3 replicas on Postgres | — | ≤ 1 upsert batch per replica per minute; DB CPU recorded |
| `sismo compare before.sismo after.sismo --metric p95` on a 60 s `mesh_netns` recording | — | no function over +10 % outside noise (G10 turns this into a CI gate) |

## 8. Phased plan

| Phase | Repo | Content | Estimate |
|---|---|---|---|
| P0 | sismo | G0 (dependency bump and benchmarks), G7 (byte-bounded queue, compact preset), G8 (bind, no discovery, token) | 4–6 d |
| P1 | acequia | sismo in every binary (§3.1); control-path spans; `[diagnostics]`; "Export diagnostics"; run the memory test and `mesh_netns` before and after | 3–4 d |
| P2 | sismo | G1 (registry), G2 (snapshots into the stream), G3 (sampled scopes with attributes), G4 (Prometheus encoder); release 0.2 | 7–10 d |
| P3 | acequia | counters onto the registry with the batch tally and per-queue shards; byte counters; coordinator metrics; `[metrics]` and `/metrics`; IPC metrics for the app; dashboards 1–4 and 8; benchmarks | 5–7 d |
| P4 | acequia | usage: `last_seen_day`, `UsageReport`, aggregation and migration, privacy settings, `ViewUsage`, `AdminCall::Usage`, `/metrics/usage`, dashboards 5–7; Penpot board and Insights screen | 10–14 d |
| P5 | sismo | G5 (OTLP plus tail sampling), G6 (redaction), G9 (iOS), G10 (compare gate) | 9–13 d |
| P6 | acequia | `[telemetry.otlp]`; sample Alloy/Tempo/Loki stack; dashboard 9; backend notes; performance gate in CI | 3–4 d |

Total: about 41–58 working days. P0–P3 (about 4 weeks) cover diagnostics
plus scrapeable operations metrics. P4 is the product-facing part. P5–P6
can be done later without blocking anything else.

## 9. Open questions

- Should data the coordinator already holds (adoption, approvals, policy
  changes) be visible to every admin, or only to `ViewUsage` holders like
  traffic?
- Should `min_contributors` be one number for every dimension, or stricter
  for ports than for groups?
- Should the trace context travel in control messages (a 16-byte trace id
  on `Sync`/`Connect`) to join node and coordinator spans, or stay out of
  the protocol?
- Should a desktop fleet's loopback `/metrics` be offered at all, or should
  fleets rely on the coordinator's aggregated view only?
