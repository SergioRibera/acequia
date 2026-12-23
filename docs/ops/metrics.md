# Metrics

Two sources, never exposed to the network by default:

- **Coordinator**: `GET /metrics` in OpenMetrics (or the Prometheus text
  format) on a listener of its own, per replica.
- **Client service**: `acequia status --metrics` (IPC `Request::Metrics`),
  a local read of the tunnel's counters. Nothing listens on the network.

Neither names a device, user, group, address or key: every label value
comes from a closed set (protocol message kinds, results, reasons), so the
number of series is bounded by the code and a scrape cannot leak who is on
the network. The one exception is `analytics_dns_blocked_total`, labelled
with the origins of the blocklists the organization pinned (at most 64):
what an administrator configured, never what a member looked up. Tests check that a scrape holds no device id, organization
id, domain, device name, key or address.

## Coordinator

### Turning it on

```toml
# /etc/acequia-coordinator/config.toml
[metrics]
enabled = true                       # default false
listen = "127.0.0.1:9447"            # default
allow = ["127.0.0.1/32", "::1/128"]  # default: loopback only
```

- The listener is separate from `[web]` on purpose. `[web]` sits behind
  the organization's public TLS proxy, so a path there would be public
  unless every proxy filtered it, and behind a proxy on the same host every
  request comes from the proxy's address. The metrics listener has nothing
  in front of it: the TCP peer is the scraper, and clients outside `allow`
  get `403`.
- To scrape from another host, bind an address that host reaches (a
  private interface, or the coordinator's own mesh address when it is a
  mesh member) and list the scraper's network in `allow`. Keep it off
  public interfaces; there is no authentication beyond the allowlist.
- `Accept: application/openmetrics-text` gets OpenMetrics 1.0
  (`# EOF`-terminated); anything else gets `text/plain; version=0.0.4`.
- A scrape renders in-memory counters and reads `/proc/self`: it never
  touches the database.

Each replica serves its own numbers. Add every replica as a target and
aggregate with `sum by` (sessions, rates) or `max by` (revisions).

### Families

All names start with `acequia_coordinator_`. Counters end in `_total`.

| Name | Type | Labels | What |
|---|---|---|---|
| `build_info` | gauge | `version` | Always 1 |
| `analytics_reports_total` | counter | `result` = `accepted`, `duplicate`, `out_of_range`, `refused`, `implausible` | Analytics hours nodes reported, by what became of them |
| `analytics_dns_queries_total` | counter | | DNS queries nodes reported |
| `analytics_dns_blocked_total` | counter | `list` | Blocked lookups by list, labelled with the list's origin and format (`https://big.oisd.nl (domains)`); at most 64 lists, the rest as `other` |
| `analytics_flush_seconds` | histogram | | Analytics flush durations |
| `analytics_flush_rows_total` | counter | | Rows analytics flushes wrote |
| `start_time_seconds`, `uptime_seconds` | gauge | | Process start, time since |
| `resident_memory_bytes`, `open_fds`, `threads` | gauge | | From `/proc/self` (Linux) |
| `sessions` | gauge | `state` = `unidentified`, `waiting`, `streaming` | Control sessions on this replica |
| `handshakes_total` | counter | | Transport handshakes that opened a session |
| `sessions_refused_total` | counter | `reason` = `full`, `evicted`, `queue_full` | Handshakes dropped (server full), unidentified sessions evicted for newer ones, sessions closed because their queue filled |
| `auth_total` | counter | `result` = `accepted`, `UnknownDevice`, `Revoked`, `KeyMismatch`, `NotApproved` | Authentication answers |
| `registrations_total` | counter | | Devices registered (invite or enrollment) |
| `control_errors_total` | counter | `error` = `ControlError` variant | Requests refused (`InviteRejected`, `NotAuthenticated`, `Internal`, …) |
| `control_messages_total` | counter | `direction` = `in`, `out`; `kind` = message variant | Control frames by kind |
| `netmap_updates_total` | counter | `kind` = `snapshot`, `delta`, `current` | Netmap syncs and their outcome |
| `netmap_update_bytes` | histogram | `kind` = `snapshot`, `delta` | Encoded size of updates sent |
| `netmap_chunks_total` | counter | | Chunks of updates larger than one frame |
| `netmap_sync_seconds` | histogram | `trigger` = `session`, `revision`, `resync` | Time to compute an update |
| `netmap_ack_seconds` | histogram | | Time to record an acknowledgement |
| `revision` | gauge | `source` = `database`, `applied` | Directory revision in the database (last poll) and the one this replica's sessions were told about |
| `revision_lag` | gauge | | `database - applied`; above 0 for more than a few polls means the replica is behind |
| `revision_wakes_total` | counter | | Revision moves that woke sessions |
| `replicas` | gauge | | Live replicas registered (0 without `serve.advertise`) |
| `replica_links` | gauge | | Links up to other replicas; should be `replicas - 1` |
| `relay_clients` | gauge | | Devices whose key may use this replica's relay |
| `relay_budget_bytes_per_second` | gauge | `scope` = `device`, `address`, `total` | The relay's configured budgets (`[relay]`); compare `rate(relay_forwarded_bytes_total)` with `total` |
| `relay_forwarded_packets_total`, `relay_forwarded_bytes_total` | counter | | What the relay delivered to its devices, frames from other replicas included |
| `relay_replica_packets_total`, `relay_replica_bytes_total` | counter | `direction` = `out`, `in` | Frames handed to the relays of other replicas, and taken from them; `in` is part of the forwarded ones, `out` is not |
| `relay_replica_dropped_total` | counter | `direction` = `out`, `in` | Relayed traffic between replicas dropped because a queue was full: the link or this replica does not keep up |
| `relay_dropped_total` | counter | `reason` = `rate_limited`, `oversize`, `unreachable`, `denied` | Relay frames not carried |
| `relay_sessions_evicted_total`, `relay_introductions_total` | counter | | Relay table pressure, hole-punching introductions |
| `transport_dropped_total` | counter | `socket` = `control`, `relay`; `reason` | Packets zudp dropped (rate limits, full peer table, plaintext, refused handshakes) |
| `admin_calls_total` | counter | `call` = `AdminCall` variant; `result` = `ok` or `AdminError` variant | Admin calls from sessions and API tokens |
| `admin_call_seconds` | histogram | | Their durations |
| `api_requests_total` | counter | `route` = route template; `status` = `2xx` … `5xx` | HTTP API requests (`unmatched` for unknown paths) |
| `api_problems_total` | counter | `code` = problem code | API refusals (`token_invalid`, `scope_missing`, `rate_limited`, …) |
| `webhook_deliveries_total` | counter | `outcome` = `succeeded`, `failed` | Delivery attempts made by this replica |
| `blocklist_refreshes_total` | counter | `result` = `changed`, `unchanged`, `failed` | Hourly checks of blocklist sources |
| `notices_total` | counter | `result` = `delivered`, `missed` | Notices pushed to sessions |
| `db_connections` | gauge | `state` = `idle`, `used`, `max` | Database pool |
| `db_begin_seconds` | histogram | `kind` = `read`, `write`, `snapshot` | Waiting for a connection and `BEGIN` |
| `db_transaction_seconds` | histogram | `kind` | Time transactions stay open |
| `db_transactions_total` | counter | `kind`; `outcome` = `commit`, `rollback` | Transactions; rollbacks include races retried |
| `db_begin_failures_total` | counter | `kind` | Transactions that could not start (database down, pool exhausted) |

Histogram buckets: seconds from 1 ms to 60 s; bytes from 1 KiB to 64 MiB
(the snapshot frame limit sits at 1 MB, chunked transfers above it).

### What to alert on

| Alert | Expression (PromQL) | Why |
|---|---|---|
| Replica down | `up{job="acequia-coordinator"} == 0` | |
| Replica behind | `max_over_time(acequia_coordinator_revision_lag[5m]) > 0` | Its sessions miss directory changes |
| Links missing | `acequia_coordinator_replica_links < acequia_coordinator_replicas - 1` for 5 m | Cross-replica delivery and endpoints break |
| Server full | `rate(acequia_coordinator_sessions_refused_total{reason="full"}[5m]) > 0` | Raise `serve.max_sessions` or add a replica |
| Database slow | `histogram_quantile(0.99, sum by (le) (rate(acequia_coordinator_db_begin_seconds_bucket[5m]))) > 0.5` | Pool exhausted or database saturated |
| Database failing | `rate(acequia_coordinator_db_begin_failures_total[5m]) > 0` | |
| Internal errors | `rate(acequia_coordinator_control_errors_total{error="Internal"}[5m]) > 0` | Nodes reconnect elsewhere; check logs |
| Webhooks failing | `rate(acequia_coordinator_webhook_deliveries_total{outcome="failed"}[15m]) > 0` | The owners also get a notice after an hour |
| Blocklists failing | `increase(acequia_coordinator_blocklist_refreshes_total{result="failed"}[6h]) > 3` | |

### Scraping

`docs/ops/prometheus.yml` is an example scrape configuration and
`docs/ops/grafana-coordinator.json` a dashboard (import it in Grafana and
pick the Prometheus data source): sessions, auth results, netmap syncs and
latency, revision lag, replica links, relay traffic, admin and API calls,
webhooks, database pool and transaction latency, process resources.

## Client service

```console
$ acequia status --metrics
…
traffic:     sent 18233 packets (21 455 980 bytes), received 17110 packets (…)
offloads:    412 super-packets split, 0 forwarded for exit users, 3 DNS queries in the tunnel
drops:       unroutable 0, malformed 0, rejected 0, filtered 12, device 0, held 0, exit 0, dns 0
data plane:  unknown sender 0, not allowed 0, waiting 0, send 0
held:        0 bytes waiting for peers; 37 tracked flows
dials:       direct 4, relayed 1, failed 0
paths:       direct 3, relayed 1, none 12
```

Any local user may read it (it is a read like `status`); it is counters
since the tunnel came up and the current path of each peer, never which
peer. Phones answer the same request through the VPN plugin. There is no
`/metrics` listener on clients: a fleet is watched through its coordinator.

## Why not sismo

The project rule is that performance and logs are instrumented with sismo.
sismo 0.1.2 has scopes, logs, a flight recorder and a live viewer, but no
aggregating metrics registry and no Prometheus or OpenMetrics encoder
(docs/observability.md §1, gaps G1 and G4). The coordinator therefore
carries a small registry and encoder of its own (`acequia_coordinator::
metrics`), with names that carry over when sismo gains them: the endpoint,
the allowlist and the label rules stay in acequia either way (§5.1).
