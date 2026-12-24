# Configuration reference

Both daemons read one TOML file, then environment variables, then
command-line flags; each layer overrides the one before, and sections merge
key by key (overriding `database.url` keeps `database.max_connections` from
the file). Unknown keys are errors, so a typo stops the daemon at start
instead of being ignored. Every key is optional.

| | Coordinator | Client service (client and node packages) |
|---|---|---|
| File (packages) | `/etc/acequia-coordinator/config.toml` | `/etc/acequia-service/config.toml` |
| Other file | `--config <FILE>` | `--config <FILE>` |
| Environment prefix | `ACEQUIA_COORDINATOR_` | `ACEQUIA_SERVICE_` |
| Flags | `--database-url`, `--state-dir`, `--log`, `serve --listen`, `serve --preview` | `--state-dir`, `--log`, `--tun-name` |
| State (packages) | `/var/lib/acequia-coordinator` | `/var/lib/acequia-service` |
| Applying a change | `systemctl restart acequia-coordinator` | `systemctl restart acequia-service` |

Environment variables name a key in upper case with `__` between a section
and its key: `serve.listen` is `ACEQUIA_COORDINATOR_SERVE__LISTEN`, `log`
is `ACEQUIA_SERVICE_LOG`. Lists of tables (`[[providers]]`) are set in the
file only. Outside the packages the paths come from the platform's
directories for the app ids `acequia-coordinator` and `acequia-service`
(the units point `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and `XDG_CACHE_HOME`
at `/etc`, `/var/lib` and `/var/cache`); run the coordinator's command line
with the same variables to reach the service's files:

```sh
sudo env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator org
```

The tables below are checked against the configuration types by
`config_reference` tests in `acequia-coordinator` and `acequia-service`: a
key missing here, or listed here and gone from the code, fails them.

## Coordinator

Durations are whole seconds unless the key says otherwise. "Networks" are
CIDR prefixes such as `10.0.0.0/8` or `::1/128`.

<!-- coordinator-keys -->
| Key | Default | Environment | Meaning |
|---|---|---|---|
| `log` | `info` | `ACEQUIA_COORDINATOR_LOG` | `tracing` filter directives (`info,sqlx=warn`, `acequia_coordinator=debug`). |
| `state_dir` | platform state directory | `ACEQUIA_COORDINATOR_STATE_DIR` | SQLite database and key files. |
| `preview` | `false` | `ACEQUIA_COORDINATOR_PREVIEW` | Run `serve` where the coordinator is only a preview (Windows, where it has never run, owner-only key file ACLs included); `serve --preview` does the same. Ignored elsewhere. |
| `database.url` | SQLite `coordinator.db` in `state_dir` | `ACEQUIA_COORDINATOR_DATABASE__URL` | `sqlite://…` or `postgres://…`. Never logged. |
| `database.max_connections` | `8` | `ACEQUIA_COORDINATOR_DATABASE__MAX_CONNECTIONS` | Pool size. |
| `analytics.database_url` | SQLite `analytics.db` in `state_dir`; the main database with Postgres | `ACEQUIA_COORDINATOR_ANALYTICS__DATABASE_URL` | Store for what nodes report (organization analytics). Every replica points at the same one. Never logged. |
| `analytics.max_connections` | `4` | `ACEQUIA_COORDINATOR_ANALYTICS__MAX_CONNECTIONS` | Pool size of the analytics store. |
| `analytics.flush_secs` | `60` | `ACEQUIA_COORDINATOR_ANALYTICS__FLUSH_SECS` | How often buffered reports are written (at least 1). |
| `org.domain` | `acequia.internal` | `ACEQUIA_COORDINATOR_ORG__DOMAIN` | DNS suffix of every device, used when the organization is created; afterwards it must match the stored one. |
| `org.name` | none | `ACEQUIA_COORDINATOR_ORG__NAME` | Display name invite links carry (a claim the app shows as such). |
| `org.key_file` | `org.key` in `state_dir` | `ACEQUIA_COORDINATOR_ORG__KEY_FILE` | Organization signing key. Every replica needs the same file. |
| `invite.ttl_hours` | `168` | `ACEQUIA_COORDINATOR_INVITE__TTL_HOURS` | Lifetime of a new invite (at least 1). |
| `invite.max_uses` | `1` | `ACEQUIA_COORDINATOR_INVITE__MAX_USES` | Devices one invite registers; `0` for unlimited. |
| `invite.endpoints` | none | `ACEQUIA_COORDINATOR_INVITE__ENDPOINTS` | Public control addresses (`host[:port]`, at most 2) written into invite links. Without them invites have a code and no link. |
| `invite.web_host` | none | `ACEQUIA_COORDINATOR_INVITE__WEB_HOST` | Host of `https://<web_host>/invite`; invites then also get the https spelling. |
| `serve.listen` | `[::]:7447` | `ACEQUIA_COORDINATOR_SERVE__LISTEN` | UDP address of the control listener (zudp). |
| `serve.key_file` | `coordinator.key` in `state_dir` | `ACEQUIA_COORDINATOR_SERVE__KEY_FILE` | Transport key nodes pin. Every replica needs the same file. |
| `serve.max_sessions` | `10000` | `ACEQUIA_COORDINATOR_SERVE__MAX_SESSIONS` | Concurrent node sessions per replica. |
| `serve.max_unidentified` | `1024` | `ACEQUIA_COORDINATOR_SERVE__MAX_UNIDENTIFIED` | Sessions not yet identified; a new one evicts the oldest. |
| `serve.unidentified_per_source` | `64` | `ACEQUIA_COORDINATOR_SERVE__UNIDENTIFIED_PER_SOURCE` | Unidentified sessions per IPv4 `/24` or IPv6 `/56`. |
| `serve.auth_timeout_secs` | `10` | `ACEQUIA_COORDINATOR_SERVE__AUTH_TIMEOUT_SECS` | Handshake to registered or authenticated device. |
| `serve.session_timeout_secs` | `60` | `ACEQUIA_COORDINATOR_SERVE__SESSION_TIMEOUT_SECS` | Silence after which a session closes. |
| `serve.revision_poll_ms` | `1000` | `ACEQUIA_COORDINATOR_SERVE__REVISION_POLL_MS` | Milliseconds between reads of the directory revision (how fast changes reach nodes across replicas). |
| `serve.advertise` | `serve.listen` when it names one host | `ACEQUIA_COORDINATOR_SERVE__ADVERTISE` | Address other replicas reach this one at. With neither, the replica links to no other. |
| `serve.advertise_public` | none | `ACEQUIA_COORDINATOR_SERVE__ADVERTISE_PUBLIC` | This replica's public control endpoint (`host[:port]`). Listed to nodes with the other live replicas' and `invite.endpoints`, so a node whose replica goes away reconnects to another. |
| `serve.replica_heartbeat_secs` | `10` | `ACEQUIA_COORDINATOR_SERVE__REPLICA_HEARTBEAT_SECS` | Heartbeat in the replica registry. |
| `serve.replica_expiry_secs` | `30` | `ACEQUIA_COORDINATOR_SERVE__REPLICA_EXPIRY_SECS` | A replica silent this long is removed from the registry. |
| `serve.peer_timeout_secs` | `30` | `ACEQUIA_COORDINATOR_SERVE__PEER_TIMEOUT_SECS` | Transport silence that drops a node or replica link. |
| `serve.send_timeout_secs` | `10` | `ACEQUIA_COORDINATOR_SERVE__SEND_TIMEOUT_SECS` | A node or replica that makes no room in its stream this long is closed. |
| `serve.relay_port` | `7448` | `ACEQUIA_COORDINATOR_SERVE__RELAY_PORT` | UDP port of the data-plane relay on the listening address; `0` runs no relay. |
| `serve.exit_down_after_secs` | `300` | `ACEQUIA_COORDINATOR_SERVE__EXIT_DOWN_AFTER_SECS` | An approved exit node without a session this long is reported down. |
| `relay.device_mbps` | `50` | `ACEQUIA_COORDINATOR_RELAY__DEVICE_MBPS` | Most one device sends through the relay, in Mbit/s ([sizing](#relay-budgets)). |
| `relay.address_mbps` | `200`, or `relay.device_mbps` when more | `ACEQUIA_COORDINATOR_RELAY__ADDRESS_MBPS` | The same for every device behind one IPv4 address or IPv6 `/64`; an IPv6 `/48` gets twice as much. |
| `relay.total_mbps` | `500`, or `relay.address_mbps` when more | `ACEQUIA_COORDINATOR_RELAY__TOTAL_MBPS` | The same for the whole replica. |
| `netmap.max_outbound` | `20000` | `ACEQUIA_COORDINATOR_NETMAP__MAX_OUTBOUND` | Most peers a netmap carries ahead of time; nodes that may reach more look peers up on demand. |
| `netmap.max_on_demand` | `4096` | `ACEQUIA_COORDINATOR_NETMAP__MAX_ON_DEMAND` | On-demand pairs per session. |
| `netmap.requests_per_sec` | `20` | `ACEQUIA_COORDINATOR_NETMAP__REQUESTS_PER_SEC` | Lookups, connects and admin calls per session, sustained. |
| `netmap.request_burst` | `100` | `ACEQUIA_COORDINATOR_NETMAP__REQUEST_BURST` | The same, in a burst. |
| `blocklists.allow_private_destinations` | `false` | `ACEQUIA_COORDINATOR_BLOCKLISTS__ALLOW_PRIVATE_DESTINATIONS` | Let blocklist sources resolve to loopback, private, link-local, shared or ULA addresses. |
| `keys.rotation_days` | `30` | `ACEQUIA_COORDINATOR_KEYS__ROTATION_DAYS` | Age in days at which a connected device replaces its key by itself, without anyone noticing ([key-rotation.md](key-rotation.md)). `0`: only when asked with `device rotate-key`. |
| `retention.audit_days` | `0` | `ACEQUIA_COORDINATOR_RETENTION__AUDIT_DAYS` | Days the admin audit log keeps its entries; older ones are deleted. `0`: forever; otherwise at least 30. Give every replica the same value ([operations.md](operations.md#how-long-records-are-kept)). |
| `retention.history_days` | `0` | `ACEQUIA_COORDINATOR_RETENTION__HISTORY_DAYS` | Days replaced policy versions and decided change requests are kept; the version in force always stays. `0`: forever; otherwise at least 30. |
| `webhooks.key_file` | `integrations.key` in `state_dir` | `ACEQUIA_COORDINATOR_WEBHOOKS__KEY_FILE` | Key webhook secrets are sealed under; created on the first start. Every replica needs the same file. |
| `webhooks.allow_private_destinations` | `false` | `ACEQUIA_COORDINATOR_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS` | Let webhooks deliver to non-public addresses and over plain `http://`. |
| `enrollment.mode` | `invite` | `ACEQUIA_COORDINATOR_ENROLLMENT__MODE` | `invite`, `providers` (provider sign-in creates accounts) or `open` (anyone joins as a guest). |
| `enrollment.approval` | `false` | `ACEQUIA_COORDINATOR_ENROLLMENT__APPROVAL` | Devices joining without an invite wait for an admin. |
| `enrollment.default_groups` | none | `ACEQUIA_COORDINATOR_ENROLLMENT__DEFAULT_GROUPS` | Groups (by name) accounts created by enrollment join once admitted. |
| `enrollment.max_devices_per_user` | `0` (no limit) | `ACEQUIA_COORDINATOR_ENROLLMENT__MAX_DEVICES_PER_USER` | Live devices an account may register by itself. |
| `enrollment.joins_per_source_per_hour` | `10` | `ACEQUIA_COORDINATOR_ENROLLMENT__JOINS_PER_SOURCE_PER_HOUR` | Registrations without an invite per IPv4 `/24` or IPv6 `/56`, counted by all replicas together. |
| `enrollment.logins_per_source_per_hour` | `60` | `ACEQUIA_COORDINATOR_ENROLLMENT__LOGINS_PER_SOURCE_PER_HOUR` | Provider logins started per source, counted by all replicas together. |
| `web.listen` | none (nothing served) | `ACEQUIA_COORDINATOR_WEB__LISTEN` | TCP address of the plain HTTP endpoint (`/invite`, `/auth/callback`, `/api/v1`, `/healthz`). Put it behind a TLS proxy ([tls-proxy.md](tls-proxy.md)). |
| `web.public_url` | `https://<invite.web_host>` | `ACEQUIA_COORDINATOR_WEB__PUBLIC_URL` | Public https origin of that endpoint; providers redirect to `<public_url>/auth/callback`. |
| `web.trusted_proxies` | none | `ACEQUIA_COORDINATOR_WEB__TRUSTED_PROXIES` | Networks of the proxies whose forwarding header names the client. |
| `web.forwarded_header` | `x-forwarded-for` | `ACEQUIA_COORDINATOR_WEB__FORWARDED_HEADER` | The one header those proxies write: `x-forwarded-for` or `forwarded`. |
| `api.enabled` | `false` | `ACEQUIA_COORDINATOR_API__ENABLED` | Serve the HTTP admin API at `/api/v1` (needs `web.listen`). |
| `api.requests_per_minute` | `600` | `ACEQUIA_COORDINATOR_API__REQUESTS_PER_MINUTE` | Per token, sustained, counted by all replicas together. |
| `api.burst` | `60` | `ACEQUIA_COORDINATOR_API__BURST` | Per token, in a burst. |
| `api.failed_auth_per_minute` | `30` | `ACEQUIA_COORDINATOR_API__FAILED_AUTH_PER_MINUTE` | Failed authentications per client address before 429. |
| `scim.enabled` | `false` | `ACEQUIA_COORDINATOR_SCIM__ENABLED` | Serve the SCIM 2.0 server at `/scim/v2` (needs `web.listen`; [scim.md](scim.md)). |
| `scim.requests_per_minute` | `1200` | `ACEQUIA_COORDINATOR_SCIM__REQUESTS_PER_MINUTE` | The identity provider's, sustained; replicas count them together. |
| `scim.burst` | `120` | `ACEQUIA_COORDINATOR_SCIM__BURST` | The identity provider's, in a burst. |
| `scim.failed_auth_per_minute` | `30` | `ACEQUIA_COORDINATOR_SCIM__FAILED_AUTH_PER_MINUTE` | Failed authentications per client address before 429. |
| `scim.identity_provider` | none | `ACEQUIA_COORDINATOR_SCIM__IDENTITY_PROVIDER` | Id of the `[[providers]]` entry whose account ids are the directory's external ids (Okta; not Entra ID). |
| `metrics.enabled` | `false` | `ACEQUIA_COORDINATOR_METRICS__ENABLED` | Serve OpenMetrics at `/metrics` ([metrics.md](metrics.md)). |
| `metrics.listen` | `127.0.0.1:9447` | `ACEQUIA_COORDINATOR_METRICS__LISTEN` | Its own TCP listener, never the web endpoint. |
| `metrics.allow` | `127.0.0.1/32`, `::1/128` | `ACEQUIA_COORDINATOR_METRICS__ALLOW` | Client networks answered; others get 403. |
| `providers` | none | file only | Identity providers, in the order sign-in buttons show them ([providers.md](providers.md)). Keys below. |
| `providers.id` | required | file only | Id nodes name it by (`[a-z0-9-]`, at most 32). |
| `providers.name` | the id | file only | Sign-in button text. |
| `providers.kind` | `oauth2` with a `preset`, else `oidc` | file only | `oidc` (ID tokens) or `oauth2` (access token and a user endpoint). |
| `providers.issuer` | OAuth 2.0: `oauth2:<origin of userinfo_url>` | file only | OIDC: the issuer exactly as ID tokens carry it. OAuth 2.0: the namespace account ids are recorded under. |
| `providers.client_id` | required | file only | The coordinator's client id at the provider. |
| `providers.client_secret` | none | file only | The client secret; prefer `client_secret_file`. |
| `providers.client_secret_file` | none | file only | File holding the secret (one line, not readable by group or others). |
| `providers.scopes` | `openid email profile`, or the preset's | file only | Scopes asked for. |
| `providers.allowed_domains` | none | file only | OIDC only: admit only verified emails (`email_verified`) in these domains. |
| `providers.required_claims` | none | file only | Table of claim to accepted values; each claim must hold (or, as a list, contain) one of them. |
| `providers.preset` | none | file only | `github`, `gitlab` or `discord`: fills the OAuth 2.0 keys below. |
| `providers.base_url` | none | file only | With `github` or `gitlab`: origin of a GitHub Enterprise Server or self-managed GitLab. |
| `providers.authorization_url` | the preset's | file only | OAuth 2.0: where the browser signs in. |
| `providers.token_url` | the preset's | file only | OAuth 2.0: where the code is exchanged. |
| `providers.userinfo_url` | the preset's | file only | OAuth 2.0: answers who holds the access token. |
| `providers.pkce` | `true` | file only | OAuth 2.0: send PKCE. |
| `providers.token_auth` | `basic`, or the preset's | file only | OAuth 2.0: client secret by HTTP Basic (`basic`) or in the form (`post`). |
| `providers.id_field` | the preset's; required otherwise | file only | OAuth 2.0: field (dotted path) holding the stable account id. Never a login name or an email. |
| `providers.login_field` | the preset's | file only | OAuth 2.0: login name, a new account's first name choice. |
| `providers.name_field` | the preset's | file only | OAuth 2.0: display name, the second choice. |
| `providers.email_field` | the preset's | file only | OAuth 2.0: email, used as a name only, never to link accounts. |
| `providers.checks` | none | file only | OAuth 2.0: requests every account must pass (`[[providers.checks]]`). |
| `providers.checks.url` | required | file only | https URL called with the account's access token. |
| `providers.checks.field` | required | file only | Field (dotted path) of the answer, or of each entry of a list answer. |
| `providers.checks.values` | required | file only | Values admitted; 403 and 404 refuse. |
<!-- /coordinator-keys -->

A complete example lives in the module documentation of
`crates/acequia-coordinator/src/config.rs`.

### Relay budgets

Devices that cannot reach each other directly send through the relay of
the replica both are connected to. Each packet counts once, for the device
that sends it, against three budgets; one that does not fit is dropped,
and TCP slows down to what fits.

- `relay.total_mbps` protects the server. Relayed traffic comes in and goes
  out again, so this many Mbit/s use as many of the link **in each
  direction**. Leave room for the control protocol: on a 1 Gbit/s link,
  700 at most. If the provider charges for traffic, 100 Mbit/s for a whole
  month is about 32 TB out.
- `relay.address_mbps` keeps one place from using it all. An office, or a
  mobile operator's shared address, is one address for all its devices:
  raise it when many of them depend on the relay.
- `relay.device_mbps` is what one person gets. Every connection of a device
  shares it.

The budgets are per replica, not for the organization. A quarter of a
second of each may be used at once. Frames are limited too, at one per 400
bytes of the budget, so a stream of very small packets (voice, games)
reaches the frame limit first: 50 Mbit/s allow 15 625 packets a second.

Between devices on different replicas a packet goes through both relays and
counts on both: against the three budgets of the sender's replica, and
against the device and total budgets of the receiver's. It also uses the
link between the replicas once.

`relay_dropped_total{reason="rate_limited"}` growing means someone hits a
budget. If `rate(relay_forwarded_bytes_total)` is near
`relay_budget_bytes_per_second{scope="total"}` raise the total or add a
replica; if it is far below, a device or an address is at its own limit.
Before raising anything, see why those devices do not connect directly:
an open UDP port at one of the two ends is usually enough.

### Analytics store

```toml
[analytics]
# Default: analytics.db in the state directory with a SQLite database, the
# same database (schema acequia_analytics) with Postgres.
database_url = "postgres://acequia@db/acequia_analytics"
max_connections = 4   # default
flush_secs = 60       # how often buffered reports are written (default)
```

What nodes report lands in a store of its own, so its retention and load
never touch the directory. Every replica must point at the same store. On
Postgres the hourly tables are partitioned per UTC day and the daily ones
per 32 days (see [postgres.md](postgres.md)); retention drops whole
partitions. Nothing is collected until an owner turns DNS analytics on in
the app.

## Client service

<!-- service-keys -->
| Key | Default | Environment | Meaning |
|---|---|---|---|
| `log` | `info` | `ACEQUIA_SERVICE_LOG` | `tracing` filter directives. |
| `state_dir` | platform state directory | `ACEQUIA_SERVICE_STATE_DIR` | Device keys, identities, preferences, held netmaps and journals of every saved network. |
| `cache_dir` | platform cache directory | `ACEQUIA_SERVICE_CACHE_DIR` | Downloaded blocklists. |
| `device_name` | the host name, as a DNS label | `ACEQUIA_SERVICE_DEVICE_NAME` | Name asked for at registration when the login names none. |
| `coordinator.address` | none | `ACEQUIA_SERVICE_COORDINATOR__ADDRESS` | Default coordinator (`ip:port`) for logins with a bare code. Set with `coordinator.key` or not at all. |
| `coordinator.key` | none | `ACEQUIA_SERVICE_COORDINATOR__KEY` | Its transport key, 64 hex digits (`acequia-coordinator coordinator-key`). |
| `tunnel.name` | `acequia%d` | `ACEQUIA_SERVICE_TUNNEL__NAME` | Interface name (`%d` numbered by the kernel), 1 to 15 characters. |
| `tunnel.queues` | `1` | `ACEQUIA_SERVICE_TUNNEL__QUEUES` | TUN queues, 1 to 64. |
| `tunnel.mtu` | `1280` | `ACEQUIA_SERVICE_TUNNEL__MTU` | 1280 to 65535. |
| `tunnel.offload` | `true` | `ACEQUIA_SERVICE_TUNNEL__OFFLOAD` | Checksum and segmentation offloads (Linux). |
| `tunnel.qdisc` | `noqueue` | `ACEQUIA_SERVICE_TUNNEL__QDISC` | Root qdisc on Linux: `noqueue`, or `system` to keep `net.core.default_qdisc`. |
| `dns.system` | `true` | `ACEQUIA_SERVICE_DNS__SYSTEM` | Point the system resolver at the stub for mesh names (also needs the `accept-dns` preference). |
| `dns.default_route` | unset | `ACEQUIA_SERVICE_DNS__DEFAULT_ROUTE` | Send every lookup to the stub: always (`true`) or never (`false`: the network's DNS rules then only see mesh names). Unset, while the network blocks names on this device. |
| `dns.backend` | `auto` | `ACEQUIA_SERVICE_DNS__BACKEND` | `auto`, `systemd-resolved`, `network-manager`, `openresolv`, `debian-resolvconf`, `resolv-conf`, `macos` or `nrpt`. |
| `dns.blocklists_from_private` | `false` | `ACEQUIA_SERVICE_DNS__BLOCKLISTS_FROM_PRIVATE` | Download pinned blocklists from non-public addresses too. |
| `ipc.directory` | istmo's (`/run/istmo` on Linux) | `ACEQUIA_SERVICE_IPC__DIRECTORY` | Directory of the IPC socket (Unix). The command line then needs `--socket-dir`. |
| `peers.outbound_budget` | `20000` (desktop and servers) | `ACEQUIA_SERVICE_PEERS__OUTBOUND_BUDGET` | Peers accepted in the netmap ahead of time; beyond it peers are looked up on demand. |
| `dataplane.port` | `0` (any free port) | `ACEQUIA_SERVICE_DATAPLANE__PORT` | UDP port of the encrypted data plane. Fix it to open it in a firewall. |
| `dataplane.public_endpoint` | none | `ACEQUIA_SERVICE_DATAPLANE__PUBLIC_ENDPOINT` | Public address (`ip:port`) of that port when the host does not have it: published by a container engine or forwarded by a router. Needs `dataplane.port`. |
| `dataplane.compact_buffers` | `false` | `ACEQUIA_SERVICE_DATAPLANE__COMPACT_BUFFERS` | Small receive buffers (about 0.1 MiB, no UDP GRO) for small hosts. |
| `dataplane.decrypt_threads` | one per core, up to 4 | `ACEQUIA_SERVICE_DATAPLANE__DECRYPT_THREADS` | 1 to 64. |
| `dataplane.keepalive_secs` | `10` | `ACEQUIA_SERVICE_DATAPLANE__KEEPALIVE_SECS` | Keepalive of idle sessions (1 to 600); a peer silent for three is dropped. A path that carries traffic counts as dead after 3 s without an answer, whatever this says. |
| `exit.enabled` | `false` | `ACEQUIA_SERVICE_EXIT__ENABLED` | Serve as an exit node: IP forwarding and source NAT for the coordinator's exit users. Refused on Windows. |
| `exit.allowed_private` | none | `ACEQUIA_SERVICE_EXIT__ALLOWED_PRIVATE` | Non-public prefixes exit users may reach through this node (its LAN). |
| `exit.max_flows_per_user` | `4096` | `ACEQUIA_SERVICE_EXIT__MAX_FLOWS_PER_USER` | Connections per exit user, 1 to 1 000 000. |
| `exit.dns_upstreams` | this host's resolvers | `ACEQUIA_SERVICE_EXIT__DNS_UPSTREAMS` | Resolvers (`ip:port`) for exit users' DNS. |
| `exit.kill_switch` | `false` | `ACEQUIA_SERVICE_EXIT__KILL_SWITCH` | Block internet traffic while the exit node in use is gone (instead of sending it directly). The private addresses of the network the computer is connected to stay reachable, unless its user ran `acequia exit local-network false`. |
| `exit.loosen_rp_filter` | `false` | `ACEQUIA_SERVICE_EXIT__LOOSEN_RP_FILTER` | Linux: switch strict reverse path filtering to loose while an exit node is in use, and restore it afterwards. |
| `update.check` | `true` | `ACEQUIA_SERVICE_UPDATE__CHECK` | Read the release manifest about once a day and tell about newer versions ([upgrade.md](upgrade.md#devices-finding-and-installing-new-versions)). |
| `update.manifest_url` | the project's `latest.json` on GitHub | `ACEQUIA_SERVICE_UPDATE__MANIFEST_URL` | Address of the manifest; its signature is at the same address plus `.sig`. The keys it is checked against are part of the build. |
| `update.automatic` | `false` | `ACEQUIA_SERVICE_UPDATE__AUTOMATIC` | Install new versions with the system's package tool and restart. |
| `update.delay_hours` | `24` | `ACEQUIA_SERVICE_UPDATE__DELAY_HOURS` | Hours between seeing a version and installing it by itself, 0 to 720; at once when a rule requires it. |
| `update.from_private` | `false` | `ACEQUIA_SERVICE_UPDATE__FROM_PRIVATE` | Download the manifest and packages from non-public addresses and over plain `http://` too. |
<!-- /service-keys -->

A complete example lives in the module documentation of
`crates/acequia-service/src/config.rs`. Preferences that are not
configuration (operator, accepting DNS, the exit node in use, saved
networks) are changed with `acequia set …`, `acequia exit …` and
`acequia network …` and live in the state directory.
