# Decision log

Append only; never rewrite past entries. Newest at the bottom.

Every settled decision of the project, and the paths that were rejected, split
by topic. AGENTS.md carries only a summary; this is the source. Read the
[rejected paths](rejected.md) before proposing a design, and the file of the
topic you are about to change.

## Files

| File | Covers | Entries |
|---|---|---|
| [foundations.md](foundations.md) | Product shape, components, addressing, identities and what comes from istmo. | 17 |
| [policy.md](policy.md) | Cedar, the rules model, the compiler, explain and impact. | 8 |
| [control-protocol.md](control-protocol.md) | Codec, transport, node sessions, netmap delivery, peers on demand and the frozen 1.0 formats. | 10 |
| [coordinator.md](coordinator.md) | Storage, revisions, keys, replicas, metrics, backups, key rotation and Postgres. | 21 |
| [admin-api.md](admin-api.md) | Admin API, approvals, notices, hardening, API tokens and webhooks. | 20 |
| [enrollment.md](enrollment.md) | Invite codes and links, device approval, open enrollment, identity providers and re-authentication. | 12 |
| [data-plane.md](data-plane.md) | zudp, tunnel devices, packet engine, inbound filter, connection tracking, relay and dialing. | 30 |
| [exit-nodes.md](exit-nodes.md) | Forwarding, routing, the kill switch and socket bypass. | 8 |
| [dns.md](dns.md) | Stub resolver, system DNS, blocklists and the local history of blocked names. | 18 |
| [client-service.md](client-service.md) | Service IPC, state, lifecycle, saved networks, the connection lock and diagnostics. | 17 |
| [mobile.md](mobile.md) | The shared tunnel core on phones, its memory budget, processes and builds. | 12 |
| [app.md](app.md) | Freya interface, screens, languages, accessibility and live data. | 31 |
| [analytics.md](analytics.md) | What organizations may collect, and how it is reported, stored and read. | 9 |
| [releases.md](releases.md) | Bundles, installers, the glibc floor, CI, SBOMs and operator documentation. | 12 |
| [rejected.md](rejected.md) | Approaches that were tried or considered and must not be proposed again. | 10 |

## How to append

1. Pick the file of the topic; a decision that spans two goes where the code
   that enforces it lives.
2. Add the entry at the bottom of that file, as one line:
   `- **YYYY-MM-DD — Title.** What was decided, why, what was measured, what is
   not done.` Put an anchor line before it (`<a id="MM-DD-short-slug"></a>`,
   blank line, entry) so other documents can link to it.
3. Add its row at the bottom of the matching index table below.
4. Never edit, move or delete an existing entry. When a decision changes, the
   new entry says which one it supersedes, by title. A dead end goes to
   [rejected.md](rejected.md).
5. Record only what happened: numbers that were measured, tests that ran, and
   what was not verified.

Until 2026-12-22 the log was a single list in AGENTS.md. Its entries were moved
here unchanged and keep their order within each file. Entries that say "the log
below" or name AGENTS.md mean this log.

## Index

In each table, oldest first.

### Foundations

| Date | Decision |
|---|---|
| 2026-12-13 | [Built on istmo everywhere](foundations.md#12-13-built-on-istmo-everywhere) |
| 2026-12-13 | [Binaries: coordinator, client service, client app](foundations.md#12-13-binaries) |
| 2026-12-13 | [Database: SQLite and Postgres](foundations.md#12-13-database) |
| 2026-12-13 | [Groups are policy subjects, not subnets](foundations.md#12-13-groups-are-policy-subjects-not-subnets) |
| 2026-12-13 | [Invite codes instead of anonymous users](foundations.md#12-13-invite-codes-instead-of-anonymous-users) |
| 2026-12-13 | [Identity providers are optional and pluggable](foundations.md#12-13-identity-providers-are-optional-and-pluggable) |
| 2026-12-13 | [Administration happens in the client app](foundations.md#12-13-administration-happens-in-the-client-app) |
| 2026-12-13 | [DNS is an acequia library](foundations.md#12-13-dns-is-an-acequia-library) |
| 2026-12-13 | ["Tunnel" means a private mesh (Tailscale model), not public service exposure](foundations.md#12-13-tunnel-means-a-private-mesh) |
| 2026-12-13 | [Multiple coordinators of one organization form one control plane](foundations.md#12-13-multiple-coordinators-of-one-organization-form) |
| 2026-12-13 | [Target scale: millions of devices](foundations.md#12-13-target-scale) |
| 2026-12-13 | [Federation between organizations is a goal, designed in from the start](foundations.md#12-13-federation-between-organizations-is-a-goal) |
| 2026-12-13 | [Overlay addresses are derived, never stored](foundations.md#12-13-overlay-addresses-are-derived-never-stored) |
| 2026-12-13 | [Palette approved](foundations.md#12-13-palette-approved) |
| 2026-12-13 | [UI/UX approved](foundations.md#12-13-ui-ux-approved) |
| 2026-12-14 | [Identity encodings](foundations.md#12-14-identity-encodings) |
| 2026-12-14 | [Desktop services use istmo's existing pieces](foundations.md#12-14-desktop-services-use-istmos-existing-pieces) |

### Access policy

| Date | Decision |
|---|---|
| 2026-12-14 | [Policy language: Cedar (`cedar-policy`), in its own crate](policy.md#12-14-policy-language) |
| 2026-12-14 | [Policy compilation is indexed by scope](policy.md#12-14-policy-compilation-is-indexed-by-scope) |
| 2026-12-15 | [The policy compiler splits views by direction and decides single pairs](policy.md#12-15-the-policy-compiler-splits-views-by) |
| 2026-12-15 | [The access-rule editor design is the implementation contract](policy.md#12-15-the-access-rule-editor-design-is) |
| 2026-12-15 | [Rules encode as canonical Cedar and are recognised back by re-emission](policy.md#12-15-rules-encode-as-canonical-cedar-and) |
| 2026-12-15 | [Owner, schedules, posture and exits are compiled outside Cedar](policy.md#12-15-owner-schedules-posture-and-exits-are) |
| 2026-12-15 | [Explain and impact semantics](policy.md#12-15-explain-and-impact-semantics) |
| 2026-12-15 | [Group-rule exactness ignores empty exceptions; organization slots leave with their last entity](policy.md#12-15-group-rule-exactness-ignores-empty-exceptions) |

### Control protocol

| Date | Decision |
|---|---|
| 2026-12-14 | [Control protocol codec: postcard behind a version header](control-protocol.md#12-14-control-protocol-codec) |
| 2026-12-14 | [Control transport: zudp 0.4 from crates.io, the device key is the Noise static key](control-protocol.md#12-14-control-transport) |
| 2026-12-14 | [The node's control session is its own crate, `acequia-session`](control-protocol.md#12-14-the-nodes-control-session-is-its) |
| 2026-12-14 | [Measured cost per peer; the outbound budget is bounded by the snapshot frame first, memory second](control-protocol.md#12-14-measured-cost-per-peer) |
| 2026-12-15 | [Peers on demand: direction approved; iOS gives netmap-derived state 10 MB](control-protocol.md#12-15-peers-on-demand) |
| 2026-12-14 | [Netmap updates larger than one chunk travel as acknowledged chunk transfers](control-protocol.md#12-14-netmap-updates-larger-than-one-chunk) |
| 2026-12-15 | [Peers on demand implemented in the control plane](control-protocol.md#12-15-peers-on-demand-implemented-in-the) |
| 2026-12-15 | [Ids of the home organization travel without their `OrgId`; netmaps verify in batches and move consumers incrementally](control-protocol.md#12-15-ids-of-the-home-organization-travel) |
| 2026-12-15 | [zudp 0.5 from its repository carries the control protocol](control-protocol.md#12-15-zudp-0-5-from-its-repository) |
| 2026-12-21 | [The 1.0 wire and state baseline (P-1, S-6 of docs/production-readiness.md)](control-protocol.md#12-21-the-1-0-wire-and-state) |

### Coordinator

| Date | Decision |
|---|---|
| 2026-12-14 | [Coordinator storage: one SQL dialect through sqlx `Any`](coordinator.md#12-14-coordinator-storage) |
| 2026-12-14 | [Netmap versions are a per-organization directory revision](coordinator.md#12-14-netmap-versions-are-a-per-organization) |
| 2026-12-14 | [Organization key in its own file](coordinator.md#12-14-organization-key-in-its-own-file) |
| 2026-12-14 | [Coordinator configuration and paths](coordinator.md#12-14-coordinator-configuration-and-paths) |
| 2026-12-14 | [Replicas apply a change log; compilers update in place](coordinator.md#12-14-replicas-apply-a-change-log) |
| 2026-12-14 | [Coordinator transport key in its own file](coordinator.md#12-14-coordinator-transport-key-in-its-own) |
| 2026-12-14 | [Replicas notice directory changes by polling the revision](coordinator.md#12-14-replicas-notice-directory-changes-by-polling) |
| 2026-12-14 | [Endpoints and session messages go through a per-replica router; cross-replica delivery is not built](coordinator.md#12-14-endpoints-and-session-messages-go-through) |
| 2026-12-14 | [`serve` runs under istmo's `ServiceHost`](coordinator.md#12-14-serve-runs-under-istmos-servicehost) |
| 2026-12-14 | [A revision only wakes the sessions whose netmap may have changed](coordinator.md#12-14-a-revision-only-wakes-the-sessions) |
| 2026-12-14 | [Replicas link over zudp and route session messages to each other](coordinator.md#12-14-replicas-link-over-zudp-and-route) |
| 2026-12-15 | [Schedules, posture and exit nodes are part of the revision](coordinator.md#12-15-schedules-posture-and-exit-nodes-are) |
| 2026-12-15 | [Replica session claims carry their attach time](coordinator.md#12-15-replica-session-claims-carry-their-attach) |
| 2026-12-21 | [Operations metrics (C-1) and backups (C-2)](coordinator.md#12-21-operations-metrics) |
| 2026-12-21 | [Nodes fail over between replicas (C-5, the node part); a load and soak harness on Postgres (C-4)](coordinator.md#12-21-nodes-fail-over-between-replicas) |
| 2026-12-22 | [A stopped server lets go of its socket; the soak's slow storm was zudp's per-address handshake budget; nodes keep their coordinator list](coordinator.md#12-22-a-stopped-server-lets-go-of) |
| 2026-12-22 | [Key rotation (C-10), the Windows coordinator behind a preview opt-in (C-11), Postgres operations (C-8) and honest platform labels (P-3)](coordinator.md#12-22-key-rotation) |
| 2026-12-22 | [A replica registering an address removes whoever was registered there](coordinator.md#12-22-a-replica-supersedes-its-previous-run) |
| 2026-12-13 | [The coordinator service runs with the least identity each OS allows](rejected.md#12-13-the-coordinator-service-runs-with-the) (logged under rejected paths, settled) |
| 2026-12-22 | [Devices replace their keys by themselves; both keys are proved and no traffic is lost](coordinator.md#12-22-devices-replace-their-keys) |
| 2026-12-22 | [The command line gets `doctor`, bulk revocation, exports and retention of its records](coordinator.md#12-22-operator-tools) |
| 2026-12-22 | [Replicas count limits together, and order sessions without trusting their clocks](coordinator.md#12-22-replicas-count-limits-together) |

### Administration and integrations

| Date | Decision |
|---|---|
| 2026-12-15 | [The admin API travels over the control session; wire types mirror the rules model in `acequia-core`](admin-api.md#12-15-the-admin-api-travels-over-the) |
| 2026-12-15 | [Every applied change is one policy version; staleness is per subject](admin-api.md#12-15-every-applied-change-is-one-policy) |
| 2026-12-15 | [Notices are pushed, not stored](admin-api.md#12-15-notices-are-pushed-not-stored) |
| 2026-12-15 | [`acequia-session` exposes the admin API without new `Event`s](admin-api.md#12-15-acequia-session-exposes-the-admin-api) |
| 2026-12-15 | [Security review of the admin surface](admin-api.md#12-15-security-review-of-the-admin-surface) |
| 2026-12-15 | [Admin API latency at 10k devices](admin-api.md#12-15-admin-api-latency-at-10k-devices) |
| 2026-12-15 | [Coordinator hardening: admin authority, request lifecycle, secrets, session budgets](admin-api.md#12-15-coordinator-hardening) |
| 2026-12-15 | [The app and the CLI decide requests at the revision reviewed](admin-api.md#12-15-the-app-and-the-cli-decide) |
| 2026-12-15 | [Directory reach decided in the write, deletions of what rules name refused, roamed handshakes on the budget, keys moving between devices, one public-address test](admin-api.md#12-15-directory-reach-decided-in-the-write) |
| 2026-12-15 | [People admins add nobody to owner-only groups](admin-api.md#12-15-people-admins-add-nobody-to-owner) |
| 2026-12-16 | [API tokens and the HTTP admin API (`/api/v1`), part 1 of design/integrations.md; webhooks and SCIM follow](admin-api.md#12-16-api-tokens-and-the-http-admin) |
| 2026-12-16 | [Webhooks, part 2 of design/integrations.md: an outbox written with each change, leased workers on every replica, Standard Webhooks signatures; payloads are identifiers only unless a webhook asks for full details](admin-api.md#12-16-webhooks-part-2-of-design-integrations) |
| 2026-12-16 | [The API reads one configured forwarding header](rejected.md#12-16-the-api-reads-one-configured-forwarding) (logged under rejected paths, settled) |
| 2026-12-22 | [The coordinator's command line is not held to the admin API's reach, on purpose](admin-api.md#12-22-the-command-line-is-the-organization) |
| 2026-12-22 | [Erasing a person removes the account and leaves a pseudonym in the records](admin-api.md#12-22-erasing-a-person) |
| 2026-12-22 | [Suspending people: the account keeps everything and none of it gives access](admin-api.md#12-22-suspending-people) |
| 2026-12-22 | [SCIM 2.0 server at `/scim/v2`, part 3 of design/integrations.md](admin-api.md#12-22-scim-server) |
| 2026-12-22 | [What the directory decides about a person, administrators do not undo; the operator can](admin-api.md#12-22-what-the-directory-decides) |
| 2026-12-23 | [Members ask for a device or a blocked name; an ask changes no access](admin-api.md#12-23-members-ask) |
| 2026-12-23 | [Owners run the directory over the control session; its credentials only travel there](admin-api.md#12-23-the-directory-over-the-session) |
| 2026-12-23 | [DNS rules in the admin API; only network admins give a temporary permission](admin-api.md#12-23-dns-rules-in-the-admin-api) |

### Joining and sign-in

| Date | Decision |
|---|---|
| 2026-12-14 | [Invite codes: selector plus secret, verifier stored](enrollment.md#12-14-invite-codes) |
| 2026-12-15 | [Invite links implement design/invites.md; the pins are the security, the name and domain are claims](enrollment.md#12-15-invite-links-implement-design-invites-md) |
| 2026-12-15 | [Invitations name groups and may require approval of the devices they register](enrollment.md#12-15-invitations-name-groups-and-may-require) |
| 2026-12-16 | [Any local user joins a device nobody holds and becomes its operator; https invite links live at `/invite` on the coordinator's web host](enrollment.md#12-16-any-local-user-joins-a-device) |
| 2026-12-16 | [Provider sign-in: the coordinator is the confidential OIDC client and hands the browser back to the app with a one-time code bound to the device key and the app's PKCE verifier](enrollment.md#12-16-provider-sign-in) |
| 2026-12-16 | [Open enrollment and its limits](enrollment.md#12-16-open-enrollment-and-its-limits) |
| 2026-12-16 | [Security review of open enrollment and provider sign-in](enrollment.md#12-16-security-review-of-open-enrollment-and) |
| 2026-12-16 | [Joins without an invite follow the registration rule; links only at `/invite`](enrollment.md#12-16-joins-without-an-invite-follow-the) |
| 2026-12-16 | [Plain OAuth 2.0 providers (no ID token) next to OIDC issuers; identities key on the provider's stable account id](enrollment.md#12-16-plain-oauth-2-0-providers) |
| 2026-12-22 | [Invite links are to be signed by the organization](enrollment.md#12-22-invite-links-are-signed) |
| 2026-12-22 | [Invite and open links carry the organization's signature](enrollment.md#12-22-links-carry-a-signature) |
| 2026-12-22 | [Organizations may ask people to prove their devices again; expired devices keep their place](enrollment.md#12-22-people-prove-their-devices-again) |

### Data plane

| Date | Decision |
|---|---|
| 2026-12-13 | [zudp is the data plane](data-plane.md#12-13-zudp-is-the-data-plane) |
| 2026-12-13 | [zudp beats userspace WireGuard](data-plane.md#12-13-zudp-beats-userspace-wireguard) |
| 2026-12-15 | [Client service netlink: `rtnetlink` 0.24](data-plane.md#12-15-client-service-netlink) |
| 2026-12-15 | [IPv4 aliases travel as IPv4 and are translated by the receiver; no SIIT](data-plane.md#12-15-ipv4-aliases-travel-as-ipv4-and) |
| 2026-12-15 | [TUN offloads: virtio-net headers, TSO/USO on read, user-space GRO on write](data-plane.md#12-15-tun-offloads) |
| 2026-12-15 | [Inbound filter indexed per peer, conntrack keyed by peer identity](data-plane.md#12-15-inbound-filter-indexed-per-peer-conntrack) |
| 2026-12-15 | [The data plane plugs in behind `PacketIo`](data-plane.md#12-15-the-data-plane-plugs-in-behind) |
| 2026-12-15 | [TUN, netlink and system DNS are istmo gap candidates](data-plane.md#12-15-tun-netlink-and-system-dns-are) |
| 2026-12-15 | [The client service uses istmo-vpn's desktop primitives](data-plane.md#12-15-the-client-service-uses-istmo-vpns) |
| 2026-12-15 | [TUN queues wait through istmo's `TokioTunQueue`; Linux tunnels get `noqueue`](data-plane.md#12-15-tun-queues-wait-through-istmos-tokiotunqueue) |
| 2026-12-15 | [The coordinator relays data-plane sessions on a socket of its own](data-plane.md#12-15-the-coordinator-relays-data-plane-sessions) |
| 2026-12-15 | [The zudp data plane in the client service](data-plane.md#12-15-the-zudp-data-plane-in-the) |
| 2026-12-15 | [End to end over the zudp data plane, and its numbers](data-plane.md#12-15-end-to-end-over-the-zudp) |
| 2026-12-15 | [Security review of the data plane](data-plane.md#12-15-security-review-of-the-data-plane) |
| 2026-12-15 | [Data-plane endpoints come from istmo's interface snapshot](data-plane.md#12-15-data-plane-endpoints-come-from-istmos) |
| 2026-12-15 | [Direct dials are staggered](data-plane.md#12-15-direct-dials-are-staggered) |
| 2026-12-15 | [One data-plane key, one device](data-plane.md#12-15-one-data-plane-key-one-device) |
| 2026-12-15 | [The peer gate is bounded in bytes](data-plane.md#12-15-the-peer-gate-is-bounded-in) |
| 2026-12-15 | [Connection tracking keeps exit flows apart](data-plane.md#12-15-connection-tracking-keeps-exit-flows-apart) |
| 2026-12-15 | [Engine hot path](data-plane.md#12-15-engine-hot-path) |
| 2026-12-15 | [zudp 65ed39b and istmo 6a71e41; the staggered dial stays](data-plane.md#12-15-zudp-65ed39b-and-istmo-6a71e41) |
| 2026-12-22 | [Relayed sessions look for a direct path at the peer's own addresses](data-plane.md#12-22-relayed-sessions-look-for-a-direct-path) |
| 2026-12-22 | [The relay's budgets are the coordinator's configuration](data-plane.md#12-22-the-relays-budgets-are-configuration) |
| 2026-12-22 | [Devices on different replicas relay to each other](data-plane.md#12-22-devices-on-different-replicas-relay) |
| 2026-12-23 | [The relay joins a dial after 250 ms, and a dead path is noticed in seconds](data-plane.md#12-23-the-relay-joins-a-dial-after-250-ms) |
| 2026-12-23 | [A full link queues on the device, one queue per connection](data-plane.md#12-23-a-full-link-queues-on-the-device) |
| 2026-12-24 | [An introduction goes one way; the peer that connected in still asks for its own](data-plane.md#12-24-an-introduction-goes-one-way) |
| 2026-12-24 | [A node can be told its public address](data-plane.md#12-24-a-node-can-be-told-its-public-address) |
| 2026-12-24 | [The data plane is on IPv4 and IPv6 at once](data-plane.md#12-24-the-data-plane-is-on-both-families) |
| 2026-12-25 | [A packet ahead of its rule waits for it](data-plane.md#12-25-a-packet-ahead-of-its-rule-waits) |

### Exit nodes

| Date | Decision |
|---|---|
| 2026-12-15 | [Exit nodes forward through istmo's `desktop::Forwarding`; the kernel does the NAT](exit-nodes.md#12-15-exit-nodes-forward-through-istmos-desktop) |
| 2026-12-15 | [Exit traffic in the client service](exit-nodes.md#12-15-exit-traffic-in-the-client-service) |
| 2026-12-15 | [The coordinator gives exit nodes their users and waits before calling them down](exit-nodes.md#12-15-the-coordinator-gives-exit-nodes-their) |
| 2026-12-15 | [Exit nodes end to end, and their numbers](exit-nodes.md#12-15-exit-nodes-end-to-end-and) |
| 2026-12-15 | [Security review of exit forwarding](exit-nodes.md#12-15-security-review-of-exit-forwarding) |
| 2026-12-15 | [Exit-node clients keep their own sockets out of the tunnel by socket, never by destination](exit-nodes.md#12-15-exit-node-clients-keep-their-own) |
| 2026-12-15 | [`[exit] loosen_rp_filter` (default false) maps to istmo's `SocketBypassConfig::loosen_rp_filter`](exit-nodes.md#12-15-exit-loosen-rp-filter) |
| 2026-12-23 | [With an exit node, the local network takes no public traffic out of the tunnel](exit-nodes.md#12-23-the-local-network-takes-no-public-traffic) |

### DNS and blocklists

| Date | Decision |
|---|---|
| 2026-12-14 | [DNS stub: alias table, mesh zones and crate choices](dns.md#12-14-dns-stub) |
| 2026-12-14 | [Blocklist distribution and cadence](dns.md#12-14-blocklist-distribution-and-cadence) |
| 2026-12-14 | [The coordinator owns blocklist sources](dns.md#12-14-the-coordinator-owns-blocklist-sources) |
| 2026-12-15 | [System DNS on Linux: systemd-resolved over D-Bus; other backends refuse explicitly](dns.md#12-15-system-dns-on-linux) |
| 2026-12-15 | [The DNS stub's memory is bounded in bytes, not entries](dns.md#12-15-the-dns-stubs-memory-is-bounded) |
| 2026-12-15 | [Node blocklist downloads go to public addresses only; logs name hosts only](dns.md#12-15-node-blocklist-downloads-go-to-public) |
| 2026-12-15 | [One download guard for nodes and coordinators](dns.md#12-15-one-download-guard-for-nodes-and) |
| 2026-12-22 | [The DNS tab shows what the blocklists blocked, kept on the device only](dns.md#12-22-the-dns-tab-shows-what-the) |
| 2026-12-23 | [Block lists are things of the organization, edited by network administrators; the coordinator keeps a copy](dns.md#12-23-block-lists-are-things-of-the) |
| 2026-12-23 | [DNS blocks are rules; supersedes per-group lists and DNS profiles](dns.md#12-23-dns-blocks-are-rules) |
| 2026-12-24 | [A desktop sends every name to the stub while the network blocks names on it](dns.md#12-24-every-name-goes-to-the-stub) |
| 2026-12-24 | [A rule tells people of the names it blocks only when an administrator says so](dns.md#12-24-a-rule-tells-only-when-asked) |
| 2026-12-24 | [Cached lists outlive a restart, and the first filter does not wait for downloads](dns.md#12-24-cached-lists-outlive-a-restart) |
| 2026-12-24 | [Clients keep an answer that passed for a minute at most](dns.md#12-24-passed-answers-are-kept-a-minute) |
| 2026-12-24 | [A new filter empties the system's DNS cache, and notices count sites](dns.md#12-24-the-systems-cache-is-emptied-and-notices-count-sites) |
| 2026-12-24 | [The organization's totals are always shown, and `k` goes down to 1](analytics.md#12-24-totals-are-always-shown) |
| 2026-12-25 | [Owners may keep the DNS filter on](dns.md#12-25-owners-may-keep-the-filter-on) |
| 2026-12-26 | [On Linux, a device answers to its name alone](dns.md#12-26-short-names) |
| 2026-12-31 | [A device answers to its name alone on every system](dns.md#12-31-short-names-everywhere) |

### Client service and command line

| Date | Decision |
|---|---|
| 2026-12-14 | [Daemon IPC is open to every local user, authorized per request (Tailscale model)](client-service.md#12-14-daemon-ipc-is-open-to-every) |
| 2026-12-15 | [Service IPC: `acequia-ipc` over istmo `SystemEndpoint`, reads for everyone, changes for administrators and the operator](client-service.md#12-15-service-ipc) |
| 2026-12-15 | [The CLI is its own crate and binary, `acequia-cli`](client-service.md#12-15-the-cli-is-its-own-crate) |
| 2026-12-15 | [Client service configuration, state and lifecycle](client-service.md#12-15-client-service-configuration-state-and-lifecycle) |
| 2026-12-15 | [The client service consumes peers on demand](client-service.md#12-15-the-client-service-consumes-peers-on) |
| 2026-12-15 | [The service relays the admin API, notices and posture to the device's owner over IPC; the app and the CLI administer through it](client-service.md#12-15-the-service-relays-the-admin-api) |
| 2026-12-15 | [Node hardening](client-service.md#12-15-node-hardening) |
| 2026-12-16 | [Several saved networks with fast switching (design/networks.md)](client-service.md#12-16-several-saved-networks-with-fast-switching) |
| 2026-12-16 | [The command line is a feature of the root package](client-service.md#12-16-the-command-line-is-a-feature) |
| 2026-12-21 | ["Conexión bloqueada": an organization keeps its members' connection on; the tunnel is what is enforced, the app and phones follow as far as the OS allows](client-service.md#12-21-conexin-bloqueada) |
| 2026-12-21 | [A locked connection keeps the desktop app running: istmo autostart's keep-alive supervises it, a supervised launch takes over from a running instance](client-service.md#12-21-a-locked-connection-keeps-the-desktop) |
| 2026-12-21 | [A diagnostics report a person can send (G-3 of docs/production-readiness.md)](client-service.md#12-21-a-diagnostics-report-a-person-can) |
| 2026-12-22 | [Phones keep an open link's coordinators, the app's own log in the diagnostics report, installer preview notices, owner-only key files on Windows](client-service.md#12-22-phones-keep-an-open-links-coordinators) |
| 2026-12-23 | [Signing in again never lifts the kill switch by itself](client-service.md#12-23-signing-in-again-with-a-blocked-exit-node) |
| 2026-12-25 | [The computer's protection comes from istmo, and the device shows it to its person](client-service.md#12-25-device-requirements-on-every-computer) |
| 2026-12-26 | [Quitting the app stops the client service (Linux)](client-service.md#12-26-quit-stops-the-service) |
| 2026-12-27 | [Sixteen service connections per local user, and opening the app starts a service that failed or is still stopping](client-service.md#12-27-sixteen-connections) |

### Android and iOS

| Date | Decision |
|---|---|
| 2026-12-15 | [The tunnel core is its own crate, `acequia-tunnel`, shared by the desktop service and the mobile tunnel](mobile.md#12-15-the-tunnel-core-is-its-own) |
| 2026-12-15 | [A phone at the mobile budget holds 8.7 MB](mobile.md#12-15-a-phone-at-the-mobile-budget) |
| 2026-12-15 | [Building the app for Android and iOS](mobile.md#12-15-building-the-app-for-android-and) |
| 2026-12-15 | [Android protects the mobile tunnel's sockets](mobile.md#12-15-android-protects-the-mobile-tunnels-sockets) |
| 2026-12-15 | [Freya's rfd comes from crates.io again](mobile.md#12-15-freyas-rfd-comes-from-crates-io) |
| 2026-12-21 | [The phone tunnel runs as a foreground service with its ongoing notification; the app asks for background running once and keeps its own settings (design/android-background.md, docs/app-audit.md P0-1, P1-8, P1-9, P1-13)](mobile.md#12-21-the-phone-tunnel-runs-as-a) |
| 2026-12-21 | [Phones download blocklists, report posture and use exit nodes (docs/app-audit.md P1-3, P1-4, P1-5)](mobile.md#12-21-phones-download-blocklists-report-posture-and) |
| 2026-12-21 | [The Android tunnel runs in a `:tunnel` process of its own; the app reaches it only through istmo-vpn's binder link](mobile.md#12-21-the-android-tunnel-runs-in-a) |
| 2026-12-21 | [Phone round trips: the debug APK's Rust is optimized, the phone tunnel runs on one runtime worker; the rest is the phone's kernel](mobile.md#12-21-phone-round-trips) |
| 2026-12-22 | [Android backs nothing of the app up, and a new phone starts clean](mobile.md#12-22-android-backs-nothing-up) |
| 2026-12-23 | [The release APK has a build profile of its own](mobile.md#12-23-the-release-apk-has-a-profile) |
| 2026-12-24 | [On Android the tunnel's process tells of blocked names](mobile.md#12-24-the-tunnel-tells-of-blocked-names) |

### App interface

| Date | Decision |
|---|---|
| 2026-12-15 | [Client app interface: Freya 0.5, one component tree, `Backend` trait](app.md#12-15-client-app-interface) |
| 2026-12-15 | [The app follows the revised Penpot file: no decorative glyphs, pickers, invite links and QR](app.md#12-15-the-app-follows-the-revised-penpot) |
| 2026-12-15 | [The app's clipboard is istmo's; invite links are sensitive copies cleared after two minutes; J02 and the service default to the name the OS shows](app.md#12-15-the-apps-clipboard-is-istmos) |
| 2026-12-16 | [The app follows page 09: the root header is `NetworkSwitcher` plus Avatar](app.md#12-16-the-app-follows-page-09) |
| 2026-12-21 | [Backend work never runs on the UI thread; results come back through `backend::offload`; tasks that outlive their screen belong to the root](app.md#12-21-backend-work-never-runs-on-the) |
| 2026-12-21 | [Screens show what the service and the coordinator report, or nothing; peers carry owner, groups, path and round trip; `Request::Ping` is a real echo through the tunnel; members read their own account](app.md#12-21-screens-show-what-the-service-and) |
| 2026-12-21 | [The app administers API tokens and webhooks (design/integrations.md page 10, boards G, K, W, MI, DI); SCIM is left out until the coordinator has it](app.md#12-21-the-app-administers-api-tokens-and) |
| 2026-12-21 | [The app is checked against a real lab, not only the mock; phone subscriptions union their topics; admin screens lose their mock leftovers (docs/app-audit.md "Pass 2")](app.md#12-21-the-app-is-checked-against-a) |
| 2026-12-21 | [The app shows what it asked for at once and keeps the device's screens live; service events are forwarded before anything they imply is read; twelve service connections per local user](app.md#12-21-the-app-shows-what-it-asked) |
| 2026-12-21 | [Phone insets come from the OS in dp and follow it live; the focused field stays above the keyboard; sheets drag like Material sheets](app.md#12-21-phone-insets-come-from-the-os) |
| 2026-12-21 | [The app speaks English and Spanish: Fluent catalogs in `acequia-i18n`, keys checked by tests, the language from istmo's system info with an override in Ajustes](app.md#12-21-the-app-speaks-english-and-spanish) |
| 2026-12-21 | [Accessibility of the app: names, states and live regions on every control, the keyboard alone, AA contrast, the system's text size and 48 dp targets; TalkBack through AccessKit's Android adapter. Closes G-5 of docs/production-readiness.md except what needs a device or a screen reader to verify](app.md#12-21-accessibility-of-the-app) |
| 2026-12-22 | [A screen that cannot load shows a full-screen state, decided from the status before the error](app.md#12-22-a-screen-that-cannot-load-shows) |
| 2026-12-22 | [Text from Android's on-screen keyboard reaches fields; screens appear whole on their first paint](app.md#12-22-text-from-androids-on-screen-keyboard) |
| 2026-12-22 | [The end of a session says why and what to do next; supersedes M06 "Sesión expirada"](app.md#12-22-the-end-of-a-session-says-why) |
| 2026-12-22 | [What the coordinator receives is accepted before the VPN dialog](app.md#12-22-what-the-coordinator-receives-is-accepted-before-the-vpn-dialog) |
| 2026-12-22 | [Names are read by id and lists by page](app.md#12-22-names-are-read-by-id-and-lists-by-page) |
| 2026-12-23 | [Administrators read the identity providers in the app (A19); they are changed on the server](app.md#12-23-administrators-read-the-identity-providers) |
| 2026-12-23 | [The directory in the app (S01 to S12, G03), and asking (M12, M14)](app.md#12-23-the-directory-in-the-app) |
| 2026-12-23 | [Screens of the block lists (L01 to L13)](app.md#12-23-screens-of-the-block-lists) |
| 2026-12-23 | [DNS rules live in "Filtro DNS", not in "Reglas"; hours use the device's real time zone](app.md#12-23-dns-rules-in-the-app) |
| 2026-12-24 | [A new owner is guided from Admin, and nothing of it is stored but hiding it](app.md#12-24-first-steps-of-an-owner) |
| 2026-12-25 | [Rows get their minimum height from a strut, cards clip inside their border, and a snackbar is a gesture](app.md#12-25-rows-cards-and-snackbars) |
| 2026-12-25 | [The tray icon opens the window with a click, and names the network as the app does](app.md#12-25-tray-click-and-name) |
| 2026-12-25 | [The DNS filter's switch is locked in the app when the connection is](app.md#12-25-dns-switch-under-the-lock) |
| 2026-12-25 | [Links carry an activation token](app.md#12-25-links-bring-the-browser-to-the-front) |
| 2026-12-26 | [The tray icon asks for the click, and hiding the popover closes it on Wayland](app.md#12-26-popover-closes-on-wayland) |
| 2026-12-26 | [On Linux, other programs can ask the app for what its screens do, over App Actions](app.md#12-26-actions-for-other-programs) |
| 2026-12-26 | [The desktop app starts without a window, and what the interface did for the person goes on without one](app.md#12-26-silent-start) |
| 2026-12-27 | [The window opens when nothing shows the tray icon, and an invitation asked for by another program needs approval unless it says otherwise](app.md#12-27-window-without-a-tray-host) |
| 2026-12-31 | [One click on the tray icon shows the popover, whatever the focus does](app.md#12-31-tray-click-once) |

### Organization analytics

| Date | Decision |
|---|---|
| 2026-12-22 | [Organization analytics designed (docs/analytics.md)](analytics.md#12-22-organization-analytics-designed) |
| 2026-12-22 | [Organization analytics, phase 1 (DNS), per docs/analytics.md](analytics.md#12-22-organization-analytics-phase-1) |
| 2026-12-22 | [Organization analytics, connectivity, traffic and policy (docs/analytics.md phase 2)](analytics.md#12-22-organization-analytics-connectivity-traffic-and-policy) |
| 2026-12-22 | [Organization analytics, everything else (docs/analytics.md phase 3): exit nodes, posture, enrollment and identity, inventory and stability, administration and integrations, lock coverage, the relay per replica and per device, Parquet exports, and Q08 to Q12](analytics.md#12-22-organization-analytics-everything-else) |
| 2026-12-22 | [Members are told every domain collected, each with its own start](analytics.md#12-22-members-are-told-every-domain) |
| 2026-12-22 | [Erasing a person deletes their devices' rows; totals and owner buckets only expire](analytics.md#12-22-what-an-erasure-reaches) |
| 2026-12-22 | [Of two groups a few people apart, one is hidden; analytics has its own Postgres schema](analytics.md#12-22-groups-a-few-people-apart) |
| 2026-12-22 | [Suspended people count when analytics compares groups](analytics.md#12-22-suspended-people-count) |

### Releases, packaging and CI

| Date | Decision |
|---|---|
| 2026-12-13 | [Two desktop bundles from one flake](releases.md#12-13-two-desktop-bundles-from-one-flake) |
| 2026-12-15 | [Windows bundles ship the signed `wintun.dll`](releases.md#12-15-windows-bundles-ship-the-signed-wintun) |
| 2026-12-16 | [Release packaging: three products, native installers only, one install script; the coordinator initializes itself](releases.md#12-16-release-packaging) |
| 2026-12-21 | [CI runs what the release claims; fuzzing, licence notices and policy documents exist](releases.md#12-21-ci-runs-what-the-release-claims) |
| 2026-12-21 | [Operator documentation (P-6, C-7) and package install tests (S-5)](releases.md#12-21-operator-documentation) |
| 2026-12-22 | [The Linux packages are linked against glibc 2.35 and declare it](releases.md#12-22-the-linux-packages-are-linked-against) |
| 2026-12-22 | [The decision log lives in files by topic; SBOM, build provenance, release policy and community files](releases.md#12-22-the-decision-log-lives-in-files-by-topic) |
| 2026-12-22 | [The minimum Rust is 1.95, declared once and checked](releases.md#12-22-the-minimum-rust-is-1-95-declared-once) |
| 2026-12-22 | [Update notices and automatic installs](releases.md#12-22-updates) |
| 2026-12-22 | [Container images of the coordinator and the node, from Nix](releases.md#12-22-container-images) |
| 2026-12-23 | [The public update key comes from the build's environment](releases.md#12-23-update-key-from-the-environment) |
| 2026-12-23 | [A NixOS module of the client](releases.md#12-23-nixos-module) |

### Rejected paths

| Date | Decision |
|---|---|
| 2026-12-13 | [Carrying tunneled IP packets over reliable zudp streams](rejected.md#12-13-carrying-tunneled-ip-packets-over-reliable) |
| 2026-12-13 | [The coordinator service runs with the least identity each OS allows](rejected.md#12-13-the-coordinator-service-runs-with-the) |
| 2026-12-14 | [Distributing endpoints between replicas through the database](rejected.md#12-14-distributing-endpoints-between-replicas-through-the) |
| 2026-12-15 | [The relay on the coordinator's control socket](rejected.md#12-15-the-relay-on-the-coordinators-control) |
| 2026-12-15 | [Host routes for peer-reported endpoints](rejected.md#12-15-host-routes-for-peer-reported-endpoints) |
| 2026-12-16 | [Finishing provider logins without handing the browser back to the app (a page saying "return to the app" while the node polls)](rejected.md#12-16-finishing-provider-logins-without-handing-the) |
| 2026-12-16 | [The app or node as the OIDC client](rejected.md#12-16-the-app-or-node-as-the) |
| 2026-12-16 | [The API reads one configured forwarding header](rejected.md#12-16-the-api-reads-one-configured-forwarding) |
