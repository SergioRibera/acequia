# Rejected paths

Approaches that were tried or considered and must not be proposed again. Part of the [decision log](README.md): entries are never
edited; a later entry that changes one says so.

The entries on the coordinator service's least identity (2026-12-13) and on
the API's forwarding header (2026-12-16) are settled decisions that were
logged in this section; they stand, they are not rejected.

### Rejected paths (do not re-propose)

<a id="12-13-carrying-tunneled-ip-packets-over-reliable"></a>

- **2026-12-13 — Carrying tunneled IP packets over reliable zudp streams.** TCP over a reliable transport collapses under loss: measured 50–160 ms latency, 80% ping loss and no TCP session at 0.5% loss with 10 ms per hop.

<a id="12-13-the-coordinator-service-runs-with-the"></a>

- **2026-12-13 — The coordinator service runs with the least identity each OS allows.** Linux (systemd: deb/rpm/tar.gz): `DynamicUser=yes` with only `CAP_NET_ADMIN` (TUN device, addresses, routes over netlink) and `CAP_NET_BIND_SERVICE` as ambient and bounding capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `DeviceAllow=/dev/net/tun rw`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX`, `SystemCallFilter=@system-service`; state (database, keys) in `StateDirectory` `/var/lib/acequia-coordinator` (0700), configuration in `/etc/acequia-coordinator`, logs in `/var/log/acequia-coordinator`, with `XDG_*` pointing istmo's paths there. A dynamic user over a static sysusers.d account: no maintainer-script user management, nothing left behind on purge, and systemd re-owns the state directory if the UID changes; backups read `/var/lib/acequia-coordinator` as root either way. IP forwarding for exit-node use is a host sysctl the service cannot set. macOS (launchd `.pkg`): root, because creating a utun interface and using the routing socket need root unless the tunnel lives in a NetworkExtension, which a headless server daemon cannot host. Windows: `LocalSystem`, because creating the Wintun adapter needs administrator rights that virtual service accounts (`NT SERVICE\...`) and `LocalService` lack. The client's `acequia-service` stays privileged by design.

<a id="12-14-distributing-endpoints-between-replicas-through-the"></a>

- **2026-12-14 — Distributing endpoints between replicas through the database.** Neither tables nor Postgres `NOTIFY`: endpoints must never be persisted, and the `NOTIFY` queue lives in `pg_notify` pages that can be written to disk; it is also unavailable on SQLite and through sqlx `Any`.

<a id="12-15-the-relay-on-the-coordinators-control"></a>

- **2026-12-15 — The relay on the coordinator's control socket.** Nodes would reach the relay from their data-plane socket with the same device key as their control session, and zudp keeps one session per static key (`by_key`, IK replay timestamps), so the two sessions would replace each other and relayed frames could reach the control socket. The relay has a socket and port of its own.

<a id="12-15-host-routes-for-peer-reported-endpoints"></a>

- **2026-12-15 — Host routes for peer-reported endpoints.** A route per destination takes every socket's traffic to that address out of the tunnel, so whoever chooses the endpoints chooses what leaks: a peer reporting a website's address bypasses the exit node and the kill switch for it. The tunnel's own sockets are exempted per socket (`SocketBypass`); `LinkSetup::set_bypass` is only for fixed, trusted addresses, and acequia needs none.

<a id="12-16-finishing-provider-logins-without-handing-the"></a>

- **2026-12-16 — Finishing provider logins without handing the browser back to the app (a page saying "return to the app" while the node polls).** Whoever starts a login could get someone else to complete it and register the attacker's device under the victim's identity (login CSRF, the device-code phishing shape); the hand-back to the loopback listener or app scheme, with the app's PKCE verifier, is what binds the browser to the device.

<a id="12-16-the-app-or-node-as-the"></a>

- **2026-12-16 — The app or node as the OIDC client.** It would need a client secret on every device (or a public client per platform registered at every provider), give each replica nothing to verify, and put token validation where accounts are not decided.

<a id="12-16-the-api-reads-one-configured-forwarding"></a>

- **2026-12-16 — The API reads one configured forwarding header.** `[web] forwarded_header` (`x-forwarded-for`, the default, or `forwarded`) names the only header whose hops give a trusted proxy's client address; the other header is ignored. Before, `Forwarded` took precedence when present, and common proxies (nginx, Caddy, Traefik, HAProxy) append to `X-Forwarded-For` while passing a client's own `Forwarded` through, so a client could name an allowlisted address and pass token IP allowlists and the failed-authentication limit. Tested: both headers present picks only the configured one, and a passed-through `Forwarded` with the default setting is refused by an allowlist (`allowlists_follow_trusted_proxies`).
