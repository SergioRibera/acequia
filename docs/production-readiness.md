# Production readiness for 1.0 (2026-12-21)

Read-only review of what stands between today's tree (`970a885`, version
`0.1.0`) and a 1.0 people can run in production. Sources: AGENTS.md (status
and decision log, every "Known limits", "Not done", "Not measured", "Not
verified on a device" and "untested" note), docs/design.md ("Gaps in the
platform layer", open questions), docs/app-audit.md (both passes, checked
against the commits after it), docs/observability.md, docs/upstream.md, the
design contracts (policy-editor, invites, networks, integrations,
android-background), README.md, `.github/workflows/*`, `nix/`, `justfile`,
and the code where a claim needed checking.

What works today (lab of 2026-12-21): Linux PC node, Android phone (POCO)
and a Linux coordinator on one LAN; joining from an invite deep link,
direct and relayed mesh, DNS blocklists on phone and PC, the VPN in its own
Android process with its foreground notification, background running,
live UI, the desktop tray reopening, and the Integraciones screens.

AGENTS.md entries are cited as `AGENTS.md:<line>` (one entry per line).
The Status column was updated on 2026-12-22 against the decision log:
"Done" means done in code and tests; what still needs a device, a person
or an outside party stays named in the cell.

## How to read this

- **Priority.** P0: must have for 1.0. P1: should have for 1.0, or right
  after it. P2: later.
- **Effort.** S under 2 days, M up to 1 week, L up to 4 weeks, XL more.
- **Dependency.** Where the change lives: acequia, istmo, zudp, Freya,
  sismo, or external (Apple, Google, a domain, an auditor, a lawyer).
- **Scope assumption.** Priorities below assume the 1.0 platform matrix
  is **Linux desktop and server, Android, and a Linux coordinator**
  (SQLite and Postgres), with macOS and Windows shipped as a labelled
  preview and iOS after 1.0. Every platform "built but never run" moves
  to P0 the moment it is advertised as supported (README.md:12-37 does so
  today for macOS and Windows; item P-3 handles that).

---

## 1. GUI (desktop popover and tray, Android, iOS)

| # | What | Why it matters | Evidence | Effort | Dep | Pri | Status |
|---|---|---|---|---|---|---|---|
| G-1 | **English locale and string extraction.** Every UI string is Spanish (voseo) and hard-coded; there is no i18n layer at all; `tests/glyphs.rs` and UX.md enforce "ASCII and Spanish letters". CLI, logs, API and README are English, and coordinator summaries were translated to Spanish in the app itself | An open source VPN published in English cannot ship a Spanish-only app; mixed-language surfaces (CLI vs app vs webhook payloads) confuse admins | `grep -ri "i18n\|fluent\|locale" src` is empty; design/UX.md:156; `src/backend/ipc/summary.rs`; AGENTS.md:223 (summaries written by the app) | L | acequia | P0 | Done in code (AGENTS.md:229): English and Spanish catalogs; translation review open |
| G-2 | **Device verification of everything logged "Not verified on a device".** Still open after the lab: Android 14 dismissal of the `systemExempted` notification, the notification's "Desconectar" then resume, always-on and sticky restarts, back gesture with gesture navigation, battery dialog and Xiaomi autostart page, `onResume` via focus, exit node with default routes on a real `VpnService`, `DevicePolicyManager` on vendor builds, closing the app with the tunnel up | Each is a path that real users hit daily; none has a test that runs on a phone | AGENTS.md:217, 218, 221, 222, 224 ("Not verified on a device") | M | acequia | P0 | Open |
| G-3 | **Diagnostics a user can send.** Done in the code (AGENTS.md, 2026-12-21 diagnostics entry): `Request::Diagnostics` on the service and the phone tunnel (versions, platform, state, DNS, counters, peers by path, log and errors, crashes, Android process exits, redacted, names only on request), the phone tunnel's log ring filled, panic hooks in the service, the app and the tunnel, M21b "Compartir diagnóstico" and `acequia diagnostics`. Left: not tried on a device (logcat forwarding, `ApplicationExitInfo`, the share sheet), app logs (only the app's crashes) are not in the bundle, sismo's flight ring | Without it every field problem needs adb or root on the user's machine; support at 1.0 is impossible | AGENTS.md:222, 219 ("Exportar registro" hands 500 lines); docs/observability.md §6.2; no `set_hook` in `src/` or `crates/` | M | acequia (+sismo later) | P0 | Done in code (AGENTS.md:236); device checks open |
| G-4 | **Session end reasons.** Every `SessionState::Stopped` (revoked, rejected, key mismatch) still maps to M06 "Sesión expirada" | Telling a revoked user their session "expired" sends them to re-login loops and support | `src/backend/ipc.rs:312`; docs/app-audit.md P2-2 | S | acequia | P1 | Open |
| G-5 | **Accessibility pass.** Done in the code (AGENTS.md, 2026-12-21 accessibility entry): roles, names, states and live regions on every kit control, keyboard-only flows with focus traps in dialogs and sheets, AA contrast checked over the palette in both themes, the system text size (Android, GNOME, Windows) with layouts checked at 200 %, 48 dp targets on phones, the AccessKit Android adapter enabled. Left: no screen reader was ever run (Orca, TalkBack, VoiceOver, Narrator) and TalkBack is untried on a device; iOS reports no text size | Accessibility is a procurement requirement for organizations and an app-store review item | `tests/flows/a11y.rs`, `tests/screens/text_scale.rs`, `src/ui/theme/contrast.rs` | S | acequia (device checks), istmo (iOS text size) | P1 | Done in code (AGENTS.md:230); screen readers and TalkBack on a device open |
| G-6 | **macOS and Windows desktop app at run time.** Popover placement from the tray anchor, tray menus, autostart, `acequia://` protocol registration, `acequia-app.exe` vs `acequia.exe`, Freya GPU on both | Built and bundled, never started | AGENTS.md:198 ("Not installed on Windows"), 214; docs/app-audit.md §3.2 | L | acequia, istmo | P1 (P0 if advertised) | Open |
| G-7 | **Admin UI at organization scale.** Names come from a directory read capped at 2 000 per kind (short ids beyond), no paging past 200 tokens or 50 deliveries, `dns_profiles` costs one call per group | A 5 000-person organization sees ids instead of names in rules and history | AGENTS.md:160 (known limits), 220 ("paging past 200 tokens or 50 deliveries"); docs/app-audit.md P2-7 | M | acequia (+coordinator search calls) | P1 | Open |
| G-8 | **App performance budget on phones.** Cold start, app-process memory, APK size (debug APK 735 MB unstripped; release size not recorded), frame time with software rendering where there is no GPU | The tunnel's 8.7 MB is measured; the app's cost is not; Play rejects or users uninstall oversized, slow apps | AGENTS.md:177 (tunnel only), 178 (APK size) | M | acequia | P1 | Open |
| G-9 | **Tray parity with T1.** "Exit node" is a plain item, not the submenu of exit nodes; "needs attention" ignores pending approvals and failing posture | Admins rely on the tray for approvals | `src/desktop.rs:271`; docs/app-audit.md §1.1, P2-1 | S | acequia | P2 | Open |
| G-10 | **Controls hidden for lack of a backend call.** LAN access through an exit node (M13), request access (M12), unblock requests (M14), suspend (A09), identity providers (A19/A20, configuration only), install service (O7), A18 relays and replicas, federation | Hidden is honest, but several are table stakes (identity providers read-only, relays) | AGENTS.md:219 ("Still unavailable"); `Backend::offers` | M each | acequia, coordinator | P2 (A19 read-only and A18: P1) | Open |
| G-11 | **Data with no source.** Device OS and kind, per-peer last seen, DNS query history, the group that set the DNS policy, exit regions for members, `NeedsLogin` for saved networks | Rows read "Sin dato" in places the boards fill | AGENTS.md:219, 211 ("`NeedsLogin` is never set") | M | coordinator, IPC | P2 | Open |
| G-12 | **SCIM boards** (S01–S12, G03, MI07–MI09, DI04, DI07, DI09) | Follow coordinator C-6 | AGENTS.md:220 ("Not done") | M | acequia | P1 (with C-6) | Open |
| G-13 | **Design parity checks.** Page 10 was implemented from the contract text without Penpot; screenshots of M08, MP03, MP10 and MP19 are missing | Visual drift from the approved design goes unnoticed | AGENTS.md:220; docs/app-audit.md §1.1 | S | acequia | P2 | Open |
| G-14 | **iOS app.** Does not compile (freya-winit pulls rfd); renders in software only; the packet tunnel extension and its Swift were never built or run; memory with a 4 MiB blocklist unmeasured | No iOS 1.0 without Freya's fix and a full device bring-up | docs/upstream.md "no rfd on iOS"; AGENTS.md:197, 178, 221 | XL | Freya, istmo, Apple | P2 (P0 if iOS is in 1.0) | Open |

## 2. Client services (desktop service, Android and iOS tunnel)

| # | What | Why it matters | Evidence | Effort | Dep | Pri | Status |
|---|---|---|---|---|---|---|---|
| S-1 | **Real NAT traversal and network matrix.** Every end-to-end test runs in network namespaces on one host. Not tested: home NATs, CGNAT, symmetric NAT, carrier networks (4G/5G), IPv6-only and NAT64 underlays, captive portals, loss and jitter, more than two nodes, many concurrent dials, Wi-Fi to mobile handover on the phone | Direct connectivity is the product; the lab's 35 ms relay on a LAN already shows the path selection needs work under real conditions | AGENTS.md:166, 173 ("Not measured: loss, real NATs, more than two nodes, many concurrent dials") | L | acequia, zudp | P0 | Open |
| S-2 | **Phone and relay latency.** The tunnel adds about 2.8 ms on the phone; the relay costs about 35 ms on a LAN where direct should win; punching must take over from the relay | A mesh that stays relayed on a LAN feels broken and loads the coordinator | Lab report; AGENTS.md:166 (relay RTT 27 µs in netns, so the field figure is a regression or a path-selection problem) | M | acequia, zudp | P0 | Partial (AGENTS.md:225): the phone tunnel's own cost cut; relay path selection on real networks open |
| S-3 | **Relay capacity.** The relay keeps zudp's default per-key budget (4 MB/s, measured 19 Mb/s TCP); not configurable from acequia | Any user behind a hard NAT gets about 20 Mb/s | AGENTS.md:164, 166 | S | acequia (+zudp config) | P1 | Open |
| S-4 | **Battery and data use on phones.** Data-plane keepalives every 10 s, control keepalives, posture collection every 5 min, pending-network checks every 15 min, status polling for the notification every 2 s; none measured over a day | A VPN that drains the battery is uninstalled; Android also throttles apps that wake too often | AGENTS.md:165 (`keepalive_secs` 10), 218 (`follow_status` every 2 s), 160 (posture), 211 (checks) | M | acequia | P0 | Open |
| S-5 | **Install, upgrade and uninstall on real systems.** deb, rpm and Arch packages are built in CI but never installed, upgraded over a previous version, or purged on Debian, Ubuntu, Fedora and Arch; `.pkg`, MSI and NSIS never installed | Service registration, `conflicts` between client and node, journals and state cleanup are exactly what breaks at install time | AGENTS.md:213, 198; `.github/workflows/ci.yml` (`nix-bundle` builds only) | M | acequia | P0 | Done (AGENTS.md:233, 235): packages installed, upgraded and purged in CI; `.pkg`, MSI and NSIS open (preview) |
| S-6 | **State, IPC and on-disk upgrades.** State files (`prefs`, `identity`, `networks/index` v2, held netmap, on-demand pairs, journals) and IPC protocol 1 were changed in place many times because "nothing shipped". After 1.0 a new service must read the previous release's state directory and an old app or CLI must talk to a new service (or fail clearly) | The first update after 1.0 will otherwise log everyone out or crash-loop the service | AGENTS.md:205 ("No compatibility with … earlier `prefs` layouts: nothing shipped"), 211 ("No migration from the single-directory layout"), 219 (IPC changed in place) | M | acequia | P0 | Done (AGENTS.md:234, docs/compatibility.md): frozen formats, newer files refused; readers of earlier layouts arrive with the first change |
| S-7 | **Updates.** The release writes `latest.json` "for an in-app update check", but no client reads it; there are no apt/yum repositories, so `apt upgrade` never updates acequia | Security fixes must reach clients; a VPN without updates is a liability | `.github/workflows/release.yml:349` (latest.json); no reader in `src/` | M | acequia, external (package repos) | P1 | Open |
| S-8 | **macOS and Windows services at run time.** utun, routes, resolver files and NRPT, launchd and SCM, `SocketBypass` (`IP_BOUND_IF`, `IP_UNICAST_IF`), Wintun loading, pf anchors; posture reports only the client version there | All of it is compile-checked only | AGENTS.md:149 ("Runtime on macOS and Windows is untested"), 169, 181, 198; docs/design.md "Device posture" | XL | acequia, istmo | P1 (P0 if advertised) | Open |
| S-9 | **Windows exit serving and key ACLs.** `exit.enabled` is refused on Windows (WinNAT has none of the guards); state-directory files inherit ACLs (istmo has no owner-only helper) | Without the ACL helper, device keys on Windows are as protected as the installer made the directory | AGENTS.md:189, 180; docs/design.md "Owner-only files on Windows" | M | istmo | P1 | Partly done (2026-12-22): key and state files get owner-only DACLs through istmo's `private_files` (never run on Windows); exit serving still refused |
| S-10 | **Phone exit nodes and kill switch.** Wired (default routes, DNS through the exit node) but not run on a device; there is no phone kill-switch setting; on iOS mesh names resolve only by address while an exit node is in use; blocklist downloads on Android are not `protect`ed | Users will select an exit node from M13 on day one | AGENTS.md:221 | M | acequia, istmo | P1 | Open |
| S-11 | **zudp dial bug behind the 250 ms stagger.** Responders on a wildcard socket answer from another source address, so concurrent IK dials fail; acequia staggers dials as a workaround | Slower first connections to multi-homed peers (every laptop with Wi-Fi plus Ethernet or IPv6 privacy addresses) | AGENTS.md:192 ("To be fixed in zudp") | M | zudp | P1 | Open |
| S-12 | **Device key rotation and expiry.** Device keys never rotate or expire; there is no re-authentication policy (open question in design.md) | A stolen laptop key works until an admin revokes the device | docs/design.md "Open questions" (key expiry/re-authentication); no rotation code outside webhooks | L | acequia (core, coordinator, service) | P1 | Open |
| S-13 | **Corporate CAs on Android.** Blocklist downloads on Android trust Mozilla's roots only (no platform verifier) | Lists served behind a TLS-inspecting proxy or a private CA fail | AGENTS.md:221 | S | acequia, istmo | P2 | Open |
| S-14 | **Posture beyond Linux.** No FileVault, BitLocker, firewall or screen-lock source on macOS/Windows; Linux never reports screen lock; posture is self-reported (no attestation) | Rules with `@requires` deny every Mac and Windows machine | docs/design.md "Device posture"; AGENTS.md:156 ("posture is self-reported") | L | istmo | P2 | Open |
| S-15 | **Sleep and wake for system services.** Posture is re-reported on reconnect or network change instead of on resume | Stale posture after a laptop wakes | docs/design.md "Sleep and wake" | S | istmo | P2 | Open |
| S-16 | **Exit-node scale and abuse.** An exit node holds every user of its organization in its view; no per-user packet-rate limit; the per-source cap through iptables-nft is ineffective | One exit node for a large organization is the common deployment | AGENTS.md:171, 174 ("Not done") | M | acequia | P2 | Open |
| S-17 | **Engine cost of view changes.** Every `Incoming` or pair change rebuilds the filter and peer list (O(peers)); unmeasured at 20 000 peers; conntrack not sharded across queues | CPU spikes on busy servers | AGENTS.md:148 ("Not measured"), 191 | M | acequia | P2 | Open |
| S-18 | **Android runtime and workarounds.** The Kotlin runtime comes from Maven `alpha.14`, older than the plugins; `AcequiaActivity.kt` kills its own process on destroy until a new runtime is published; the device name falls back to empty | Workarounds that must go before 1.0 to avoid surprises with the next runtime | AGENTS.md:222, 218, 201 ("Known limits") | S | istmo (publish) | P1 | Open |

## 3. Coordinator and server

| # | What | Why it matters | Evidence | Effort | Dep | Pri | Status |
|---|---|---|---|---|---|---|---|
| C-1 | **Operations metrics.** sismo is not wired anywhere; the coordinator exposes only `/healthz`; no `/metrics`, no OTLP. Minimum for 1.0: sessions, identified/unidentified, sync and ack latency, revision lag per replica, relay sessions and bytes, webhook queue depth and failures, DB pool, error counters | Nobody can run a control plane they cannot see | `crates/acequia-coordinator/src/web.rs:236`; docs/observability.md §6, §8 (P0–P3 about 4 weeks); no `sismo` in any manifest | L | acequia, sismo | P0 | Done (AGENTS.md:231) |
| C-2 | **Backup, restore and disaster recovery.** Three secrets live beside the database (`org.key`, `coordinator.key`, `integrations.key`); losing `org.key` loses the organization, losing `coordinator.key` strands every node, a mismatched `integrations.key` stops replicas. No backup or restore procedure, no restore test | The first disk failure in production is unrecoverable today | AGENTS.md:115, 132 (coordinator key), 216 (integrations key); no backup text in docs/ or README.md | M | acequia | P0 | Done (AGENTS.md:231, docs/ops/backup.md) |
| C-3 | **Fuzzing.** None exists (no `fuzz/`). Targets: control and replica `Envelope` decoding, IPC codec, invite and open links, chunk reassembly, DNS message handling, packet classification and attribution, the HTTP API and webhook URL checks, rule recognition | Every one parses input from an untrusted peer or local user; two security reviews list fuzzing as not done | AGENTS.md:167, 174 ("Not done: fuzzing"); `find . -name fuzz` empty | M | acequia | P0 | Done (AGENTS.md:228): thirteen targets, nightly |
| C-4 | **Load and soak test against a real database.** 100k figures are policy benchmarks, not end to end; nothing has run thousands of real zudp sessions against Postgres for days | Memory growth (every computed view is cached), revision storms after migrations that drop stored netmaps (0004, 0005, 0011), and leaks show only under soak | AGENTS.md:113 ("not measured end to end against a 100k-device database"), 157 | L | acequia | P0 | Done in code (AGENTS.md:237, 238): soak harness on Postgres, 2 000 nodes measured; the 72-hour run open |
| C-5 | **HA in production, and node failover.** Replicas were only tested over loopback; session claims trust wall clocks; a `Hello` lists every local session in one frame (about 20 000 per replica); per-source limits live per replica; **a node keeps only the first coordinator address**, so it cannot fail over to another replica; nodes on different replicas cannot relay to each other | Advertised multi-replica deployments fail exactly when a replica is lost | AGENTS.md:130, 159, 199 ("the second coordinator is no failover after joining"), 164 ("cross-replica relaying needs zudp relays that forward to each other"), 208 | L | acequia, zudp | P0 (replica list for nodes, cross-replica relay or replica-affinity), P1 (rest) | Node part done (AGENTS.md:237, 238): coordinator lists, failover, lists kept per network; cross-replica relaying open |
| C-6 | **SCIM and suspension.** Not built; offboarding is revoking devices one by one; suspension changes netmap and session semantics | Organizations with an IdP expect deprovisioning; HR flows stop at onboarding | AGENTS.md:215 ("suspending … arrives with SCIM"); `grep -rn "SCIM\|suspen" crates/acequia-coordinator/src` empty | L | acequia | P1 | Open |
| C-7 | **TLS and the web endpoint.** The coordinator serves plain HTTP for the API, OIDC callback and invite page and relies on the operator's TLS proxy and HSTS; no sample proxy configuration | A misconfigured proxy leaks login codes and API tokens; operators need a known-good recipe | AGENTS.md:206, 208 ("relies on the TLS proxy") | S (docs, samples) / M (optional built-in TLS) | acequia | P0 (docs), P2 (built-in) | Done (AGENTS.md:233, docs/ops/tls-proxy.md); built-in TLS not planned for 1.0 |
| C-8 | **Postgres operations.** Forward-only migrations with no downgrade path; Postgres tests run only by hand (`just test-postgres`); no guidance on pool sizes, vacuum of `directory_changes`, webhook and activity tables, or version support | Upgrades on Postgres are where data is lost | `crates/acequia-coordinator/migrations/{sqlite,postgres}/0001-0011`; `.github/workflows/ci.yml` (no Postgres job) | M | acequia | P0 (CI + upgrade test), P1 (ops guide) | Done (AGENTS.md:228 CI and upgrade test; 2026-12-22 entry: docs/ops/postgres.md, migration 0014) |
| C-9 | **External security review.** Two internal reviews exist; no external audit of the coordinator API, OIDC flow, relay policy or the zudp handshake as acequia uses it | A VPN 1.0 is judged on its audit; findings are cheaper before 1.0 | AGENTS.md:156, 167, 174, 208 | XL | external | P1 | Open |
| C-10 | **Key compromise and rotation.** No procedure or code to rotate the organization key (signs every device record), the coordinator transport key (pinned by every node and link) or the integrations key | A leaked `org.key` today means re-creating the organization and re-joining every device | AGENTS.md:114-116, 132; no rotation code | L | acequia | P1 (procedure P0 as part of C-2) | Done (2026-12-22 entry, docs/ops/key-rotation.md): coordinator and integrations key rotation; organization key: compromise procedure only |
| C-11 | **Windows coordinator.** The MSI is built, but key files inherit the state directory ACL and the service never ran | Shipping a coordinator whose secrets may be world-readable | AGENTS.md:180, 198; docs/design.md "Owner-only files on Windows" | S (drop from 1.0) / M (fix in istmo) | istmo | P0 (drop or fix) | Done (2026-12-22 entry): preview opt-in required on Windows; owner-only key ACLs set through istmo (S-9), never run on Windows |
| C-12 | **Identity providers against live services.** OIDC was tested against the fake issuer; GitHub, GitLab and Discord presets "written from the providers' documentation"; Google, Entra, Keycloak and Authentik never exercised | Provider sign-in is the main onboarding for organizations | AGENTS.md:210 ("only the GitHub shape was exercised … not against the live services") | M | acequia, external accounts | P1 | Open |
| C-13 | **Operator tooling.** `acequia-coordinator` lacks bulk revoke, export/import, `doctor`/config check, and a documented config reference; operator CLI changes bypass reach checks by design and need that documented | Incident response (spam enrollment on an open network) needs bulk tools | AGENTS.md:208 ("revoke in bulk with the admin CLI" assumed), 214 | M | acequia | P1 | Open |
| C-14 | **Data retention and deletion.** Audit, API activity (90 days), webhook events (30 days), login rows; no documented retention for `admin_audit`, no full user data export or erasure flow | Needed for a privacy policy and GDPR requests | AGENTS.md:215, 216 | M | acequia | P1 | Open |
| C-15 | **Per-replica rate limits and caps.** API budgets, join and login limits, webhook in-flight caps live in replica memory | N replicas multiply every limit by N | AGENTS.md:208, 215, 216 ("Known limits") | M | acequia | P2 | Open |
| C-16 | **Admin preview cost.** Network admins can make the coordinator compile the directory per membership or exit-node preview (budgeted, one at a time) | Bounded, but a 100k-device org still pays about a second per preview | AGENTS.md:156 ("Open"), 180 | M | acequia | P2 | Open |

## 4. Product

| # | What | Why it matters | Evidence | Effort | Dep | Pri | Status |
|---|---|---|---|---|---|---|---|
| P-1 | **Freeze the wire formats and write the compatibility policy.** Control protocol v1, replica messages, IPC protocol 1, invite and open links v1, state files, webhook payloads and `/api/v1` were all "changed in place" because nothing shipped. Freeze them, add golden byte vectors for every message (today only the hello layout is frozen), and state the skew policy (nodes N-1 against coordinators N, replicas of mixed versions during a rolling upgrade, app vs service) | After 1.0 every in-place change bricks deployed nodes | AGENTS.md:107 (hello frozen), 150, 160, 199, 205, 211, 215, 219 ("protocol 1 changed in place"); `crates/acequia-ipc/src/codec.rs:11` | M | acequia | P0 | Done (AGENTS.md:234, docs/compatibility.md) |
| P-2 | **CI that matches the claims.** The `ios` job builds an app that cannot compile for iOS; netns end-to-end tests (`just test-netns`), Postgres tests and `clippy-cross`/`clippy-mobile` never run in CI; Linux packages are built but not installed | A green CI must mean the release works | `.github/workflows/ci.yml` (ios job; no netns, Postgres or cross jobs); AGENTS.md:197 | M | acequia | P0 | Done (AGENTS.md:228) |
| P-3 | **Release signing and honest platform labels.** macOS `.pkg` notarization, Windows Authenticode, the Android release keystore and the GPG key for `SHA256SUMS` are used only "when their secrets exist", otherwise the release ships unsigned; README installs macOS and Windows with one command although they never ran | Unsigned installers are blocked by Gatekeeper and SmartScreen; untested platforms advertised as supported generate the first wave of bug reports | `.github/workflows/release.yml:130-200, 238-243, 363-367`; AGENTS.md:213; README.md:12-37 | S (labels) / M (accounts, certificates) | external (Apple, Microsoft CA, Google) | P0 | Labels done (2026-12-22 entry, docs/ops/release-signing.md); certificates and keystore held by the maintainer open |
| P-4 | **Licence files and third-party notices.** `LICENSE-APACHE` holds only the notice header (549 bytes), not the Apache-2.0 text; packages carry no third-party licence notices (only Wintun's) | Redistribution of the binaries is not licence-compliant | `LICENSE-APACHE`; AGENTS.md:198 | S | acequia | P0 | Done (AGENTS.md:228) |
| P-5 | **Privacy policy, terms and security policy.** No privacy policy (Google Play requires one for every `VpnService` app, with a VPN declaration), no `SECURITY.md` with a disclosure address, no terms for any hosted service | Play rejects the listing; researchers have nowhere to report | repository root (no SECURITY.md, PRIVACY) | S | external (legal) | P0 | Done (AGENTS.md:228): SECURITY.md, PRIVACY.md; legal review open |
| P-6 | **Documentation.** Present: README, docs/api/README.md and the OpenAPI file. Missing: operator guide (install, `config.toml` reference for coordinator and service, TLS proxy, Postgres, HA, backup, upgrade, monitoring), admin guide (rules, roles, approvals, invites, exit nodes, DNS), user guide per platform, troubleshooting, threat model and security architecture (today spread across a 330 KB decision log) | Self-hosted software lives or dies by its operator docs | `docs/` listing; AGENTS.md size | L | acequia | P0 (operator guide, config reference, threat model), P1 (rest) | Done (AGENTS.md:233); user guides per platform and troubleshooting open (P1 part) |
| P-7 | **Google Play listing.** VPN declaration, foreground service type justification (`systemExempted`), data safety form, store assets, release `.aab` with the real keystore | Most Android users will not sideload APKs | AGENTS.md:213 (`.aab` built), 222 (`systemExempted`) | M | external (Google) | P1 | Open |
| P-8 | **F-Droid.** Needs reproducible builds and no prebuilt binaries; Freya's prebuilt Skia and Maven artifacts are obstacles | The expected channel for an open source VPN | AGENTS.md:198, 213 (Skia fetched prebuilt) | L | Freya, external | P2 | Open |
| P-9 | **Project domain, website and App Links.** No project domain; https invite links are not App Links or universal links; who hosts the `/invite` fallback page is open | Invite links opened on a phone without the app land nowhere useful | design/invites.md §8 question 1; AGENTS.md:199 | M | external (domain), istmo (App Links) | P1 | Open |
| P-10 | **Dependency releases.** 19 istmo crates come from a git revision through `[patch.crates-io]`; the Android Kotlin runtime is Maven `alpha.14`; Freya needs the rfd and waker changes upstream. zudp is already 0.5.0 from crates.io | A 1.0 built from unreleased platform code cannot be reproduced by distributions or published to crates.io | `Cargo.toml` `[patch.crates-io]`; docs/upstream.md | M | istmo, Freya | P1 | Open |
| P-11 | **Versioning and changelog.** Version is `0.1.0`; MSRV differs (workspace 1.89, coordinator 1.94); `cliff.toml` exists but no CHANGELOG; no support window per release | Operators plan upgrades from changelogs and support windows | `Cargo.toml:8-11`; AGENTS.md:112 | S | acequia | P1 | Open |
| P-12 | **Support channels.** Issue templates, discussion forum or chat, a triage rotation | First users need a place to go | `.github/` has no templates | S | acequia | P1 | Open |
| P-13 | **Supply chain.** `cargo-deny` is configured; add an SBOM per release and provenance attestation for artifacts | Enterprise buyers ask for both | `deny.toml`; release workflow | S | acequia | P2 | Open |
| P-14 | **Usage insights for admins.** Designed (privacy model, aggregation) but not built | Product value for organizations, not a 1.0 blocker | docs/observability.md §4, §8 (P4) | L | acequia, sismo | P2 | Open |
| P-15 | **Federation.** Designed from day one in the data model; protocol, shares and A21/A22 not built | Differentiator, not needed for single-organization 1.0 | docs/design.md "Federation protocol (later phase)" | XL | acequia | P2 | Open |
| P-16 | **Hosted offering and pricing.** None decided; affects telemetry, terms and the domain | Only if a hosted coordinator is planned | (none) | - | external | P2 | Open |
| P-17 | **Decision-log hygiene.** AGENTS.md is 330 KB; the "coordinator service runs with the least identity" entry sits under "Rejected paths"; open questions remain in invites (2, 3, 5), networks (4, 5), integrations (4, 7, 11) and observability (§9) | Contributors cannot find the current truth | AGENTS.md:229; design/*.md "Open questions" | S | acequia | P2 | Open |

---

## Counts

| Group | P0 | P1 | P2 | Total |
|---|---|---|---|---|
| GUI | 3 | 6 | 5 | 14 |
| Client services | 5 | 8 | 5 | 18 |
| Coordinator | 8 | 6 | 2 | 16 |
| Product | 6 | 5 | 6 | 17 |
| **Total** | **22** | **25** | **18** | **65** |

C-5, C-7, C-8 and P-6 have a P0 part and a later part; they are counted
at their P0. C-10 is counted as P1; its procedure belongs to C-2.

Items marked "P1 (P0 if advertised)" are counted as P1: G-6, S-8 (and
G-14 as P2). Declaring macOS, Windows or iOS supported for 1.0 adds them
to the P0 list.

## P0 list

1. G-1 English locale and i18n layer.
2. G-2 Device verification of the open Android paths.
3. G-3 Diagnostics bundle on every platform (phone logs included).
4. S-1 Real NAT and network-matrix testing.
5. S-2 Phone tunnel and relay latency; direct path on a LAN.
6. S-4 Battery and data use measured and trimmed on phones.
7. S-5 Install, upgrade and uninstall tests of the Linux packages.
8. S-6 State and IPC compatibility across releases.
9. C-1 Coordinator operations metrics.
10. C-2 Backup, restore and key-loss procedures, with a restore test.
11. C-3 Fuzzing of every untrusted parser.
12. C-4 Load and soak test on Postgres.
13. C-5 Node failover to other replicas and cross-replica relaying (or replica affinity).
14. C-7 TLS proxy documentation and sample configurations.
15. C-8 Postgres in CI and an upgrade test of the migrations.
16. C-11 Windows coordinator: drop from 1.0 or fix key ACLs.
17. P-1 Wire-format freeze, golden vectors and compatibility policy.
18. P-2 CI that runs netns, Postgres and cross checks and drops the broken iOS job.
19. P-3 Release signing and honest platform labels.
20. P-4 Full licence texts and third-party notices.
21. P-5 Privacy policy and SECURITY.md.
22. P-6 Operator guide, configuration reference and threat model.

---

## Recommended order of work

**M1: Make failures visible (2–3 weeks).** P-2 (CI runs netns, Postgres,
cross and mobile clippy; iOS job removed until Freya's fix), C-3 (fuzz
targets running nightly), G-3 (diagnostics bundle; phone log ring), C-1
first cut (Prometheus `/metrics` for sessions, syncs, relay, webhooks, DB),
P-4, P-5 (SECURITY.md now, privacy policy drafted). Everything after this
milestone is measured instead of assumed.

**M2: Field networking (3–4 weeks).** S-1 matrix on real networks (two
homes, a carrier phone, CGNAT, IPv6-only), S-2 latency and path selection,
S-3 relay budget, S-11 in zudp (drop the stagger), S-4 battery day on the
POCO, G-2 device checklist run and recorded, S-10 phone exit node on the
device.

**M3: Freeze and upgrade (2–3 weeks).** P-1 freeze with golden vectors and
a skew policy, S-6 state readers for the previous layout plus an
"upgrade from 1.0-rc" test, C-8 migration upgrade test on both backends,
S-5 install/upgrade/purge on Debian, Ubuntu, Fedora and Arch VMs, P-11
version and changelog. Tag 1.0-rc1 at the end; nothing on the wire
changes in place after this.

**M4: Operate it (3–4 weeks).** C-2 backup and restore (with the key-loss
and key-compromise procedure of C-10), C-5 replica list for nodes and
cross-replica relaying or replica affinity, C-4 soak test (thousands of
sessions on Postgres for 72 hours, two replicas, a replica killed), C-7
proxy samples, C-11 decision, P-6 operator guide, configuration reference
and threat model, C-13 bulk tools.

**M5: Product surface (3–5 weeks, parallel with M3–M4).** G-1 English
locale (largest single item; start early, it touches every screen and the
glyph test), G-4, G-7, G-8, P-3 certificates and platform labels, P-7
Play listing, P-9 domain and App Links, P-10 istmo release and Maven
runtime (S-18).

**1.0.** Linux desktop and server, Android, Linux coordinator on SQLite or
Postgres; macOS and Windows as preview builds.

**After 1.0.** C-6 SCIM and suspension (with G-12), C-9 external audit (or
before 1.0 if the timeline allows; best scheduled right after the freeze in
M3), S-12 device key expiry, G-5 accessibility, G-6 and S-8 macOS and
Windows bring-up to supported, C-12 live identity providers, then G-14
iOS once Freya ships the rfd change, P-8 F-Droid, P-14 insights and P-15
federation.
