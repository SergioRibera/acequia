# acequia: invite links and QR

Status: proposal, 2026-12-15. Extends the invite codes of the decision log
([Invite codes: selector plus secret, verifier stored](../docs/decisions/enrollment.md#12-14-invite-codes)) so an
invite travels as one link, and as a QR of the same link, that carries
everything a device needs to join. Nobody types an address, a key or a code.

Penpot: file **acequia**, page **08 Invitaciones - enlace y QR**; the admin
side also lives on page 04 (A05 to A07) and page 05 (Mo05).

## 1. What the link carries

| Field | Key | Content | Encoding | Size | Required |
|---|---|---|---|---|---|
| Format version | `v` | `1` | decimal | 1 to 3 chars | yes |
| Organisation name | `n` | Display name chosen by the admin ("Acme") | UTF-8, percent-encoded | at most 64 bytes before encoding | no |
| Organisation domain | `d` | DNS suffix of the mesh (`acme.example`) | lowercase A-label (punycode for IDN) | at most 253 | yes |
| Organisation key | `ok` | Ed25519 public key of the organisation (32 bytes); the app derives `OrgId` and the ULA `/48` from it | RFC 4648 base32, lowercase, no padding | 52 chars | yes |
| Coordinator | `c` | `host[:port]`, port 7447 omitted; IPv6 literals in brackets; repeat the key for replicas | RFC 3986 host | at most 255 each, 1 or 2 entries | yes |
| Coordinator key | `ck` | X25519 static public key of the coordinators (32 bytes, the `CoordinatorKey` every replica shares) | base32 as `ok` | 52 chars | yes |
| Invite code | `i` | The `aq-` code without prefix and dashes: 128-bit selector, 160-bit secret, 32-bit checksum | base32 as `ok` | 64 chars | yes |
| Signature | `s` | Ed25519 signature by `ok` over all of the above in canonical order | base32 as `ok` | 103 chars | no |

Rules:

- Parsers accept any order, reject a repeated key other than `c`, ignore
  unknown keys (so v1 can gain optional fields) and refuse a `v` they do not
  know with "Actualizá acequia" (board E08). A change in the meaning of an
  existing field bumps `v`.
- Writers emit the canonical order `v, n, d, ok, c, ck, i, s` so the same
  invite always gives the same link and the same QR.
- A signature that does not match lands on E07 without contacting anyone. A
  link without one is read: coordinators before it wrote none.
- The code checksum is verified before anything is shown; a damaged link
  lands on E07 without contacting anyone.
- At most two coordinators go in the link. The node learns the others from
  the coordinator after joining (see open question 3).

## 2. Two spellings of the same link

**Custom scheme** (opened by the app on every platform):

```text
acequia://join?v=1&n=Acme&d=acme.example&ok=klzcmzngbqjnfciylwkq52ebgyerm33lce6rpdlmb7jzah7shgqq&c=coord-1.acme.example&c=coord-2.acme.example:7447&ck=uck7ed4tsvsqz6jybohnwisknmsiuhusj2h5blrodkkjfizql4ma&i=rs3bbeapty2h7luinxdfa54v5r2fytb7zmxlfrz6csjuzbt64bl3u4sjtp5behud
```

**HTTPS link** (what the QR and the share sheet carry, because a camera app
or a chat opens it even where the custom scheme is not clickable):

```text
https://join.acequia.dev/invite#v=1&n=Acme&d=acme.example&ok=...&c=...&ck=...&i=...
```

- The host is the coordinator's `[invite] web_host` (each deployment
  chooses it; it is not fixed in the app) and the path is always `/invite`.
  Without `web_host`, invites carry only the custom-scheme spelling. Parsers
  accept exactly `https://<host>[:port]/invite#…`; any other path is E07.
- The payload goes in the **fragment**, so the web server never receives the
  secret and it never reaches access logs or `Referer` headers.
- With the app installed, iOS universal links and Android App Links open the
  app directly; that needs the domain listed in the app's entitlements
  (`apple-app-site-association` and `assetlinks.json`), so only links on a
  domain the app publisher lists open the app without the page; links on
  an organisation's own `web_host` go through its page.
- Without the app, the web host serves one static page at `/invite`: no third-party
  scripts, `Referrer-Policy: no-referrer`, reads the fragment in the browser
  only, offers "Abrir en acequia" (the custom-scheme spelling) and the
  download links, and shows the `aq-` code for the paste flow. It removes the
  fragment from history (`history.replaceState`) once it has handed off.
- An organisation without such a page leaves `web_host` unset and uses the
  custom scheme only; the QR then works only from the in-app scanner.

The app accepts both spellings, and also a bare `aq-` code (section 5).

## 3. QR

- Content: the HTTPS spelling, byte mode, error correction level M.
- The example above, signed, is 393 bytes with the 16-character host
  `join.acequia.dev`: QR version 15, 77 by 77 modules (287 bytes and
  version 12 without the signature). Keep the link at or under
  **450 bytes** (version 16 at level M, 81 modules).
- Drawn dark on white in both themes, with a quiet zone of 4 modules; at
  least 3 px per module on desktop (the QRCode component is 232 px with the
  195 px code inside, and grows up to 267 px when the link needs it) and
  the full card width on phones.
- Level M rather than L because the code is read off a screen with glare;
  H would push it past version 16.
- States in the library: default, loading, expired, used, revoked. Once an
  invite is no longer usable the code is faded and labelled, so a screenshot
  cannot pass for a live invite.

## 4. Flows and boards

Admin, creating (pages 04 and 08):

1. A05 Invitaciones: list with the selector (`aq-rs3bbeap`), target, uses,
   expiry and a status badge (Usada, Vencida).
2. A06 Nueva invitación: "Para quién" opens I01 (persona nueva con nombre,
   with the generated name editable) or I02 (alguien que ya está en la red,
   single-select search); "Grupos" is a PickerField that opens I03
   (multi-select with chips and count; groups only an owner may assign are
   disabled with the reason). Uses (1, varios, sin límite), expiry and
   "Requiere aprobación".
3. A07 Invitación lista (Mo05 on phones): "Se muestra una sola vez", the
   QR, the InviteLink field with copy, and the details (para, grupos, usos,
   vence). Phones add "Compartir", which opens the native share sheet with
   the HTTPS link.

Member, joining (page 08):

1. The app opens from the link (istmo deep link), from the in-app scanner
   (MJ02) or from paste (J05, MJ05).
2. **J01 Confirmar red** (MJ01, D11 dark): organisation name and domain,
   coordinator, coordinator fingerprint, the invite selector, what joining
   means (an address in that network, the admins see this device's name,
   system and connection times, internet traffic unchanged unless an exit
   node is chosen) and a trust note. Explicit "Unirme a Acme"; "No unirme"
   discards the link. Nothing is sent before this tap.
3. J02 Nombre del equipo, prefilled with the host name; says so when the
   invite requires approval.
4. MJ03 on phones: why the VPN permission is needed, before the system
   dialog (Mo03).
5. J03 Conectando: coordinator verified, invite redeemed, network set up.
6. J04 Listo (MJ04), or O6 Esperando aprobación when the invite requires it.

Errors (page 08): E01 vencida, E02 sin usos, E03 revocada, E04 the
coordinator answered with another key (or another organisation key), E05
this device is already in another network (add and switch, add without
switching, cancel), E06 already in this network, E07 damaged link, E08 link
from a newer format. J06 is the paste field with an incomplete code.

## 5. Code without a link

The `aq-` code alone (75 characters with dashes, 8 groups of 8) still works
for people who receive it by voice or on paper: J05 accepts it, then asks
for the coordinator address (O2). Without the link there is no pinned
coordinator key, so the confirmation shows the fingerprint the coordinator
presented and asks to compare it with the admin's (trust on first use).

## 5b. Link without a code (open networks)

A network whose coordinator admits devices without an invite (enrollment
mode `open`, or `providers` for sign-in) publishes the same parameters
without `i`: `https://<web host>/invite#v=1&n=…&d=…&ok=…&c=…&ck=…` (or
`acequia://join?…`). It is no secret: it only says where the coordinator
is and which keys to pin, so it can be printed on a poster or a QR code
(`acequia-coordinator join-link --qr`). Pasted on O2 it leads to O4, which
offers the network's providers and, on open networks, joining as a guest.
The same rules hold as for invite links: only the `/invite` path on the web
host is accepted, and joining from it (as a guest or by signing in) follows
point 7 of section 6, while linking a sign-in to a device that is already
registered is a change only its operator or an OS administrator makes.

## 6. Security notes

1. The link is a bearer secret: anyone holding it can redeem it until its
   uses run out or it expires. Defaults stay at one use and one week; a QR
   shown on a screen should be one use. The coordinator stores only the
   verifier; A07 shows the link once and A05 can revoke it.
2. Opening a link never joins by itself. J01 is mandatory, so a link that
   points at someone else's coordinator cannot silently pull a device into
   a foreign network (which would learn its name, system and online times
   and could push DNS policy for its own zones).
3. `n` is chosen by whoever made the link. J01 leads with the domain and
   the coordinator host, shows the name as the organisation's claim, never
   says "verificado" about it, and shows IDN domains in their A-label form.
4. `ck` is pinned before the handshake: Noise XX fails on a different key
   and `RedeemInvite` is never sent (E04). `ok` is compared with the
   organisation key the coordinator presents (the session already pins it);
   a mismatch is also E04.
5. The app never logs the full link or code, only the selector
   (`aq-rs3bbeap`). Copying the link marks the clipboard entry as sensitive
   where the OS supports it (Android 13 `EXTRA_IS_SENSITIVE`, iOS local-only
   pasteboard with expiry).
6. A link for another organisation never replaces the active network
   silently (E05); one for the current organisation does not spend a use
   (E06).
7. On desktop the unprivileged app receives the link and any local user may
   join (with an invite link or code, an open link or a provider sign-in)
   while nobody holds the device (not registered, no registration
   under way, no operator reserved by an administrator); that user becomes
   the device's operator. Once the device is held, only that operator and
   OS administrators change it (leave included); other users still read its
   state, and an OS administrator can always log it out or name another
   operator (decision 2026-12-16). A user who is refused sees why: another
   account of the computer holds the device.

## 7. Platform support (istmo)

Present in istmo today: `[[app.url_scheme]]` registers `acequia` on Android
(intent filter), Apple (`CFBundleURLTypes`) and desktop packaging
(`x-scheme-handler`, Windows URL protocol), and the `istmo.deeplinks` plugin
delivers inbound URLs, including cold start and forwarding to the running
instance. Not found in istmo, to be added there rather than worked around in
the app:

- associated domains and Android App Links for the HTTPS spelling
  (entitlement `applinks:join.acequia.dev`, `autoVerify` intent filter);
- a camera QR scanner for MJ02 (AVFoundation / CameraX or ML Kit);
- the native share sheet for Mo05;
- copying text to the clipboard marked as sensitive.

## 8. Open questions

1. Who hosts the fallback page at each `web_host`, and which project domain
   the app lists for universal links and App Links.
2. ~~Should J01 show expiry and remaining uses?~~ Settled 2026-12-22: no;
   whoever shares the invitation sees them (A05, A07), and opening a link
   still tells the coordinator nothing.
3. ~~How a node learns replicas beyond the two in the link~~: settled
   2026-12-21, the coordinator sends a list after the session starts
   ([Nodes fail over between replicas](../docs/decisions/coordinator.md#12-21-nodes-fail-over-between-replicas)).
4. ~~Desktop joins by non-administrators~~: settled 2026-12-16, the first
   local user to join becomes the operator (see section 6, point 7).
5. ~~Should the organisation sign the link?~~ Settled 2026-12-22: yes, as
   the optional `s`. It refuses an altered link before anything is sent. It
   adds nothing against a link someone made for their own organisation
   (they sign with their own key), nor against removing `s`: J01 and the
   pinned keys remain what protects there.
