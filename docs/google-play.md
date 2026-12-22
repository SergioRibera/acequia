# Google Play: declarations

Draft answers for the declarations Google Play asks of acequia, taken from
the code. Nothing has been submitted and there is no listing yet
(P-7 of [production-readiness.md](production-readiness.md)). The forms and
policies change: check each answer against the console when filling it in.
This is not legal advice.

Policies: [VpnService](https://support.google.com/googleplay/android-developer/answer/12564964),
[data safety](https://support.google.com/googleplay/android-developer/answer/10787469).

## VpnService

| Asked | Answer |
|---|---|
| Is the VPN the app's core function? | Yes. The app joins the device to its organization's private network; without the VPN it does nothing |
| Encryption from the device to the tunnel's end | Yes. Noise over zudp, X25519 keys, to the other device or to the exit node. The relay sees only ciphertext |
| Collects personal or sensitive data through the VPN | Not the traffic's content or destinations. Statistics an organization turns on include counters and, if it chooses, blocked domain names, sent to that organization's own server |
| Redirects or manipulates other apps' traffic to make money | No. Lookups of domains the organization blocks get an empty address; nothing is inserted or resold |
| Store listing says it uses `VpnService` | To write: the listing must say so and why |

**Video.** The form asks for one of at most 90 seconds. It should show the
consent, the connection starting and two devices reaching each other.

**Foreground service.** `systemExempted`, because the service is the
active VPN.

### Prominent disclosure

The policy asks for a disclosure inside the app, apart from the privacy
policy, and an affirmative consent, when data is collected. On phones every
way into a network (link, QR code, invitation code, provider sign-in,
guest) passes a screen before Android's VPN dialog. It says:

- why there is a VPN, and that internet traffic does not change without an
  exit node;
- what the organization's server receives: the phone's name and key, the
  invitation or account, its network addresses, and device checks and
  statistics if the organization asks for them;
- that the server is the organization's, with a link to the privacy policy.

Nothing is registered until the person taps "Accept and continue"; "Not
now" goes back. Show this screen in the video.

## Data safety

Google counts data sent off the device as collected, whoever's server
receives it, so the organization's coordinator counts. End-to-end
encrypted traffic nobody in between can read does not.

| Data type | Collected | Required or optional | Purpose | Source |
|---|---|---|---|---|
| Name | Yes | Required | Account management, app functionality | Account name on the coordinator |
| E-mail address | To decide: the app does not send one, but the coordinator receives it from the provider at sign-in and does not store it | Optional | Account management | Provider sign-in |
| User IDs | Yes | Required | Account management | Account and provider ids |
| Device or other IDs | Yes | Required | App functionality, security | Device id and public key; Google's scanner uses one per installation |
| Web browsing history | To decide: only blocked domain names, if the organization turns that on | Optional | Analytics | DNS statistics |
| App interactions | Yes, when the organization turns statistics on; administrators' actions always | Optional | Analytics, security | Statistics, audit log |
| Crash logs, diagnostics | Yes: counts of crashes when turned on; the scanner's performance data | Optional | Analytics | Inventory statistics; Google's scanner |
| Approximate location | No. The coordinator uses IP addresses in memory to connect devices, never to locate them | | | |
| Contacts, photos, files, messages, audio, precise location, installed apps, financial or health data | No | | | |

- **Encrypted in transit:** yes.
- **Shared with third parties:** to decide. The person chooses the
  organization whose server receives the data; whether Google reads that
  as sharing should be settled before submitting.
- **Deletion:** the organization's administrators delete an account. The
  app creates accounts (open networks and provider sign-in), so Google may
  also ask for a deletion request path inside the app and on the web.
  Neither exists.
- **Google code scanner:** declare what
  [Google lists](https://developers.google.com/ml-kit/android-data-disclosure)
  for it.
