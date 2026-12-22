# Security policy

acequia is a VPN: a flaw in it can expose the networks of the
organizations that run it. Reports are welcome and are handled before
anything else.

## Reporting a vulnerability

Do **not** open a public issue, pull request or discussion for a
security problem.

- Preferred: a private report through GitHub's "Report a vulnerability"
  button on the repository's Security tab
  (<https://github.com/SergioRibera/acequia/security/advisories/new>).
- Or e-mail <contact@sergioribera.rs> with `[acequia security]` in the
  subject. Ask in that mail for a key if you want to encrypt the
  details.

Please include the version or commit, the component (app, client
service, command line, coordinator, Android tunnel), the platform, the
steps or a proof of concept, and what an attacker gains. If you found it
with a fuzzer, attach the input.

What to expect:

| When | What |
|---|---|
| 3 working days | Acknowledgement and a first assessment |
| 14 days | A severity (CVSS 4.0) and a plan, or the reasons we do not consider it a vulnerability |
| 90 days at most | A fixed release and a GitHub security advisory (with a CVE when it applies) |

We coordinate the disclosure date with you and credit you in the advisory
unless you prefer otherwise. We will not take legal action against good
faith research that respects this policy: test only against deployments
you own or are allowed to test, do not access other people's data and do
not degrade services.

## Supported versions

| Version | Supported |
|---|---|
| Latest release | Yes |
| The minor release before it | Security fixes for 3 months after a new minor release |
| Older releases, pre-releases, `main` between releases | No |

Platforms in "preview" (macOS, Windows) and iOS receive fixes on a best
effort basis until they are declared supported. Nothing has been released yet;
the [release policy](docs/release-policy.md) has the details.

## Scope

In scope:

- The coordinator (`acequia-coordinator`): control protocol, replica
  links, relay, admin API over the control session, HTTP API
  (`/api/v1`), OIDC and OAuth 2.0 sign-in, webhooks, invites and links.
- The client service (`acequia-service`) and the mobile tunnel: data
  plane, packet filter, address translation, exit forwarding, DNS stub,
  IPC authorization between local users, posture reporting.
- The app and the command line (`acequia`): invite and join links,
  deep links, handling of secrets (invite links, tokens, webhook
  secrets).
- Installers and the install scripts published with each release.

Out of scope (report them to their projects; tell us if acequia is
affected):

- zudp, istmo, Freya, Cedar and other dependencies, unless the problem
  comes from how acequia uses them.
- Weaknesses of the operator's own setup: a TLS proxy without TLS, a
  world-readable state directory, an open network (`enrollment.mode =
  "open"`) without approval, a misconfigured identity provider.
- Denial of service that needs more traffic than the documented per
  source and per session budgets allow.
- Self-reported posture being forgeable by a device's own administrator
  (documented: posture is not attested).

## Hardening already in place

The design decisions behind authentication, authorization, the relay
policy, exit forwarding and secret handling are recorded with their
security reviews in the [decision log](docs/decisions/README.md) and in
`docs/design.md`.
Untrusted parsers are fuzzed (`fuzz/`, `just fuzz <target>`).
