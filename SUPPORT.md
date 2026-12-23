# Getting help

acequia is self-hosted: your network runs on your organization's own
servers. That decides who can help.

| You are | Problem | Go to |
|---|---|---|
| A member of a network | An expired invite, no access to a device, a blocked site, your data | Your organization's administrators. The project cannot see or change any network |
| A member or an operator | acequia does something wrong | A bug report in the repository's issues |
| An operator | How to install, configure, back up or upgrade | The guides below, then an issue |
| Anyone | A security problem | [SECURITY.md](SECURITY.md), in private |

Support is best effort by volunteers: there is no paid support, no service
level and no chat or forum. Which versions get fixes is in the
[release policy](docs/release-policy.md).

## Guides

- Using it: [joining](docs/user/join.md),
  [several networks](docs/user/networks.md),
  [exit nodes](docs/user/exit-nodes.md),
  [administering](docs/user/admin.md),
  [when something does not work](docs/user/troubleshooting.md).
- Running it: [install](docs/ops/install.md),
  [configuration](docs/ops/configuration.md),
  [TLS proxy](docs/ops/tls-proxy.md),
  [sign-in providers](docs/ops/providers.md),
  [backup](docs/ops/backup.md), [upgrade](docs/ops/upgrade.md),
  [Postgres](docs/ops/postgres.md), [metrics](docs/ops/metrics.md).
- Integrating: [HTTP API and webhooks](docs/api/README.md).

## Before you report a bug

1. Check that you run the latest release.
2. Collect a report: `acequia diagnostics -o report.txt`, or in the app
   Settings, Diagnostics, "Share diagnostics". It leaves out keys,
   invite codes, addresses and looked-up names, and leaves out device and
   group names unless you ask for them. **Read it before you post it**:
   issues are public, and log lines can say more than you expect.
3. For the coordinator, add `journalctl -u acequia-coordinator` around the
   problem. This log is **not** redacted: remove names and addresses.

Never post an invite link, an API token, a webhook secret, a `.key` file,
a database or `config.toml` with its secrets.
