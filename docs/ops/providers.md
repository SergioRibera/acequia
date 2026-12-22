# Identity providers

Devices can join without an invite by signing in with an identity
provider, and a guest's account can be linked to a provider identity
later. The coordinator is the provider's (confidential) client: the client
secret never leaves it, and the browser comes back to the coordinator's
`/auth/callback`, which hands the login back to the app on the device that
started it. Keys: [configuration.md](configuration.md), `[enrollment]` and
`[[providers]]`.

Status: the flows are tested against fake OpenID and OAuth 2.0 servers
(and the GitHub preset against a GitHub-shaped fake). The recipes below
follow each provider's documentation and have not been run against the
live services yet (docs/production-readiness.md, C-12).

## What every provider needs

1. The web endpoint behind TLS ([tls-proxy.md](tls-proxy.md)) and a
   public origin: `[web] listen` plus `[web] public_url` (or
   `[invite] web_host`).
2. At the provider, a **web / confidential** application with exactly one
   redirect URI: `<public_url>/auth/callback`, for example
   `https://join.example.net/auth/callback`.
3. A mode that lets sign-in create accounts, or not:

   | `[enrollment] mode` | Unknown identity signs in |
   |---|---|
   | `invite` (default) | refused; only accounts already linked to the identity sign in (a member's new device) |
   | `providers` | a new member account is created |
   | `open` | as `providers`; devices may also join as guests without signing in |

   `approval = true` makes devices that join without an invite wait for an
   admin; `default_groups` names groups new accounts join once admitted.
4. The client secret in a file the service can read and nobody else can.
   The packaged coordinator runs as a dynamic user, so give the secret to
   the unit as a systemd credential (owner-only, readable by the service):

   ```sh
   sudo install -m 600 /dev/null /etc/acequia-coordinator/google.secret
   sudo sh -c 'printf %s "<secret>" > /etc/acequia-coordinator/google.secret'
   sudo systemctl edit acequia-coordinator
   # [Service]
   # LoadCredential=google.secret:/etc/acequia-coordinator/google.secret
   ```

   and point the provider at it:
   `client_secret_file = "/run/credentials/acequia-coordinator.service/google.secret"`.
   The coordinator refuses a secret file readable by group or others.

Accounts are keyed by `(issuer, subject)` for OpenID providers and by the
provider's stable numeric or opaque account id for OAuth 2.0 ones, never
by email or login name, so a renamed or recycled login never inherits an
account.

## OpenID Connect

### Google (Workspace)

Google Cloud console, APIs and services, Credentials: create an OAuth
client ID of type "Web application" with the redirect URI.

```toml
[[providers]]
id = "google"
name = "Google"
issuer = "https://accounts.google.com"
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/run/credentials/acequia-coordinator.service/google.secret"
scopes = ["openid", "email", "profile"]
allowed_domains = ["example.net"]   # verified emails of these domains only
[providers.required_claims]
hd = ["example.net"]                # the Workspace domain, not a personal account
```

### Microsoft Entra ID

Entra admin center, App registrations, New registration, platform "Web"
with the redirect URI; Certificates and secrets, New client secret.

```toml
[[providers]]
id = "entra"
name = "Microsoft"
issuer = "https://login.microsoftonline.com/<tenant-id>/v2.0"
client_id = "<application (client) id>"
client_secret_file = "/run/credentials/acequia-coordinator.service/entra.secret"
scopes = ["openid", "email", "profile"]
[providers.required_claims]
tid = ["<tenant-id>"]
```

Use the tenant-specific issuer (not `common` or `organizations`, whose
tokens carry each tenant's own issuer). Entra ID tokens usually carry no
`email_verified` claim, so `allowed_domains` would refuse everyone: admit
by `tid` (and `groups` or `roles` if the app registration emits them)
instead.

### Keycloak

Realm, Clients, Create client: OpenID Connect, "Client authentication" on,
"Standard flow" only, valid redirect URI exactly the callback; optionally
"PKCE method" S256 (the coordinator always sends it).

```toml
[[providers]]
id = "keycloak"
name = "Example SSO"
issuer = "https://sso.example.net/realms/example"
client_id = "acequia"
client_secret_file = "/run/credentials/acequia-coordinator.service/keycloak.secret"
scopes = ["openid", "email", "profile"]
allowed_domains = ["example.net"]
```

Any other OpenID issuer (Authentik, Zitadel, Okta, GitLab's OIDC) works
the same way: the issuer must equal the `issuer` its discovery document
announces, exactly.

## OAuth 2.0 presets

For providers without ID tokens. The preset fills the URLs and fields;
`base_url` points GitHub and GitLab at a self-hosted instance.

### GitHub

GitHub, Settings, Developer settings, OAuth Apps, New OAuth App:
"Authorization callback URL" is the callback. Organization-owned apps are
managed under the organization's settings.

```toml
[[providers]]
id = "github"
name = "GitHub"
preset = "github"
# base_url = "https://ghe.example.net"   # GitHub Enterprise Server
client_id = "Ov23li…"
client_secret_file = "/run/credentials/acequia-coordinator.service/github.secret"
scopes = ["read:user", "read:org"]
[[providers.checks]]                      # members of the `example` organization only
url = "https://api.github.com/user/orgs?per_page=100"
field = "login"
values = ["example"]
```

Without a check, any GitHub account can sign in (with `mode = "providers"`
or `"open"`). The check reads at most 100 organizations of the account.

### GitLab

GitLab, Preferences (or Admin area for an instance-wide app),
Applications: confidential, redirect URI the callback, scope `read_user`.

```toml
[[providers]]
id = "gitlab"
name = "GitLab"
preset = "gitlab"
# base_url = "https://gitlab.example.net"   # self-managed
client_id = "…"
client_secret_file = "/run/credentials/acequia-coordinator.service/gitlab.secret"
```

GitLab is also an OpenID issuer (`issuer = "https://gitlab.com"`, scopes
`openid email profile`); prefer that when you want `allowed_domains`.

### Discord

Discord developer portal, Applications, OAuth2: add the redirect, copy the
client id and secret. Scope `identify` is the preset's default.

```toml
[[providers]]
id = "discord"
name = "Discord"
preset = "discord"
client_id = "…"
client_secret_file = "/run/credentials/acequia-coordinator.service/discord.secret"
```

Discord offers no organization membership to check; use
`enrollment.approval = true` or `mode = "invite"` (existing members link
their account) unless any Discord user may join.

## Other OAuth 2.0 servers

```toml
[[providers]]
id = "forge"
kind = "oauth2"
authorization_url = "https://forge.example.net/oauth/authorize"
token_url = "https://forge.example.net/oauth/token"
userinfo_url = "https://forge.example.net/api/user"
id_field = "id"            # the stable account id, never a login or email
login_field = "username"
client_id = "acequia"
client_secret_file = "/run/credentials/acequia-coordinator.service/forge.secret"
```

## Trying it

```sh
sudo systemctl restart acequia-coordinator
sudo env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator join-link
acequia sign-in --provider github '<join link>'     # on a node
```

The app's join screen lists the providers of the network a link names.
Errors reach the device as typed refusals (`NotAllowed`, `NoAccount`,
`ProviderFailed`); the coordinator logs the provider id and the reason,
never codes, tokens or emails.
