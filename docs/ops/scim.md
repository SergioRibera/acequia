# People and groups from an identity provider (SCIM)

An identity provider (Okta, Microsoft Entra ID, Authentik or any SCIM 2.0
client) can create accounts, turn people off when they leave and say who is
in which group. The coordinator serves SCIM 2.0 at `<public_url>/scim/v2`.
It is off by default.

Turning it on is done in the coordinator's configuration. The rest can be done
on its command line, as shown here, or by an owner in the app: Admin,
Integrations, Directory. People admins and auditors see there what the
directory holds and did, and network admins its state. Neither the app nor
the command line changes what the directory manages.

> The server was tested with the requests Okta and Microsoft Entra ID
> document, not against their services. Try it with a few people first.

## Connecting

1. Turn it on and restart every replica. It is served by the same listener
   as invite links and the HTTP API, behind the same
   [TLS proxy](tls-proxy.md), which must pass `/scim/v2/`:

   ```toml
   [web]
   listen = "127.0.0.1:7480"
   public_url = "https://join.acme.example"

   [scim]
   enabled = true
   ```

2. Connect it. The token is shown once:

   ```console
   # acequia-coordinator scim connect okta
   url    https://join.acme.example/scim/v2
   token  aqs_...
   The token is not shown again.
   ```

3. Give the identity provider the URL and the token:

   | Provider | Where | Settings |
   |---|---|---|
   | Okta | An app integration with SCIM provisioning, authentication "HTTP Header" | Unique identifier `userName`; push new users, profile updates and groups |
   | Microsoft Entra ID | An enterprise application, Provisioning, Automatic | Tenant URL and Secret Token; keep `externalId` mapped to `objectId`, `userName` to the sign-in name |
   | Authentik | A SCIM provider as a backchannel of the application | URL and Token |

4. Check that it calls: `acequia-coordinator scim status` goes from
   `waiting for the first call` to `connected`.

One directory can be connected at a time.

## People

- **New people** get an account named after their `userName`. They have no
  device and no role; they join with an invite or by signing in.
- **People who already have an account** are never linked by themselves. When
  the contact address or the name of an account is the person's `userName`
  or address, the person waits, and what the directory says about them
  changes nothing:

  ```console
  # acequia-coordinator scim pending
  8c1f...  ana@acme.example  <account id>
  # acequia-coordinator scim link ana@acme.example       # the same person
  # acequia-coordinator scim separate ana@acme.example   # somebody else: a new account
  ```

  Look at who the account is before linking: from then on, the directory
  decides whether that account has access.
- **People turned off** (`active: false`) or deleted are
  [suspended](#suspended-people). With `--on-deactivate revoke` (or
  `scim on-deactivate revoke` later) their devices and invitations are
  revoked too, and only the account comes back. Accounts are never deleted.
- **Renames** rename the account while it has the name the directory gave it.

### Signing in as the account the directory made

People the directory creates sign in through a provider under
[`[[providers]]`](providers.md). The coordinator knows that both are the
same person only when the provider's account ids are the directory's
`externalId`. That is so in Okta:

```toml
[scim]
identity_provider = "okta"   # the id of the [[providers]] entry
```

Then people the directory creates are the ones who sign in, and people who
had signed in before are recognised without asking.

Do not set it for Microsoft Entra ID: its tokens name people by an id that
is different for each application. There, send people an invite, or they get
a second account when they sign in. The second account is not the
directory's, and turning the person off does not suspend it: with Entra ID,
keep [enrollment](configuration.md) by invite only, or review
`acequia-coordinator user list` when people leave.

## Groups

A group of the directory changes nothing until it is mapped:

```console
# acequia-coordinator scim groups
# acequia-coordinator scim map Engineering --to eng      # an existing group
# acequia-coordinator scim map Finance --new finance     # a new one
# acequia-coordinator scim map Everyone --ignore
```

- The people of the mapped group become **exactly** the directory's: whoever
  was in it and is not in the directory's group leaves it. Its devices and
  nested groups stay.
- Afterwards nobody else changes its people: the app, the HTTP API (`409
  managed_by_scim`) and `group add-user` refuse, and invitations and
  `enrollment.default_groups` skip it.
- `--none` unmaps it. Unmapping a group, or deleting it in the directory,
  leaves its people as they are.
- Each group is mapped from one directory group at most.

**Roles never come from the directory**, whatever its groups are called. But
rules name groups: whoever controls the directory decides who has the access
that rules give to mapped groups.

## Suspended people

A suspended person keeps the account, devices, groups and roles, and none of
it gives access: their devices leave everybody's network at once and are told
why, their API tokens answer 401, and they cannot sign in, add devices or
administer. Reactivating brings everything back as it was.

People can be suspended without a directory too: in the app, with
`acequia-coordinator user suspend` and `user reactivate`, or over the HTTP
API.

- **What the directory decides, administrators do not undo.** The app and the
  HTTP API refuse to suspend people the directory manages, and to reactivate
  those it keeps out.
- **The command line can**, so that a broken identity provider locks nobody
  out: `acequia-coordinator user reactivate ana`. It is written to the audit
  log. The directory repeating what it said before does not undo it; turning
  the person on and off again there does.
- **A suspension by the operator stays** when the directory lets the person
  in.
- **The last owner who is not suspended stays.** The call is answered `409`,
  and `scim events` shows it as `rejected`.
- Webhooks a suspended person created keep running, and invitations they sent
  admit nobody meanwhile.

## When it stops working

- **The token leaked, or is due:** `scim rotate` shows a new one; the previous
  one works for another hour.
- **`failing`:** the provider called five times in a row with a token that is
  no longer good, or once without a good call in the two hours after.
  Webhooks receive `scim.failing`. People stay as they were.
- **The provider made a mistake:** `scim events` lists what it did in the last
  90 days. `scim disconnect` stops it at once.
- **Disconnecting** deletes nothing. People and groups are administered here
  again, and administrators can reactivate whoever the directory had
  suspended; `scim disconnect --reactivate` lets all of them in.
  Reconnecting the same provider goes on with the same people and groups;
  connecting another one forgets what the first said, and its people wait to
  be linked.

## Erasing a person

[`user erase`](operations.md#erasing-a-person) removes what the directory
said about them too. Delete them in the identity provider first, or its next
synchronisation creates them again.

## What it accepts

| | |
|---|---|
| Resources | `/Users`, `/Groups`: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`; `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`: `GET` |
| Filters | `attribute eq "value"`: users by `id`, `externalId`, `userName`; groups by `id`, `externalId`, `displayName`. Others: `400 invalidFilter` |
| Attributes kept | `externalId`, `userName`, `displayName`, `name.givenName`, `name.familyName`, one address of `emails`, `active`; groups: `externalId`, `displayName`, `members`. Others are ignored |
| Pages | `startIndex` and `count`, 100 by default, 200 at most |
| Left out of a `PUT` | `active`, `externalId` and `members` stay as they were |
| Not supported | Bulk, sorting, ETags, passwords |
| Limits | 1 MiB per request, 100 000 people, 10 000 groups, 2 000 mapped; the rates of [`[scim]`](configuration.md) |
