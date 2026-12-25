# Administering a network

Administration happens in the app (the Admin tab, shown to people who hold
a role) or with `acequia admin …` on a device you operate. Both act as
that device's owner and the coordinator checks that person's roles on
every call. The coordinator's own command line (`acequia-coordinator …`,
root on the coordinator host) acts as the operator: it bypasses roles and
approvals, and is meant for setup and emergencies.

## Roles

| Role | May |
|---|---|
| Owner (Propietario) | everything, including roles, organization settings, API tokens and webhooks |
| Network admin (Admin de red) | access rules, DNS rules and lists, exit nodes, shares, restore and undo |
| People admin (Admin de personas) | users, groups, invitations, devices and memberships of people without roles |
| Auditor | read everything |

Every role can read. A change made as a role that has more than one
member becomes a **request** another member of that role (or an owner)
approves; nobody approves their own. The first owner is the user `owner`
of the coordinator's first invite ([../ops/install.md](../ops/install.md));
more: `acequia-coordinator role add <user> owner`.

## Access rules

Nothing is reachable until a rule allows it. A rule says who (an
organization, groups, users or devices, with exceptions) may reach what
(the same, plus "their own devices" or "the internet through an exit
node"), optionally on given ports, at given times, and only from devices
meeting posture checks (disk encryption, firewall, an up-to-date OS,
screen lock, a minimum client version). A block rule wins over every
allow.

```sh
acequia admin rules
acequia admin preview create --name "devs to staging" --who group:devs --to group:staging --port tcp:22 --port tcp:443
acequia admin submit --note "release work" create --name "devs to staging" --who group:devs --to group:staging --port tcp:22
acequia admin requests --box to-approve
acequia admin request <id>
acequia admin approve <id>
acequia admin explain laptop-ana db-1 --port tcp:5432
```

`preview` shows who gains and loses access and how many devices get a new
netmap before anything is applied. Every applied change is a policy
version in the history, with author, approver and impact; undo and
restore are changes too.

## People and devices

- **Invite**: the app's Invitations screen, or
  `acequia-coordinator invite create --name ana --group devs --qr`. The
  link is shown once; it expires after a week and registers one device by
  default. `--approval` makes the devices it registers wait for an admin.
- **Approve or reject** waiting devices: the app's approvals screen, or
  `acequia-coordinator device pending|approve|reject`.
- **Revoke** a device (it leaves every netmap at once, its sessions end):
  the app, or `acequia-coordinator device revoke <device>`.
- **Have people sign in again** (owners, off by default): the app's Admin
  tab, "Signing in again", or

  ```sh
  acequia-coordinator reauth set --days 90 --warning-days 7 \
    --exempt-group servers
  acequia-coordinator reauth show      # the setting and who is due
  acequia-coordinator reauth off       # expired devices return
  ```

  With several owners, a change made in the app waits for another one.
  A device past its date loses its access and keeps its registration; it
  returns with the same name, address, groups and rules.

  | Device of | What happens |
  |---|---|
  | Someone who signs in with a provider | They are told days before, and sign in again before or after the date. Only their own account counts. |
  | A guest, or someone added by hand | Never expires, unless you turn "They expire too" on (`--without-provider admin`): then a people admin renews it. |
  | A server nobody sits at | Put it in an exempt group (`--exempt-group`) or exempt it by name (`--exempt-device`). |
  | An owner | Expires like the others, but one device of an owner always keeps its access, so someone can still change this. |

  No device expires before the whole warning has passed, even when you turn
  this on for devices that are years old. The warning also runs while a
  device is off, so one that was away may find its access already expired.
- **Renew** a device yourself: tap it on that screen, or
  `acequia-coordinator device renew <device>`.
- **Groups**: `acequia-coordinator group add|add-user|nest …`; rules
  refer to groups, so membership is how access follows people.
- **Lock the connection on** for members (owners): the organization
  settings, or `acequia-coordinator settings set --lock-connection true`.

## Exit nodes and DNS

A device offers itself as an exit node (`acequia exit advertise`), a
network admin approves it, and a rule grants the internet through it
([exit-nodes.md](exit-nodes.md)).

**Block lists** say which names the network's DNS does not answer. Owners and
network admins manage them in Admin, DNS filter:

1. **Add a list** with the plus button: a public one (ads, threats, social
   networks, adult content, gambling, ways around the filter), one from an
   `https://` address, or a text file of up to 16 MB. The file can hold one
   domain per line, a hosts file or ad blocker rules.
2. Say **why it blocks**, whether people are **told when it blocks**, and
   whether they **may ask to unblock**. Notifications suit lists like social
   networks; with ads they would not stop.
3. **Write a rule** that uses the list. A list no rule names blocks nothing.

**DNS rules** say who gets what blocked. In Admin, DNS filter, the plus
button opens one:

- **Block or allow** lists, names with their subdomains, or both. A block can
  also cover public encrypted DNS.
- **Who**: everyone, groups, people or devices, and **Except** for those it
  leaves out.
- **When**: always, or on some days and hours of a time zone you choose. The
  hours do not depend on where each device is.
- **Until**: no end, one hour, today, 7 days or a date. When it ends, the rule
  stays in the list, off and marked as expired.
- **Notify when blocking**, for a block that names sites itself: the person
  gets a notification when one of them is blocked. Off unless you switch it
  on. Lists have their own switch, on the list.

When two rules disagree about a name, the one closest to the person wins: a
rule for a person or a device beats one for a group, and that one beats one
for everyone. Between two as close, the one that allows wins. (Access rules
are the other way round: there, a block always wins.)

**Filter always on** is for owners: the people, groups or devices chosen
there, or everyone, cannot turn the DNS filter off, and it turns on where it
was off. They see the switch locked and why. It covers less than it seems:

- On a computer, whoever administers the machine can still turn it off.
- Disconnecting from the network turns the filter off too. Use the
  connection lock, in the organization's settings, to keep people connected.
- A browser with its own encrypted DNS goes around it, unless a rule blocks
  public encrypted DNS.
- Devices with a version before 0.1.4 do not apply it.

**Why is it blocked?** takes a person or device and a name, and answers with
the rule and the list that decide, and the other rules that name it.

Changes are in the history, can be undone, and wait for a second
administrator where the network asks for one. Lists from an address are
checked every day; if one stops working, the last good version stays in use.

Good to know:

- What is already open when a block starts may go on for a while; new lookups
  stop within a minute.
- Rules do not count time of use, such as one hour of videos a day.
- Blocking is by name, not by address or app. A person with their own VPN or
  encrypted DNS gets around it: switch on **Block public encrypted DNS** and
  add the list of ways around the filter to make that harder.
- A phone holds about a million names. Prefer the "mini" lists there.
- A blocked site shows the browser's own error. acequia tells about it with a
  notification, where the rule or the list asks for one: on phones while the
  VPN is on, on computers while the app is running. It does not open other
  people's encrypted pages to show a message.

## Integrations

Owners create API tokens and webhooks from the app (Integraciones).
Tokens call `https://<web host>/api/v1` ([../api/README.md](../api/README.md));
webhooks deliver signed events, by default identifiers only.

## What members ask for

Members can ask for a device they cannot reach, or for a name the DNS filter
blocked, with a reason if they want to give one. Owners and network admins get
a notice and find the requests under Admin, Member requests:

- For a device, **Create rule** opens a rule with the person and the device
  already filled in. Mark the request as done once the rule is applied.
- For a name, allow it **only for that person for a while** (one hour, today
  or 7 days), only for them always, or for a whole group. Each choice writes a
  DNS rule you can see, change or turn off later. If the change needs
  approval, the request stays open until you mark it as done.
- **Reject** sends the reason you write.

A request changes no access by itself. People see their requests and the
answers under Settings, My requests. Each person can send 20 a day.
