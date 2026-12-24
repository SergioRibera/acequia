# DNS blocks as rules

**Built on 2026-12-23**, with the five recommendations at the end. This is the
proposal as it was approved; what was built, and where it differs, is in
[docs/decisions/dns.md](../docs/decisions/dns.md#12-23-dns-blocks-are-rules).
Screens: [dns-rules.html](dns-rules.html), to open in a browser.

## The problem

A list applies to a whole group, all day, for ever. An administrator cannot
say:

- "Social networks are blocked for the office, Monday to Friday, 9 to 18."
- "Except for marketing."
- "Lucía needs this site until Friday."

Today the second takes another group, the first is not possible, and the
third means allowing the name for everyone and remembering to remove it.

## The idea

One more kind of rule, **DNS rule**, in the same place as access rules and
with the same life: who, what, when, on or off, approval, history, undo.

| Part | Values |
|---|---|
| Effect | Block or allow |
| Who | Everyone, groups, people, devices; "except" some of them. The selector access rules use. |
| What | Block lists, names (with their subdomains), or both |
| When | Always, or days and hours in a time zone. The editor access rules use. |
| Until | Never, or a date. Afterwards the rule stays, off, marked "Expired". |

### Which rule wins

The order has to be explained in one sentence, so there are no numbers to
sort:

1. A rule for a person or a device beats one for a group, which beats one for
   everyone.
2. Between two of the same level, **allow** beats **block**.

The second is what groups do today: a name allowed in one of a person's
groups is allowed. Access rules do the opposite, there a block always wins,
and the screen has to say so. An allowed name also stays allowed when public
encrypted DNS is blocked, unless the name is one of those servers.

"Why is this blocked?" already exists for devices; it would take a person and
a name, and answer with the rule and the list.

### Asks

Answering an ask for a name gets three choices instead of one:

- **Only for them, for a while** (1 hour, today, 7 days): the suggested one.
- **Only for them, always.**
- **For the whole group**, as today.

Each writes a normal rule, visible with the others.

## How it would work

- **Coordinator.** A table `dns_rules` with the rule as its editor sends it.
  For each device it works out which rules apply and sends the result:
  lists and names, each with its effect, level, hours and end. This is not
  Cedar: Cedar decides pairs of devices, and a filter of a million names is
  not a pair.
- **Device.** It evaluates hours and end by itself, with the time zone of the
  rule, so a closed laptop opens and closes on time without the coordinator.
  Answers given while a window is open carry a short lifetime (60 s at most).
- **Memory.** The filter keeps each list once, whatever number of rules name
  it, with a small table of what applies now. A phone's budget does not
  change.
- **Formats.** New variants at the end (`ServerMessage::DnsRules`,
  `Change::DnsRule*`, `AdminCall::DnsRules`); nothing existing changes. A
  device of an older version keeps receiving the group's lists as today, all
  day: **it blocks more, never less**. The rule's screen says how many
  devices that is.
- **From today's groups.** Every group with lists becomes a rule "Block, group,
  its lists, always", and its allowed names a rule "Allow". Nothing changes
  for people. Profiles turn into rules as well and stop existing as a thing
  apart; the command line keeps `dns-profile` as a way to write them.

## What it does not do

- **It is not a firewall.** It blocks names. An app with its own resolver, a
  personal VPN or an address typed by hand gets through. "Block public
  encrypted DNS" and the list of ways around it make it harder, not
  impossible.
- **It does not count hours of use** ("one hour of YouTube a day"): that needs
  watching what each person does, which acequia does not collect.
- **It does not see pages**, only names: `example.com/games` cannot be blocked
  alone.
- **It does not close connections** that are already open when a window
  starts. New lookups stop within a minute; a video may go on.
- **Changing the device's clock** moves its windows. The device could use the
  coordinator's time, received on each session: recommended.

## Order of work

| Step | What | Size |
|---|---|---|
| 1 | Rules with who, what and "until"; answering asks with them; migration of groups | Large |
| 2 | Hours | Medium |
| 3 | "Why is this blocked?" for a person and a name | Small |
| 4 | HTTP API | Small |

Step 1 alone solves "Lucía until Friday" and "except marketing".

## What was decided

Each as recommended.

1. **Build it, and with which first step?** Recommended: step 1, then 2.
2. **Allow beats block at the same level?** Recommended: yes, as today.
3. **Do profiles go away?** Recommended: yes; rules replace them, and two ways
   to say the same thing confuse.
4. **Rules inside "Rules", or inside "DNS filter"?** Recommended: "DNS filter".
   Someone looking for who reaches a server should not wade through lists of
   sites, and the two resolve conflicts the opposite way.
5. **May people admins answer asks with a temporary rule?** Recommended: no;
   network admins only, as for every rule.
