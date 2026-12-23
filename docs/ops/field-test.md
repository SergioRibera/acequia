# Testing on real networks

Every automatic test runs on simulated networks. Before people depend on a
network, and after changing providers or routers, measure it where it will
be used. Two people and an afternoon are enough.

## What you need

- A coordinator on a public address ([install.md](install.md)), checked with
  `acequia-coordinator doctor`.
- A Linux computer to measure from, with the client or the node installed
  and `iperf3`.
- At least one other device on another network. For speeds it has to run
  `iperf3 -s`, so a computer; a phone can be pinged only.
- A rule that lets the first reach the second.

## Measuring

`scripts/field-test.sh`, from the source tree, needs nothing else:

```sh
acequia down && acequia up     # so the first packet has to open a session
scripts/field-test.sh --label "home fibre to 4G" --iperf db.corp.example db
scripts/field-test.sh --label "Wi-Fi to 4G and back" --watch 120 db
```

Each run is appended to `field-test.md`: the label, the date and numbers,
without addresses or names, so it can be shared. With `--watch`, change
networks on either device while it runs.

## What to try

| # | One end | Other end | What it shows |
|---|---|---|---|
| 1 | Home, cable or fibre | Another home | The usual case: direct |
| 2 | Same Wi-Fi | Same Wi-Fi | Never through the relay |
| 3 | Home | Phone on 4G or 5G | The operator's NAT |
| 4 | Phone on 4G | Phone or laptop on another operator's 4G | Two hard NATs: often relayed |
| 5 | Office or university | Home | A firewall that filters UDP |
| 6 | Hotel, café or airport | Home | Captive portal, poor Wi-Fi |
| 7 | A network with IPv6 only | Home | NAT64 |
| 8 | Phone moving from Wi-Fi to mobile data and back | Home | Recovery, with `--watch` |
| 9 | Laptop asleep for ten minutes | Home | Recovery, with `--watch` |
| 10 | Any, uploading | Any | Small packets under load, with `--iperf` |

## What to expect

These are the results in the laboratory, over a path of 40 ms. Real
networks add their own delay; differences much larger than these are worth
reporting.

| Measurement | Laboratory | Look into it when |
|---|---|---|
| First packet, direct | 0.1 s | over 1 s |
| First packet, only the relay works | 0.4 s | over 2 s |
| "30 s later" | direct | relayed in cases 1, 2 or 8 |
| Median compared with a plain `ping` of the same path | under 1 ms more | over 5 ms more |
| Interruption when a path dies | 4 s | over 10 s |
| Median during an upload | as without it, or a few ms more | over 50 ms more |

Relayed is not broken: traffic stays encrypted between the two devices, but
it takes a longer way and shares the relay's budget
([configuration.md](configuration.md)).

If nothing works from one network, that network probably blocks UDP. acequia
has no fallback over TCP: such a network cannot be used today.

## Battery and data of a phone

On an Android phone with USB debugging, charged to 100 %, for one working
day of normal use:

```sh
adb shell dumpsys batterystats --reset     # then unplug it
# the next day, before charging
adb shell dumpsys batterystats --charged rs.sergioribera.acequia > battery.txt
adb shell dumpsys netstats detail > data.txt
```

Note the hours unplugged, the share of `rs.sergioribera.acequia` in
Settings > Battery, and how long the screen was on. Repeat a day with
acequia disconnected: only the difference means something. These two files
name other apps and networks of the phone; do not publish them.

On the same phone, check once: the notification's disconnect button, the
connection after a restart, an exit node, and closing the app while
connected.

## Reporting

Attach `field-test.md` and a diagnostics report of both devices
(`acequia diagnostics -o report.txt`) taken while the problem is there.
