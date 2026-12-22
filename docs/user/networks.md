# Several networks

One device can belong to up to ten organizations (saved networks), with
one active at a time. Each saved network has its own device key, identity
and preferences (exit node, DNS); switching takes a second or less and
keeps the same tunnel interface.

```sh
acequia network list                   # `*` marks the active one
acequia login --no-switch '<link>'     # add a network without switching
acequia network switch work            # name, domain or organization id
acequia network cancel                 # go back while a switch is under way
acequia network rename work "Day job"  # a local label, never sent
acequia network check work             # was a pending device approved?
acequia network remove old             # asks the organization to remove this device first
acequia network remove old --keep-device
```

A switch that would stop the exit node in use, or leave internet blocked
by the kill switch until the other network is up, asks for confirmation
(`--yes` on the command line). Names of dormant networks never leave the
device: the DNS stub answers them as not found and never forwards them.
A network waiting for approval, or for you to sign in again, is checked
every 15 minutes, or when you open the switcher. Switch to a network that
asks you to sign in to do it.

`acequia logout` forgets the active network (its key and identity) but
leaves the device listed by the organization; `network remove` also asks
the organization to revoke it.
