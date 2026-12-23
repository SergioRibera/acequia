# Exit nodes

An exit node is a device of the organization that forwards other members'
internet traffic, like a classic VPN server. Which exit nodes you may use
is decided by the organization's access rules ("internet through …").

## Using one

App: the Red tab, exit node row, pick one. Command line:

```sh
acequia exit list          # the exit nodes your rules allow, online or not
acequia exit use fra-1     # name or id
acequia exit off
```

While an exit node is in use the tunnel holds the default route, DNS goes
to the exit node, and the service's own connections (to the coordinator
and the relay) bypass the tunnel per socket. Mesh traffic still goes
straight to its peers. When the exit node goes away, traffic goes direct
again, unless the service's kill switch is on (`[exit] kill_switch =
true` in `/etc/acequia-service/config.toml`), which blocks internet
traffic until it is back. On Linux with strict reverse path filtering,
set `[exit] loosen_rp_filter = true` or the coordinator connection breaks
while an exit node is in use (the service warns).

### The network you are connected to

Public addresses always go through the exit node, whatever the Wi-Fi or
cable network you are on claims as its own. Its private addresses
(printers, file servers, the router) stay reachable directly by default.
Switch it off on a network you do not trust: "Access to my local network"
on the exit node screen, or

```sh
acequia exit local-network          # how it is now
acequia exit local-network false    # everything goes through the exit node
```

The choice holds for every saved network until you change it. With it off on
Linux, the private ranges of containers and virtual machines on the computer
go through the exit node too, so they stop being reachable meanwhile. Phones
have no such switch: their system sends everything into the tunnel.

## Offering one (Linux; macOS preview)

On the server that will forward:

```toml
# /etc/acequia-service/config.toml
[exit]
enabled = true
# allowed_private = ["192.168.1.0/24"]   # its LAN, if users may reach it
```

```sh
sudo systemctl restart acequia-service
acequia exit advertise --region fra
```

A network admin approves it (`acequia-coordinator exit approve <device>`,
or the app), and a rule grants "internet through" it to a group. The
service turns on IP forwarding and source NAT for exactly the users the
coordinator lists, only towards public addresses (plus `allowed_private`),
at most `max_flows_per_user` connections each, and answers their DNS.
Users never reach the exit node's own other addresses or networks through
it. Windows refuses `exit.enabled` (its NAT has none of these guards). On
macOS (a preview platform) exit serving through `pf` is built but has
never run; using an exit node from a Mac or Windows client is untested
too ([../ops/install.md](../ops/install.md#platform-status)).
`acequia exit withdraw` stops offering it.
