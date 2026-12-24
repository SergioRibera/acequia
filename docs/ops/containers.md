# Running in containers

The coordinator and the headless node also come as container images for
x86_64 and aarch64 Linux. They are built by Nix (`nix/images.nix`) and hold
the program, the libraries it links, the CA certificates and, in the node,
`nft`: no shell and no package manager.

To build them yourself: `nix build .#acequia-coordinator-image` and
`nix build .#acequia-node-image`, then `docker load -i result`.
`scripts/image-test.sh` runs both with Docker on x86_64; Podman,
Kubernetes and aarch64 have not been tried.

| Image | Compressed | Runs as | Needs |
|---|---|---|---|
| `ghcr.io/sergioribera/acequia-coordinator` | 38 MB | uid 65532 | a volume, its UDP ports |
| `ghcr.io/sergioribera/acequia-node` | 32 MB | root in the container | a volume, `NET_ADMIN`, `/dev/net/tun` |

Tags are versions (`0.1.1`) and `latest`, the newest stable one. Name a
version in production.

## Coordinator

```yaml
services:
  coordinator:
    image: ghcr.io/sergioribera/acequia-coordinator:0.1.1
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    ports:
      - "7447:7447/udp"   # control
      - "7448:7448/udp"   # relay
    volumes:
      - coordinator:/var/lib/acequia-coordinator
      - ./config.toml:/etc/acequia-coordinator/config.toml:ro
volumes:
  coordinator:
```

`config.toml` is the one [install.md](install.md#before-the-first-start)
describes; set `[invite] endpoints` to the address devices reach from
outside. It must be readable by uid 65532, so keep the database password
out of it and in `ACEQUIA_COORDINATOR_DATABASE__URL`. Lists, such as the
endpoints, can only be given in the file.

The first owner's invite, and every other command:

```sh
docker compose exec coordinator /bin/acequia-coordinator setup-link
docker compose exec coordinator /bin/acequia-coordinator user list
```

**The volume holds the organization's keys, which nothing can recreate.**
Back it up as [backup.md](backup.md) describes. A bind mount instead of a
named volume must belong to uid 65532.

The web endpoint (`[web] listen`) has to listen on `0.0.0.0:7480` to be
reached from another container; publish it only through the TLS proxy
([tls-proxy.md](tls-proxy.md)).

## Node

```yaml
services:
  node:
    image: ghcr.io/sergioribera/acequia-node:0.1.1
    restart: unless-stopped
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    devices: [/dev/net/tun]
    security_opt: [no-new-privileges:true]
    volumes:
      - node:/var/lib/acequia-service
volumes:
  node:
```

Never `privileged`. Join once; the volume keeps the device's key and
identity when the container is replaced:

```sh
docker compose exec node /bin/acequia login 'acequia://join?…'
docker compose exec node /bin/acequia status
```

The node connects its own network namespace and no other:

- **Another container**: give it `network_mode: "service:node"`, and it
  shares the node's addresses and rules. What it listens on is reachable
  through the network.
- **The host itself**: install the package instead
  ([install.md](install.md#nodes)). `network_mode: host` would have the
  container change the host's routes and firewall; it has not been tried.

### As an exit node

`/proc/sys` is read-only in a container, so the engine has to turn
forwarding on:

```yaml
    environment:
      ACEQUIA_SERVICE_EXIT__ENABLED: "true"
    sysctls:
      net.ipv4.ip_forward: "1"
      net.ipv6.conf.all.forwarding: "1"
```

Other devices reach a container directly only through a published port, whose
public address it cannot see. Without this, its traffic goes through the
coordinator's relay and counts against the relay's budgets:

```yaml
    ports: ["7449:7449/udp"]
    environment:
      ACEQUIA_SERVICE_DATAPLANE__PORT: "7449"
      ACEQUIA_SERVICE_DATAPLANE__PUBLIC_ENDPOINT: "203.0.113.7:7449"
```

Then `acequia exit advertise --region <label>` in the container and
approve it as for any other node.

## Upgrading

Replace the image's tag and recreate the container; the order of
coordinators and devices is in [upgrade.md](upgrade.md). `acequia update`
only tells about new versions here: a container is replaced, not updated.

## Checking an image

```sh
gh attestation verify oci://ghcr.io/sergioribera/acequia-node:0.1.1 --repo SergioRibera/acequia
```

As for the other files of a release ([verify-release.md](verify-release.md)),
only when it was built while the repository is public.
