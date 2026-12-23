# The web endpoint behind a TLS proxy

The coordinator's web endpoint (`[web] listen`) speaks plain HTTP and
relies on a reverse proxy for TLS. It serves:

| Path | What | Who reaches it |
|---|---|---|
| `GET /invite` | Page that hands the link in its fragment (`#v=1&…`, never sent to any server) to the app as `acequia://join?…` | anyone holding an https invite or join link |
| `GET /auth/callback` | Where identity providers send the browser back; the coordinator finishes the login and redirects to the app with a one-time code | browsers signing in |
| `/api/v1/…` | HTTP admin API for API tokens, when `[api] enabled` ([../api/README.md](../api/README.md)) | integrations |
| `/scim/v2/…` | SCIM 2.0 server for the organization's identity provider, when `[scim] enabled` ([scim.md](scim.md)) | the identity provider |
| `GET /healthz` | `ok` | your load balancer or monitoring |

Everything else answers 404. The node control protocol (UDP 7447) and the
relay (UDP 7448) do not go through the proxy. Metrics have their own
listener ([metrics.md](metrics.md)) and must never be proxied.

## Coordinator side

```toml
[invite]
web_host = "join.example.net"          # links get https://join.example.net/invite#…

[web]
listen = "127.0.0.1:7480"              # loopback: only the proxy on this host reaches it
public_url = "https://join.example.net"   # default: https://<invite.web_host>
trusted_proxies = ["127.0.0.1/32", "::1/128"]
forwarded_header = "x-forwarded-for"   # or "forwarded"
```

- `public_url` is the origin providers redirect to: register
  `https://join.example.net/auth/callback` at every provider.
- `trusted_proxies` lists the networks of the proxies in front of the
  listener. Only a request whose TCP peer is in that list has its client
  address taken from the forwarding header; the coordinator walks the
  header's hops from the nearest proxy outwards and takes the first address
  that is not a trusted proxy, so an address the client wrote itself is
  never believed. Token IP allowlists, the failed-authentication limit and
  the API activity log use that address.
- `forwarded_header` names the **one** header the proxy writes. The other
  is ignored, because proxies pass a client's own `Forwarded` (or
  `X-Forwarded-For`) through unchanged; reading both let a client claim
  any address (decision log, rejected paths, 2026-12-16).
- With the proxy on another host, listen on a private address and list
  that host only (`trusted_proxies = ["10.0.0.5/32"]`). Never list a
  network that clients sit in.

## What the proxy must do

1. Terminate TLS with a valid certificate for the web host.
2. Forward only `/invite`, `/auth/callback`, `/api/v1/` and, with a
   directory connected, `/scim/v2/` (and `/healthz` if you probe through it);
   answer everything else itself. Leave out what you do not use.
3. Set (or append to) the header named by `forwarded_header`, and nothing
   that lets a client choose it unseen.
4. Send `Strict-Transport-Security`; the coordinator cannot, since it does
   not know it is behind TLS. Only add `includeSubDomains` or `preload` if
   every subdomain serves https.
5. Keep query strings of `/auth/callback` out of access logs: they carry
   the provider's authorization code (single use, useless without the
   coordinator's PKCE verifier, but still a credential in transit).
6. Allow request bodies of 64 KiB (the API's limit), and of 1 MiB under
   `/scim/v2/`; nothing larger is needed.

The coordinator already sends `Cache-Control: no-store`,
`Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY` and a content security policy on every answer;
leave them alone.

## Caddy

```caddyfile
join.example.net {
	header Strict-Transport-Security "max-age=63072000"

	@acequia path /invite /auth/callback /api/v1/* /scim/v2/*
	handle @acequia {
		# Caddy replaces X-Forwarded-For with the client's address unless
		# the client is one of its own trusted_proxies.
		reverse_proxy 127.0.0.1:7480
	}
	handle {
		respond 404
	}

	log {
		output file /var/log/caddy/join.log
		format filter {
			request>uri query {
				delete code
				delete state
			}
		}
	}
}
```

Caddy obtains and renews the certificate itself.

## nginx

```nginx
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name join.example.net;

    ssl_certificate     /etc/letsencrypt/live/join.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/join.example.net/privkey.pem;

    add_header Strict-Transport-Security "max-age=63072000" always;
    client_max_body_size 64k;

    proxy_set_header Host $host;
    # Set, not appended: the client's own header is dropped.
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Forwarded "";

    location = /invite        { proxy_pass http://127.0.0.1:7480; }
    location = /auth/callback { proxy_pass http://127.0.0.1:7480; access_log off; }
    location /api/v1/         { proxy_pass http://127.0.0.1:7480; }
    location /scim/v2/        { proxy_pass http://127.0.0.1:7480; client_max_body_size 1m; }
    location /                { return 404; }
}

server {
    listen 80;
    listen [::]:80;
    server_name join.example.net;
    return 301 https://$host$request_uri;
}
```

## Traefik

Static configuration: Traefik drops `X-Forwarded-*` headers from clients
that are not in `forwardedHeaders.trustedIPs` and writes its own, so leave
that list empty on the public entry point.

```yaml
# traefik.yml
entryPoints:
  websecure:
    address: ":443"
certificatesResolvers:
  le:
    acme:
      email: admin@example.net
      storage: /var/lib/traefik/acme.json
      tlsChallenge: {}
providers:
  file:
    filename: /etc/traefik/acequia.yml
```

```yaml
# /etc/traefik/acequia.yml
http:
  routers:
    acequia:
      rule: "Host(`join.example.net`) && (Path(`/invite`) || Path(`/auth/callback`) || PathPrefix(`/api/v1/`) || PathPrefix(`/scim/v2/`))"
      entryPoints: [websecure]
      tls:
        certResolver: le
      middlewares: [acequia-hsts]
      service: acequia
  middlewares:
    acequia-hsts:
      headers:
        stsSeconds: 63072000
  services:
    acequia:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:7480"
```

Other paths on the host match no router and get Traefik's 404. Traefik's
access log is off by default; if you turn it on, drop the query string
(`accessLog.fields.names.RequestPath: drop`, or filter it in a pipeline).

## Checking it

```sh
curl -sI https://join.example.net/healthz      # 404 unless you forward it
curl -s  https://join.example.net/invite | head -n 3
curl -sI https://join.example.net/metrics      # must be 404
curl -s -H 'Authorization: Bearer x' https://join.example.net/api/v1/whoami
# 401 when [api] enabled, 404 otherwise
```

With `[api] enabled`, make one call with a token that has an IP allowlist
from an address outside it: it must be refused, which shows the
coordinator sees the real client address and not the proxy's.
