## Platforms

| Platform | Status | Assets |
|---|---|---|
| **Linux** (x86_64, aarch64) | Supported | `.deb`, `.rpm` and Arch `.pkg.tar.zst` for `acequia` (client), `acequia-node` and `acequia-coordinator` |
| **Android** | Supported | `acequia-*-android-universal.apk` works everywhere; the per-ABI APKs are smaller; the `.aab` is for the Play Store |
| **macOS** (Apple silicon) | **Preview** | `.pkg` for each product |
| **Windows** (x86_64) | **Preview** | `.msi` and `-setup.exe` for each product |
| **iOS** | Not available | none |

Preview builds are built, packaged and compile-checked, but have never run in production: the tunnel, routes, system DNS and service registration are untested there, posture reports only the client version, Windows refuses to be an exit node, and the Windows coordinator starts only with the explicit preview opt-in (`--preview`, `preview = true` or `ACEQUIA_COORDINATOR_PREVIEW=true`, see `docs/ops/install.md`). The install scripts print this notice on macOS and Windows. iOS does not compile until Freya stops depending on `rfd` there (`docs/upstream.md`).

{{SIGNING}}

## Install

One command picks the package for your system, checks it against `SHA256SUMS` and installs it; the services start on their own:

```sh
curl -fsSL https://github.com/{{REPO}}/releases/download/{{TAG}}/install.sh | sh                    # desktop client (app + service)
curl -fsSL https://github.com/{{REPO}}/releases/download/{{TAG}}/install.sh | sh -s -- node        # headless node for servers
curl -fsSL https://github.com/{{REPO}}/releases/download/{{TAG}}/install.sh | sh -s -- coordinator # coordinator
```

Windows (preview, PowerShell): `iwr https://github.com/{{REPO}}/releases/download/{{TAG}}/install.ps1 -OutFile install.ps1; .\install.ps1 client` (or `node`, `coordinator`).

Containers, x86_64 and aarch64 Linux: `ghcr.io/sergioribera/acequia-coordinator` and `ghcr.io/sergioribera/acequia-node`, tagged with the version (`docs/ops/containers.md`).

A new coordinator creates its organization on first start; `sudo cat /var/lib/acequia-coordinator/setup-link` (or `acequia-coordinator setup-link` with the service's environment) shows the first owner's invite. A node then joins with `acequia login '<link>'`.

`SHA256SUMS` lists every file's checksum (`sha256sum -c SHA256SUMS --ignore-missing`). The `.cdx.json` files are the CycloneDX SBOM of each product. How to check signatures, provenance and SBOMs: `docs/ops/verify-release.md`.
