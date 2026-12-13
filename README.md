# acequia

Self-hosted, fully open source mesh VPN. Every device of your organization
joins one private network and reaches the others directly; who can reach what
is decided by policy over users, groups and devices. Includes exit nodes and
policy-driven DNS with per-group blocklists.

Status: design stage. See [docs/design.md](docs/design.md).

## Binaries

- `acequia-coordinator`: control plane you deploy on your own servers.
- `acequia`: client daemon for desktops, servers and mobile; `acequia --tray`
  runs the tray/UI.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
