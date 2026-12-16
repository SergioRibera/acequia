# Release matrix: the single source of truth for what gets built where.
#
# `nix run .#matrix` serialises it into the JSON the release workflow fans
# out over, and `.#install-scripts` reads the file names of every system's
# bundles from it. Adding a platform, format or ABI here is the only change
# needed to ship it.
{
  # Desktop bundles, built by nix-bundle-app. Each system lists the formats
  # of the three products:
  #
  # - `client`: the acequia app, acequia-service and the command line;
  #   installing registers and starts the service.
  # - `node`: acequia-service and the command line for servers, no GUI.
  # - `coordinator`: acequia-coordinator; its service starts on install and
  #   creates the organization on first start.
  #
  # Only native installers ship: each registers the service, creates what
  # it needs and puts the commands on PATH. Archives and AppImages cannot,
  # and a `.dmg` / bare `.app` would leave the client without its service.
  #
  # macOS is Apple silicon only: nixpkgs 26.11 dropped x86_64-darwin.
  #
  # kind = "nix"   → built and bundled natively on `runner`.
  # kind = "cross" → cross-built from Linux on `runner` (nix/windows.nix).
  desktop =
    let
      linux = [
        "deb"
        "rpm"
        "archlinux"
      ];
      darwin = [ "pkg" ];
      windows = [
        "msi"
        "nsis"
      ];
    in
    {
      x86_64-linux = {
        kind = "nix";
        runner = "ubuntu-latest";
        client = linux;
        node = linux;
        coordinator = linux;
      };
      aarch64-linux = {
        kind = "nix";
        runner = "ubuntu-24.04-arm";
        client = linux;
        node = linux;
        coordinator = linux;
      };
      aarch64-darwin = {
        kind = "nix";
        runner = "macos-latest";
        client = darwin;
        node = darwin;
        coordinator = darwin;
      };
      x86_64-windows = {
        kind = "cross";
        runner = "ubuntu-latest";
        client = windows;
        node = windows;
        coordinator = windows;
      };
    };

  # Android: one APK per ABI plus a universal one (`-Pistmo.abis`), and the
  # Play Store bundle (`.aab`).
  android = {
    abis = [
      "arm64-v8a"
      "x86_64"
    ];
  };
}
