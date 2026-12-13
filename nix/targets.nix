# Release matrix: the single source of truth for what gets built where.
#
# `nix run .#matrix` serialises it into the JSON the release workflow fans
# out over. Adding a platform, format or ABI here is the only
# change needed to ship it.
{
  # Desktop bundles, built by nix-bundle-app. Each system lists the formats
  # of both products: `client` (acequia app + acequia-service, with the
  # service registered on install) and `server` (acequia-coordinator).
  #
  # kind = "nix"   → built and bundled natively on `runner`.
  # kind = "cross" → cross-built from Linux on `runner` (nix/windows.nix).
  desktop = {
    x86_64-linux = {
      kind = "nix";
      runner = "ubuntu-latest";
      client = [
        "appimage"
        "deb"
        "rpm"
        "tar.gz"
      ];
      server = [
        "deb"
        "rpm"
        "tar.gz"
      ];
    };
    aarch64-linux = {
      kind = "nix";
      runner = "ubuntu-24.04-arm";
      client = [
        "appimage"
        "deb"
        "rpm"
        "tar.gz"
      ];
      server = [
        "deb"
        "rpm"
        "tar.gz"
      ];
    };
    aarch64-darwin = {
      kind = "nix";
      runner = "macos-latest";
      # `pkg` is the macOS format that installs the launchd service.
      client = [
        "app"
        "dmg"
        "pkg"
        "tar.gz"
      ];
      server = [
        "pkg"
        "tar.gz"
      ];
    };
    x86_64-windows = {
      kind = "cross";
      runner = "ubuntu-latest";
      client = [
        "nsis"
        "msi"
        "zip"
      ];
      server = [
        "msi"
        "zip"
      ];
    };
  };

  # Android APKs: one per ABI plus a universal one (`-Pistmo.abis`).
  android = {
    abis = [
      "arm64-v8a"
      "x86_64"
    ];
  };
}
