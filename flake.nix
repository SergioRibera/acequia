{
  description = "acequia: Self-hosted, open source mesh VPN with policy-driven access and DNS filtering";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nix-bundle-app = {
      url = "github:SergioRibera/nix-bundle-app";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      flake-utils,
      rust-overlay,
      nix-bundle-app,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            (import rust-overlay)
            nix-bundle-app.overlays.default
          ];
        };
        lib = pkgs.lib;
        # Same toolchain and targets as rustup users get from rust-toolchain.toml.
        toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
        targets = import ./nix/targets.nix;

        # What the release workflow fans out over (`nix run .#matrix`).
        matrix =
          let
            entries = lib.mapAttrsToList (system: t: t // { inherit system; }) targets.desktop;
          in
          builtins.toJSON {
            nix = map (t: { inherit (t) system runner; }) (builtins.filter (t: t.kind == "nix") entries);
            cross = map (t: { inherit (t) system runner; }) (builtins.filter (t: t.kind == "cross") entries);
            android.abis = lib.concatStringsSep "," targets.android.abis;
          };

        products = import ./nix/package.nix { inherit pkgs lib; };
        inherit (products) version;

        # The app identity lives in istmo.toml, like on Android and iOS.
        manifest = (builtins.fromTOML (builtins.readFile ./istmo.toml)).app;
        icon = manifest.icon.desktop or manifest.icon.image or null;

        common = {
          inherit version;
          license = "MIT OR Apache-2.0";
          maintainer = "Sergio Ribera <contact@sergioribera.rs>";
          homepage = "https://github.com/SergioRibera/acequia";
          downloadUrl = "https://github.com/SergioRibera/acequia/releases/download/v${version}";
        }
        // lib.optionalAttrs (icon != null) { icon = ./. + "/${icon}"; };

        # Where a bundled binary lives once installed. Linux and Windows
        # bundles take unix-style paths (Windows keeps the basename); the
        # macOS `.pkg` installs the `.app` under /Applications.
        installedBin =
          {
            name,
            displayName,
            target,
          }:
          bin:
          if (target.os or (if pkgs.stdenv.hostPlatform.isDarwin then "darwin" else "linux")) == "darwin" then
            "/Applications/${displayName}.app/Contents/MacOS/${bin}"
          else
            "/opt/${name}/bin/${bin}";

        # Client: the app (UI/tray) plus the privileged service that owns the
        # tunnel, routes, packet filter and DNS stub. Installing the bundle
        # registers the service (systemd / launchd / Windows service).
        clientInfo =
          target:
          let
            id = {
              name = products.client.pname;
              displayName = manifest.name;
              inherit target;
            };
          in
          common
          // {
            inherit (id) name displayName;
            description = "Self-hosted, open source mesh VPN with policy-driven access and DNS filtering";
            # One line: deb Description, rpm Summary, AppStream summary.
            summary = "Self-hosted, open source mesh VPN with policy-driven access and DNS filtering";
            bundleId = manifest.id;
            # `[[app.url_scheme]]` of istmo.toml: x-scheme-handler in the
            # desktop entry, CFBundleURLTypes, the Windows URL protocol key.
            urlSchemes = map (s: {
              inherit (s) scheme;
              name = s.name or manifest.name;
            }) (manifest.url_scheme or [ ]);
            desktopEntries = [
              {
                name = manifest.name;
                # Named after the bundle id: Wayland matches the window's app
                # id against it.
                fileName = manifest.id;
                # `%U`: invite links (`acequia://…`) arrive as arguments.
                exec = "${installedBin id "acequia"} %U";
                categories = [
                  "Network"
                  "Utility"
                ];
              }
            ];
            services = [
              {
                name = "acequia-service";
                description = "acequia client service: tunnel, routes, packet filter and DNS";
                exec = installedBin id "acequia-service";
                # READY=1 once the IPC endpoint serves and, when the node is
                # up with a held netmap, the tunnel is configured (istmo's
                # ServiceHost with explicit readiness).
                type = "notify";
                restart = "on-failure";
                startAtBoot = true;
                # Root by design (TUN, routes, system DNS). The XDG
                # variables point istmo's paths at the systemd-managed
                # directories: state (device key, identity, netmap) in
                # /var/lib/acequia-service, downloaded blocklists in
                # /var/cache/acequia-service, configuration in
                # /etc/acequia-service.
                systemd.serviceOverrides = {
                  StateDirectory = "acequia-service";
                  StateDirectoryMode = "0700";
                  CacheDirectory = "acequia-service";
                  ConfigurationDirectory = "acequia-service";
                  Environment = [
                    "XDG_DATA_HOME=/var/lib/acequia-service"
                    "XDG_STATE_HOME=/var/lib/acequia-service"
                    "XDG_CACHE_HOME=/var/cache/acequia-service"
                    "XDG_CONFIG_HOME=/etc/acequia-service"
                  ];
                  UMask = "0077";
                };
                windows.displayName = "Acequia Service";
              }
            ];
          };

        # Server: the coordinator ("head"), control plane and mesh member.
        serverInfo =
          target:
          let
            id = {
              name = products.server.pname;
              displayName = "${manifest.name} Coordinator";
              inherit target;
            };
          in
          common
          // {
            inherit (id) name displayName;
            description = "acequia coordinator: control plane and mesh node for a self-hosted acequia network";
            # One line: deb Description, rpm Summary, AppStream summary.
            summary = "acequia coordinator: control plane and mesh node for a self-hosted acequia network";
            bundleId = "${manifest.id}.coordinator";
            services = [
              {
                name = "acequia-coordinator";
                description = "acequia coordinator";
                exec = "${installedBin id "acequia-coordinator"} serve";
                # `serve` reports READY=1 once its listener is bound
                # (istmo's ServiceHost with explicit readiness).
                type = "notify";
                restart = "always";
                startAtBoot = true;
                # It binds its public listeners on start.
                after = [ "network-online.target" ];
                wants = [ "network-online.target" ];
                # systemd: a transient unprivileged user holding only what a
                # mesh node needs: CAP_NET_ADMIN for its TUN device, addresses
                # and routes, CAP_NET_BIND_SERVICE for ports below 1024.
                # State (database, keys) lives in /var/lib/acequia-coordinator,
                # configuration in /etc/acequia-coordinator, logs in
                # /var/log/acequia-coordinator; the XDG variables point istmo's
                # path resolution at them.
                systemd.serviceOverrides = {
                  DynamicUser = true;
                  StateDirectory = "acequia-coordinator";
                  StateDirectoryMode = "0700";
                  CacheDirectory = "acequia-coordinator";
                  ConfigurationDirectory = "acequia-coordinator";
                  LogsDirectory = "acequia-coordinator";
                  Environment = [
                    "XDG_DATA_HOME=/var/lib/acequia-coordinator"
                    "XDG_STATE_HOME=/var/lib/acequia-coordinator"
                    "XDG_CACHE_HOME=/var/cache/acequia-coordinator"
                    "XDG_CONFIG_HOME=/etc/acequia-coordinator"
                  ];
                  UMask = "0077";
                  AmbientCapabilities = [
                    "CAP_NET_ADMIN"
                    "CAP_NET_BIND_SERVICE"
                  ];
                  CapabilityBoundingSet = [
                    "CAP_NET_ADMIN"
                    "CAP_NET_BIND_SERVICE"
                  ];
                  NoNewPrivileges = true;
                  # /dev/net/tun on top of the pseudo devices (/dev/null,
                  # /dev/urandom, ...); PrivateDevices would hide it.
                  DeviceAllow = "/dev/net/tun rw";
                  ProtectSystem = "strict";
                  ProtectHome = true;
                  PrivateTmp = true;
                  ProtectKernelTunables = true;
                  ProtectKernelModules = true;
                  ProtectKernelLogs = true;
                  ProtectControlGroups = true;
                  ProtectClock = true;
                  ProtectHostname = true;
                  ProtectProc = "invisible";
                  # Netlink configures the TUN link, its addresses and routes.
                  RestrictAddressFamilies = [
                    "AF_INET"
                    "AF_INET6"
                    "AF_NETLINK"
                    "AF_UNIX"
                  ];
                  RestrictNamespaces = true;
                  RestrictRealtime = true;
                  RestrictSUIDSGID = true;
                  LockPersonality = true;
                  MemoryDenyWriteExecute = true;
                  SystemCallArchitectures = "native";
                  SystemCallFilter = "@system-service";
                  SystemCallErrorNumber = "EPERM";
                };
                # launchd: root. utun interfaces and the routing socket need
                # root unless the tunnel runs as a NetworkExtension, which a
                # headless server daemon cannot host.
                # Windows: LocalSystem. Creating the Wintun adapter needs
                # administrator rights, which virtual service accounts
                # (NT SERVICE\...) and LocalService lack.
                windows = {
                  displayName = "Acequia Coordinator";
                  account = "LocalSystem";
                };
              }
            ];
          };

        bundler = pkgs.nixBundleApp;
        # `tar.gz` → `tar_gz`: keeps attr names CLI-friendly (`.#client-bundle-tar_gz`).
        attrOf = format: lib.replaceStrings [ "." ] [ "_" ] format;
        mkBundles =
          {
            product,
            drv,
            info,
            formats,
            target ? null,
          }:
          lib.listToAttrs (
            map (
              format:
              lib.nameValuePair "${product}-bundle-${attrOf format}" (
                bundler.bundle {
                  inherit drv format target;
                  # An AppImage cannot register a service: it ships the
                  # binaries and the user starts the service by hand.
                  info = if format == "appimage" then removeAttrs info [ "services" ] else info;
                }
              )
            ) formats
          );
        # Both products for one target, plus a link farm the release workflow
        # stages in one go.
        mkTargetBundles =
          {
            name,
            client,
            server,
            target ? null,
          }:
          let
            built =
              mkBundles {
                product = "client";
                inherit (client) drv;
                info = clientInfo target;
                formats = client.formats;
                inherit target;
              }
              // mkBundles {
                product = "server";
                inherit (server) drv;
                info = serverInfo target;
                formats = server.formats;
                inherit target;
              };
          in
          built
          // {
            ${name} = pkgs.linkFarm "acequia-${version}-${system}-bundles" (
              lib.mapAttrsToList (name: path: { inherit name path; }) built
            );
          };

        nativeTarget = targets.desktop.${system} or null;
        nativeBundles =
          lib.optionalAttrs (nativeTarget != null && nativeTarget.kind == "nix")
            (mkTargetBundles {
              name = "bundles";
              client = {
                drv = products.client.unwrapped;
                formats = nativeTarget.client;
              };
              server = {
                drv = products.server.unwrapped;
                formats = nativeTarget.server;
              };
            });

        # Windows, cross-built from Linux (nix/windows.nix): `.#windows-bundles`.
        windowsTarget = targets.desktop.x86_64-windows or null;
        windowsDrv =
          { pname, bins }:
          import ./nix/windows.nix {
            inherit
              pkgs
              lib
              version
              pname
              bins
              ;
            inherit (products) src lockFile;
          };
        windowsBundles = lib.optionalAttrs (system == "x86_64-linux" && windowsTarget != null) (
          let
            client = windowsDrv { inherit (products.client) pname bins; };
            server = windowsDrv { inherit (products.server) pname bins; };
          in
          {
            acequia-windows = client;
            acequia-coordinator-windows = server;
          }
          // lib.mapAttrs' (name: value: lib.nameValuePair "windows-${name}" value) (mkTargetBundles {
            name = "bundles";
            client = {
              drv = client;
              formats = windowsTarget.client;
            };
            server = {
              drv = server;
              formats = windowsTarget.server;
            };
            target = {
              arch = "x86_64";
              os = "windows";
            };
          })
        );
      in
      rec {
        packages = {
          default = products.client.wrapped;
          acequia = products.client.wrapped;
          acequia-unwrapped = products.client.unwrapped;
          acequia-coordinator = products.server.wrapped;
        }
        // nativeBundles
        // windowsBundles;

        apps.matrix = {
          type = "app";
          program = toString (pkgs.writeShellScript "matrix" "echo '${matrix}'");
        };

        # Devshell: Rust toolchain and cargo tooling, the desktop shell's
        # wayland/x11 libraries, the databases the coordinator supports and
        # the tools zudp's tunnel benchmark compares against.
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            toolchain
            rust-analyzer
            just
            cargo-nextest
            cargo-deny
            typos
            pkg-config
            libGL
            wayland
            libxkbcommon
            libX11
            libXcursor
            libXrandr
            libXi
            # Skia text rendering of the Freya UI.
            fontconfig
            freetype
            # Coordinator storage backends.
            sqlite
            postgresql
            # Network debugging and tunnel benchmarks.
            iperf3
            iproute2
            # Exit-node forwarding (istmo's Forwarding) in the namespace tests.
            nftables
            iptables
            wireguard-tools
            wireguard-go
            boringtun
            # Android tooling normally comes from Android Studio / a Docker image.
            # iOS builds require Xcode + xcodegen on a macOS host.
          ];
          LD_LIBRARY_PATH = lib.makeLibraryPath (
            with pkgs;
            [
              libGL
              vulkan-loader
              wayland
              libxkbcommon
              libX11
              libXcursor
              libXrandr
              libXi
              fontconfig
              freetype
            ]
          );
        };

        # Android: the default shell plus the SDK (platform 34, its
        # android.jar, which the build script of Freya's `mundy` reads), the
        # NDK, a JDK and Gradle, so `just build-android` and the Android
        # clippy run without Android Studio. The SDK is unfree; its license
        # is accepted here for this shell only.
        devShells.android =
          let
            androidPkgs = import nixpkgs {
              inherit system;
              config = {
                allowUnfree = true;
                android_sdk.accept_license = true;
              };
            };
            android = androidPkgs.androidenv.composeAndroidPackages {
              platformVersions = [ "34" ];
              buildToolsVersions = [ "34.0.0" ];
              includeNDK = true;
              abiVersions = [
                "arm64-v8a"
                "x86_64"
              ];
            };
            sdk = "${android.androidsdk}/libexec/android-sdk";
            # The NDK's clang for the C/C++ that build scripts compile
            # (GameActivity, ring, blake3), at the app's minSdk.
            llvm = "${sdk}/ndk-bundle/toolchains/llvm/prebuilt/linux-x86_64/bin";
          in
          pkgs.mkShell {
            inputsFrom = [ devShells.default ];
            packages = [
              android.androidsdk
              pkgs.jdk17
              pkgs.gradle
            ];
            ANDROID_HOME = sdk;
            ANDROID_SDK_ROOT = sdk;
            ANDROID_NDK_ROOT = "${sdk}/ndk-bundle";
            ANDROID_JAR = "${sdk}/platforms/android-34/android.jar";
            JAVA_HOME = pkgs.jdk17.home;
            CC_aarch64_linux_android = "${llvm}/aarch64-linux-android26-clang";
            CXX_aarch64_linux_android = "${llvm}/aarch64-linux-android26-clang++";
            AR_aarch64_linux_android = "${llvm}/llvm-ar";
            CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "${llvm}/aarch64-linux-android26-clang";
            CC_x86_64_linux_android = "${llvm}/x86_64-linux-android26-clang";
            CXX_x86_64_linux_android = "${llvm}/x86_64-linux-android26-clang++";
            AR_x86_64_linux_android = "${llvm}/llvm-ar";
            CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER = "${llvm}/x86_64-linux-android26-clang";
            # aapt2 from Maven is a dynamically linked binary that cannot
            # run on NixOS; use the SDK's.
            GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/34.0.0/aapt2";
          };

        formatter = pkgs.nixfmt-rfc-style;
      }
    );
}
