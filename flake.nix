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
    # The C toolchain the Linux packages are linked with: glibc 2.35 and
    # gcc 12, so the binaries (and the libstdc++ bundled with the app) run
    # on every distribution from glibc 2.35 on (nix/package.nix, `portable`).
    nixpkgs-glibc = {
      url = "github:NixOS/nixpkgs/nixos-22.11";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
      rust-overlay,
      nix-bundle-app,
      nixpkgs-glibc,
      ...
    }:
    # Every system nix/targets.nix builds natively. Intel macOS is gone:
    # nixpkgs 26.11 dropped x86_64-darwin.
    flake-utils.lib.eachSystem
      [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ]
      (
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
              # Container images (nix/images.nix) exist for Linux alone.
              images = map (t: {
                inherit (t) system runner;
                arch = (lib.systems.elaborate t.system).go.GOARCH;
              }) (builtins.filter (t: lib.hasSuffix "-linux" t.system) entries);
              android.abis = lib.concatStringsSep "," targets.android.abis;
            };

          products = import ./nix/package.nix {
            inherit pkgs lib;
            # Linux packages run on other distributions: link them against
            # an old glibc (nix/package.nix).
            glibcPkgs =
              if pkgs.stdenv.hostPlatform.isLinux then import nixpkgs-glibc { inherit system; } else null;
          };
          inherit (products) version;

          # The app identity lives in istmo.toml, like on Android and iOS.
          manifest = (builtins.fromTOML (builtins.readFile ./istmo.toml)).app;
          icon = manifest.icon.desktop or manifest.icon.image or null;

          releaseBase = "https://github.com/SergioRibera/acequia/releases/download";
          common = {
            inherit version;
            license = "MIT OR Apache-2.0";
            maintainer = "Sergio Ribera <contact@sergioribera.rs>";
            homepage = "https://github.com/SergioRibera/acequia";
            downloadUrl = "${releaseBase}/v${version}";
            # The pacman package only; no AUR layout in the release.
            archlinux.output = "pkg";
            # The MSI puts the install folder (the command line) on PATH.
            windows.addToPath = true;
            # Linux packages: nothing shipped may need a newer glibc, and
            # the packages require at least this one (nix/package.nix).
            inherit (products) glibcFloor;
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

          # The privileged client service that owns the tunnel, routes, packet
          # filter and DNS stub; shipped by the desktop client and the node,
          # which conflict with each other.
          clientService = id: {
            name = "acequia-service";
            description = "acequia client service: tunnel, routes, packet filter and DNS";
            exec = installedBin id "acequia-service";
            # READY=1 once the IPC endpoint serves and, when the node is
            # up with a held netmap, the tunnel is configured (istmo's
            # ServiceHost with explicit readiness).
            type = "notify";
            # Always back: a killed service (SIGKILL included) restarts, so
            # an organization's connection lock outlives everything but an
            # administrator stopping the unit (`systemctl stop`, `launchctl
            # unload`, `sc stop`), which is the OS's trust boundary.
            restart = "always";
            restartSec = 2;
            startAtBoot = true;
            # Root by design (TUN, routes, system DNS). The XDG variables
            # point istmo's paths (`<XDG dir>/acequia-service`) at the
            # systemd-managed directories: state (device key, identity,
            # netmap) in /var/lib/acequia-service, downloaded blocklists in
            # /var/cache/acequia-service, configuration in
            # /etc/acequia-service.
            systemd.serviceOverrides = {
              StateDirectory = "acequia-service";
              StateDirectoryMode = "0700";
              CacheDirectory = "acequia-service";
              ConfigurationDirectory = "acequia-service";
              Environment = [
                "XDG_DATA_HOME=/var/lib"
                "XDG_STATE_HOME=/var/lib"
                "XDG_CACHE_HOME=/var/cache"
                "XDG_CONFIG_HOME=/etc"
              ];
              UMask = "0077";
            };
            windows = {
              displayName = "Acequia Service";
              # The Service Control Manager restarts a service whose
              # process ended without its stop (killed, crashed).
              failureActions = [
                {
                  action = "restart";
                  delayMs = 2000;
                }
                {
                  action = "restart";
                  delayMs = 2000;
                }
                {
                  action = "restart";
                  delayMs = 5000;
                }
              ];
              failureResetPeriod = 3600;
            };
          };

          # Client: the app (UI/tray), the client service and the command
          # line. Installing the bundle registers and starts the service
          # (systemd / launchd / Windows service); the app registers its own
          # tray autostart (istmo autostart) on first launch.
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
                  # Other programs find its actions through this (src/actions.rs).
                  extra.Implements = [ "io.github.app_actions.Provider1" ];
                }
              ];
              # What it can do for other programs, and how D-Bus starts it for them.
              extraFiles = {
                "/usr/share/app-actions/${manifest.id}.json" = ./linux + "/${manifest.id}.json";
                "/usr/share/dbus-1/services/${manifest.id}.service" = ./linux + "/${manifest.id}.service";
                # Opening the app starts the service that quitting it stopped.
                "/usr/share/polkit-1/rules.d/${manifest.id}.rules" = ./linux + "/${manifest.id}.rules";
              };
              pathBinaries = products.commands products.client.steps;
              conflicts = [ products.node.pname ];
              # Windows ships a console `acequia.exe` (the command line, on
              # PATH) and the windowed `acequia-app.exe`, which the start
              # menu and `acequia://` links open.
              windows = common.windows // {
                mainExecutable = "acequia-app";
              };
              services = [ (clientService id) ];
            };

          # Node: the headless client for servers. The service starts on
          # install and waits for `acequia login <link>`.
          nodeInfo =
            target:
            let
              id = {
                name = products.node.pname;
                displayName = "${manifest.name} Node";
                inherit target;
              };
            in
            common
            // {
              inherit (id) name displayName;
              description = "acequia node: headless mesh VPN client for servers (service and command line)";
              summary = "acequia node: headless mesh VPN client for servers";
              bundleId = "${manifest.id}.node";
              pathBinaries = products.commands products.node.steps;
              conflicts = [ products.client.pname ];
              services = [ (clientService id) ];
            };

          # Coordinator ("head"), control plane and mesh member. Its first
          # start creates the organization and writes the first owner's
          # invite (`acequia-coordinator setup-link`).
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
              pathBinaries = [ "acequia-coordinator" ];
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
                  # State (database, keys, the first owner's invite) lives in
                  # /var/lib/acequia-coordinator, configuration in
                  # /etc/acequia-coordinator, logs in /var/log/acequia-coordinator;
                  # the XDG variables point istmo's paths
                  # (`<XDG dir>/acequia-coordinator`) at them.
                  systemd.serviceOverrides = {
                    DynamicUser = true;
                    StateDirectory = "acequia-coordinator";
                    StateDirectoryMode = "0700";
                    CacheDirectory = "acequia-coordinator";
                    ConfigurationDirectory = "acequia-coordinator";
                    LogsDirectory = "acequia-coordinator";
                    Environment = [
                      "XDG_DATA_HOME=/var/lib"
                      "XDG_STATE_HOME=/var/lib"
                      "XDG_CACHE_HOME=/var/cache"
                      "XDG_CONFIG_HOME=/etc"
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

          # The three products: drv, bundle info and per-system formats
          # (nix/targets.nix).
          productDefs = {
            client = {
              info = clientInfo;
              native = products.client.packaged;
              windowsSteps = products.client.windowsSteps;
              pname = products.client.pname;
            };
            node = {
              info = nodeInfo;
              native = products.node.packaged;
              windowsSteps = products.node.windowsSteps;
              pname = products.node.pname;
            };
            coordinator = {
              info = serverInfo;
              native = products.server.packaged;
              windowsSteps = products.server.windowsSteps;
              pname = products.server.pname;
            };
          };

          bundler = pkgs.nixBundleApp;
          # nix-bundle-app stages systemd units under /lib/systemd/system.
          # On Arch /lib is the `filesystem` package's symlink, so pacman
          # refuses the package ("/lib exists in filesystem"); every
          # supported distribution reads /usr/lib/systemd/system, so the
          # Linux formats put them there (scripts/package-test.sh).
          bundle =
            args:
            let
              built = bundler.bundle args;
            in
            if
              builtins.elem args.format [
                "deb"
                "rpm"
                "archlinux"
              ]
            then
              built.overrideAttrs (old: {
                buildCommand =
                  lib.replaceStrings [ "/lib/systemd/system" ] [ "/usr/lib/systemd/system" ]
                    old.buildCommand;
              })
            else
              built;
          # `tar.gz` → `tar_gz`: keeps attr names CLI-friendly.
          attrOf = format: lib.replaceStrings [ "." ] [ "_" ] format;
          bundleAttr = product: format: "${product}-bundle-${attrOf format}";

          # Every product's bundles for one target (`<product>-bundle-<format>`),
          # plus `name`, a link farm the release workflow stages in one go.
          mkTargetBundles =
            {
              name,
              drvs,
              formats,
              target ? null,
            }:
            let
              built = lib.concatMapAttrs (
                product: def:
                lib.listToAttrs (
                  map (
                    format:
                    lib.nameValuePair (bundleAttr product format) (bundle {
                      drv = drvs.${product};
                      info = def.info target;
                      inherit format target;
                    })
                  ) (formats.${product} or [ ])
                )
              ) productDefs;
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
                drvs = lib.mapAttrs (_: def: def.native) productDefs;
                formats = nativeTarget;
              });

          # The Linux installers twice for scripts/package-test.sh: at the
          # release version (`<product>-<format>`, the same derivations as
          # `.#bundles`) and repackaged from the same binaries as a later
          # version (`<product>-<format>-next`, `<version>.1`, newer for dpkg,
          # rpm and pacman alike), which the upgrade step installs over it.
          packageTestBundles = lib.optionalAttrs (nativeTarget != null && pkgs.stdenv.hostPlatform.isLinux) {
            package-test-bundles = pkgs.linkFarm "acequia-${version}-package-test" (
              lib.concatLists (
                lib.mapAttrsToList (
                  product: def:
                  lib.concatMap (
                    format:
                    map
                      (
                        { suffix, bundleVersion }:
                        {
                          name = "${product}-${attrOf format}${suffix}";
                          path = bundle {
                            drv = def.native;
                            info = def.info null // {
                              version = bundleVersion;
                            };
                            inherit format;
                            target = null;
                          };
                        }
                      )
                      [
                        {
                          suffix = "";
                          bundleVersion = version;
                        }
                        {
                          suffix = "-next";
                          bundleVersion = "${version}.1";
                        }
                      ]
                  ) (nativeTarget.${product} or [ ])
                ) productDefs
              )
            );
          };

          # Container images of the coordinator and the node (Linux only).
          serverImages = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
            import ./nix/images.nix {
              inherit pkgs lib version;
              coordinator = products.server.unwrapped;
              node = products.node.unwrapped;
            }
          );

          # Windows, cross-built from Linux (nix/windows.nix): `.#windows-bundles`.
          windowsTarget = targets.desktop.x86_64-windows or null;
          windowsDrvs = lib.mapAttrs (
            _: def:
            import ./nix/windows.nix {
              inherit pkgs lib version;
              inherit (def) pname;
              steps = def.windowsSteps;
              inherit (products) src lockFile updateEnv;
            }
          ) productDefs;
          windowsBundles = lib.optionalAttrs (system == "x86_64-linux" && windowsTarget != null) (
            lib.mapAttrs' (
              product: drv: lib.nameValuePair "${productDefs.${product}.pname}-windows" drv
            ) windowsDrvs
            // lib.mapAttrs' (name: value: lib.nameValuePair "windows-${name}" value) (mkTargetBundles {
              name = "bundles";
              drvs = windowsDrvs;
              formats = windowsTarget;
              target = {
                arch = "x86_64";
                os = "windows";
              };
            })
          );

          # install.sh / install.ps1 for every product, built from the file
          # names of every system's bundles (evaluated, not built), so one
          # Linux job writes them for the whole release.
          installScripts = bundler.installScripts {
            releaseUrl = "${releaseBase}/v\${VERSION}";
            inherit version;
            defaultProduct = "client";
            # The platform labels of README.md ("Platforms"), said where
            # people install.
            notices = {
              darwin = "acequia on macOS is a preview: built and compile-checked, never run in production.";
              windows = "acequia on Windows is a preview: built and compile-checked, never installed or run in production.";
            };
            products = lib.mapAttrs (product: def: {
              notices = lib.optionalAttrs (product == "coordinator") {
                windows = "The Windows coordinator is a preview: `serve` starts only with --preview (or preview = true); see docs/ops/install.md.";
              };
              name = def.pname;
              displayName = (def.info null).displayName;
              entries = lib.concatLists (
                lib.mapAttrsToList (
                  targetSystem: t:
                  let
                    parsed = lib.systems.elaborate targetSystem;
                    packages = if t.kind == "cross" then self.packages.x86_64-linux else self.packages.${targetSystem};
                    prefix = lib.optionalString (t.kind == "cross") "windows-";
                  in
                  map (format: {
                    arch = parsed.parsed.cpu.name;
                    os = if t.kind == "cross" then "windows" else parsed.parsed.kernel.name;
                    inherit format;
                    outFile = packages."${prefix}${bundleAttr product format}".passthru.outFile;
                  }) (t.${product} or [ ])
                ) targets.desktop
              );
            }) productDefs;
          };
        in
        rec {
          packages = {
            default = products.client.wrapped;
            acequia = products.client.wrapped;
            acequia-unwrapped = products.client.unwrapped;
            acequia-node = products.node.wrapped;
            acequia-coordinator = products.server.wrapped;
            # What the installers carry (Linux: linked against glibc 2.35).
            acequia-packaged = products.client.packaged;
            acequia-node-packaged = products.node.packaged;
            acequia-coordinator-packaged = products.server.packaged;
            install-scripts = installScripts;
          }
          // serverImages
          // nativeBundles
          // packageTestBundles
          // windowsBundles;

          # The finished Linux packages (both versions of every product and
          # format) need no glibc above the floor they declare
          # (scripts/glibc-floor.sh), besides nix-bundle-app's own check
          # while bundling.
          checks = lib.optionalAttrs (packageTestBundles ? package-test-bundles) {
            # The NixOS module, in virtual machines.
            nixos-module = import ./nix/module-test.nix {
              inherit pkgs;
              module = self.nixosModules.default;
              coordinator = products.server.wrapped;
              node = products.node.wrapped;
            };

            glibc-floor =
              pkgs.runCommand "acequia-glibc-floor"
                {
                  nativeBuildInputs = with pkgs; [
                    binutils-unwrapped
                    file
                    dpkg
                    rpm
                    cpio
                    libarchive
                  ];
                }
                ''
                  bash ${./scripts/glibc-floor.sh} ${products.glibcFloor} ${packageTestBundles.package-test-bundles}
                  touch $out
                '';
          };

          apps.matrix = {
            type = "app";
            program = toString (pkgs.writeShellScript "matrix" "echo '${matrix}'");
          };

          # Devshell: Rust toolchain and cargo tooling, the desktop shell's
          # wayland/x11 libraries, the databases the coordinator supports and
          # the tools zudp's tunnel benchmark compares against.
          devShells.default = pkgs.mkShell (
          {
            packages = with pkgs; [
              toolchain
              rust-analyzer
              just
              cargo-nextest
              cargo-deny
              # Third-party licence notices (`just notices`).
              cargo-about
              typos
              actionlint
              pkg-config
              # Skia text rendering of the Freya UI.
              fontconfig
              freetype
              # Coordinator storage backends.
              sqlite
              postgresql
              # Android tooling normally comes from Android Studio / a Docker image.
              # iOS builds require Xcode + xcodegen on a macOS host.
            ]
            # macOS has its own frameworks and none of these tools.
            ++ lib.optionals stdenv.hostPlatform.isLinux [
              libGL
              wayland
              libxkbcommon
              libX11
              libXcursor
              libXrandr
              libXi
              # Network debugging and tunnel benchmarks.
              iperf3
              iproute2
              # Exit-node forwarding (istmo's Forwarding) in the namespace tests.
              nftables
              iptables
              wireguard-tools
              wireguard-go
              boringtun
            ];
          }
          // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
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
          });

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
                platformVersions = [
                  "34"
                  "36"
                ];
                buildToolsVersions = [ "35.0.0" ];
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
              GRADLE_OPTS = "-Dorg.gradle.project.android.aapt2FromMavenOverride=${sdk}/build-tools/35.0.0/aapt2";
            };

          # Fuzzing (`just fuzz <target>`): cargo-fuzz needs a nightly
          # compiler for the sanitizer and coverage flags. The nightly is the
          # one the locked rust-overlay revision carries, so it moves only
          # with `nix flake update`.
          devShells.fuzz = pkgs.mkShell {
            packages = [
              (pkgs.rust-bin.nightly.latest.minimal.override {
                extensions = [
                  "llvm-tools-preview"
                  "clippy"
                  "rustfmt"
                ];
              })
              pkgs.cargo-fuzz
              pkgs.just
              pkgs.pkg-config
              pkgs.sqlite
            ];
          };

          formatter = pkgs.nixfmt-rfc-style;
        }
      )
    // {
      # The client on NixOS: `services.acequia.enable = true`.
      nixosModules.default = import ./nix/module.nix self;
    };
}
