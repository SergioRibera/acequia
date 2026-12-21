# Desktop builds for the host system. Three products, bundled apart:
#
# - client: the `acequia` app (UI/tray), the privileged `acequia-service`
#   and the command line.
# - node: headless client for servers, `acequia-service` and the command
#   line, without any GUI library.
# - server: `acequia-coordinator`.
#
# A product is a list of cargo steps, each `cargo build -p <package> --bin
# <bin>` with its own features, installed as `bin/<installAs>` right after
# it builds (so one crate can be built twice with different features). The
# steps of a product share one target directory.
#
# Needs a committed Cargo.lock (`cargo generate-lockfile` once).
{
  pkgs,
  lib,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
  inherit (manifest.package) version;

  lockFile =
    assert lib.assertMsg (builtins.pathExists ../Cargo.lock)
      "Cargo.lock is missing: run `cargo generate-lockfile` and commit it (Nix builds read the locked versions).";
    ../Cargo.lock;

  # Only what the desktop binaries need: a change under android/ or ios/
  # does not rebuild them.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions (
      [
        ../Cargo.toml
        lockFile
        ../build.rs
        ../istmo.toml
        ../src
        ../crates
        # Cargo reads the `[[test]]` targets the manifest declares (their
        # `required-features`) even when it builds no test.
        ../tests
        # Licences and the third-party notices every package ships.
        ../LICENSE-MIT
        ../LICENSE-APACHE
        ../about.toml
        ../about.hbs
        ../scripts/third-party-notices.sh
      ]
      ++ lib.optional (builtins.pathExists ../assets) ../assets
    );
  };

  # dlopen'd by winit / glutin / wgpu, so the Nix wrapper puts them on
  # LD_LIBRARY_PATH. Packaged bundles leave them to the host, where the
  # GPU driver stack must win.
  dlopenLibs = with pkgs; [
    libGL
    vulkan-loader
    wayland
    libxkbcommon
    libX11
    libXcursor
    libXrandr
    libXi
  ];

  # Freya's prebuilt Skia for the host. Its build script downloads it,
  # which the sandbox forbids, so it is fetched here and handed over as a
  # file URL (as nix/windows.nix does). The key (Skia revision, target,
  # features) is printed by a failing build after a freya-skia-bindings
  # bump; update it with the hashes.
  skiaKey =
    {
      x86_64-linux = "x86_64-unknown-linux-gnu-egl-ganesh-gl-jpegd-jpege-svg-textlayout-vulkan-wayland-webpd-webpe-x11";
      aarch64-linux = "aarch64-unknown-linux-gnu-egl-ganesh-gl-jpegd-jpege-svg-textlayout-vulkan-wayland-webpd-webpe-x11";
      aarch64-darwin = "aarch64-apple-darwin-ganesh-gl-jpegd-jpege-metal-svg-textlayout-webpd-webpe";
    }
    .${pkgs.stdenv.hostPlatform.system} or null;
  skiaHash =
    {
      x86_64-linux = "0g60yx8b1zbrbsyamrrzg15qxrvjyx1g22ss7a87xa718f3484nw";
      aarch64-linux = "1shi2bwqda2mcxr5vzrrn0shsfxnpvdmydpskmfzhp80yk60j55d";
      aarch64-darwin = "0fqx7nswn8r1v9ivnibngxjwlr4q551737agvazmvyajggrlfpnp";
    }
    .${pkgs.stdenv.hostPlatform.system} or null;
  skiaBinaries = pkgs.fetchurl {
    url = "https://github.com/marc2332/rust-skia/releases/download/0.104.0/skia-binaries-746613b43b596b9d2114-${skiaKey}.tar.gz";
    sha256 = skiaHash;
  };

  step =
    {
      package,
      bin ? package,
      # null: the package's default features.
      features ? null,
      installAs ? bin,
    }:
    {
      inherit
        package
        bin
        features
        installAs
        ;
    };

  service = step { package = "acequia-service"; };
  # The command line alone (servers, the Windows console binary): no GUI
  # libraries are linked.
  cli = step {
    package = "acequia";
    features = [ "cli" ];
  };
  # One `acequia` that opens the app without arguments and runs commands
  # with them.
  app = step {
    package = "acequia";
    features = [
      "gui"
      "cli"
    ];
  };
  # Windows' windowed app (start menu, tray, `acequia://` links).
  windowsApp = step {
    package = "acequia";
    bin = "acequia-app";
    features = [ "gui" ];
  };
  coordinator = step { package = "acequia-coordinator"; };

  # Flags selecting one step's features.
  featureFlags =
    s:
    lib.optionalString (
      s.features != null
    ) "--no-default-features --features ${lib.concatStringsSep "," s.features}";

  build =
    {
      pname,
      steps,
      gui,
    }:
    pkgs.rustPlatform.buildRustPackage {
      inherit pname version src;
      cargoLock = {
        inherit lockFile;
        # Git dependencies (e.g. a `[patch]` to an unreleased istmo) are
        # fetched by their locked revision, so bumping it needs no hash update.
        allowBuiltinFetchGit = true;
      };
      nativeBuildInputs = [
        pkgs.pkg-config
        pkgs.cargo-about
      ];
      # Plugins with system libraries add theirs here (the camera plugin:
      # `llvmPackages.libclang` for bindgen and `LIBCLANG_PATH`).
      buildInputs =
        lib.optionals (gui && pkgs.stdenv.hostPlatform.isLinux) (
          with pkgs;
          [
            fontconfig
            freetype
            libxcb
          ]
          ++ dlopenLibs
        )
        ++ lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ pkgs.libiconv ]
        # nixpkgs links the system copies of the C libraries some crates
        # vendor: AWS-LC (rustls' default crypto provider) and SQLite (sqlx).
        ++ [
          pkgs.aws-lc
          pkgs.sqlite
        ];
      # Only the binaries ship; the cdylib and staticlib are the mobile entry.
      buildPhase = ''
        runHook preBuild
        mkdir -p staged
        ${lib.concatMapStringsSep "\n" (s: ''
          cargo build --release --offline --locked -j "$NIX_BUILD_CORES" \
            -p ${s.package} --bin ${s.bin} ${featureFlags s}
          install -Dm755 target/release/${s.bin} staged/${s.installAs}
        '') steps}
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        mkdir -p $out/bin
        cp staged/* $out/bin/
        # The licence texts and every third-party crate's licence
        # (scripts/third-party-notices.sh), which the bundles carry from
        # share/ like the rest of the tree.
        install -Dm644 -t $out/share/licenses/${pname} LICENSE-MIT LICENSE-APACHE
        bash scripts/third-party-notices.sh $out/share/licenses/${pname}/THIRD-PARTY-NOTICES.html
        runHook postInstall
      '';
      env = lib.optionalAttrs (gui && skiaKey != null) {
        SKIA_BINARIES_URL = "file://${skiaBinaries}";
      };
      # Tests run in CI with cargo; they need no packaging.
      doCheck = false;
      passthru = { inherit steps; };
      meta.mainProgram = (builtins.head steps).installAs;
    };

  clientSteps = [
    app
    service
  ];
  clientUnwrapped = build {
    pname = "acequia";
    steps = clientSteps;
    gui = true;
  };

  nodeSteps = [
    cli
    service
  ];
  nodeUnwrapped = build {
    pname = "acequia-node";
    steps = nodeSteps;
    gui = false;
  };

  serverSteps = [ coordinator ];
  serverUnwrapped = build {
    pname = "acequia-coordinator";
    steps = serverSteps;
    gui = false;
  };

  # Windows: the merged crate builds twice, a console `acequia` for the
  # PATH and the windowed app for the start menu and the tray. Windows file
  # names are case-insensitive, so the app cannot be `Acequia.exe` next to
  # `acequia.exe`.
  windowsClientSteps = [
    cli
    windowsApp
    service
  ];

  # Commands on PATH: every step but the service.
  commands = steps: map (s: s.installAs) (builtins.filter (s: s != service) steps);
in
{
  inherit
    version
    src
    lockFile
    commands
    ;

  client = {
    pname = "acequia";
    steps = clientSteps;
    windowsSteps = windowsClientSteps;
    unwrapped = clientUnwrapped;
    # Only the app opens windows; the other binaries are linked as is.
    wrapped =
      if pkgs.stdenv.hostPlatform.isLinux then
        pkgs.runCommand "acequia-${version}"
          {
            nativeBuildInputs = [ pkgs.makeWrapper ];
            meta.mainProgram = "acequia";
            passthru.unwrapped = clientUnwrapped;
          }
          ''
            mkdir -p $out/bin
            for bin in ${clientUnwrapped}/bin/*; do
              ln -s "$bin" "$out/bin/$(basename "$bin")"
            done
            rm $out/bin/acequia
            makeWrapper ${clientUnwrapped}/bin/acequia $out/bin/acequia \
              --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath dlopenLibs}
          ''
      else
        clientUnwrapped;
  };

  node = {
    pname = "acequia-node";
    steps = nodeSteps;
    windowsSteps = nodeSteps;
    unwrapped = nodeUnwrapped;
    wrapped = nodeUnwrapped;
  };

  server = {
    pname = "acequia-coordinator";
    steps = serverSteps;
    windowsSteps = serverSteps;
    unwrapped = serverUnwrapped;
    wrapped = serverUnwrapped;
  };
}
