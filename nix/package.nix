# Desktop builds for the host system. Two products, bundled apart:
#
# - client: the `acequia` app (UI/tray) and the privileged `acequia-service`.
# - server: `acequia-coordinator`.
#
# Needs a committed Cargo.lock (`cargo generate-lockfile` once). Git
# dependencies, e.g. a `[patch.crates-io]` pointing at an istmo checkout,
# also need their hash in `cargoLock.outputHashes`.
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

  # Every binary is named after its package, so `-p <bin> --bin <bin>`
  # selects it inside the workspace.
  build =
    {
      pname,
      bins,
      gui,
    }:
    pkgs.rustPlatform.buildRustPackage {
      inherit pname version src;
      cargoLock = {
        inherit lockFile;
        # Git dependencies (a `[patch]` to an unreleased istmo) are fetched
        # by their locked revision, so bumping it needs no hash update.
        allowBuiltinFetchGit = true;
      };
      nativeBuildInputs = [ pkgs.pkg-config ];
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
      cargoBuildFlags = lib.concatMap (bin: [
        "-p"
        bin
        "--bin"
        bin
      ]) bins;
      # Tests run in CI with cargo; they need no packaging.
      doCheck = false;
      meta.mainProgram = builtins.head bins;
    };

  clientBins = [
    "acequia"
    "acequia-service"
  ];
  clientUnwrapped = build {
    pname = "acequia";
    bins = clientBins;
    gui = true;
  };

  serverBins = [ "acequia-coordinator" ];
  serverUnwrapped = build {
    pname = "acequia-coordinator";
    bins = serverBins;
    gui = false;
  };
in
{
  inherit version src lockFile;

  client = {
    pname = "acequia";
    bins = clientBins;
    unwrapped = clientUnwrapped;
    # Only the app opens windows; the service binary is linked as is.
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
            makeWrapper ${clientUnwrapped}/bin/acequia $out/bin/acequia \
              --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath dlopenLibs}
            ln -s ${clientUnwrapped}/bin/acequia-service $out/bin/acequia-service
          ''
      else
        clientUnwrapped;
  };

  server = {
    pname = "acequia-coordinator";
    bins = serverBins;
    unwrapped = serverUnwrapped;
    wrapped = serverUnwrapped;
  };
}
