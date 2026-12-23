# Cross build of a product's cargo steps (nix/package.nix) for
# `x86_64-pc-windows-msvc` from Linux.
#
# The MSVC target is linked with LLVM (clang-cl + lld-link) against the
# Windows SDK and CRT that `xwin` downloads from Microsoft, pinned below.
# MSVC rather than mingw because Skia-based UI crates only ship prebuilt
# binaries for it. No Windows runner involved.
{
  pkgs,
  lib,
  pname,
  steps,
  version,
  src,
  lockFile,
  # The update keys compiled in (nix/package.nix).
  updateEnv ? { },
}:
let
  target = "x86_64-pc-windows-msvc";
  targetEnv = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] target);
  llvm = pkgs.llvmPackages;

  toolchain = pkgs.rust-bin.stable.latest.minimal.override { targets = [ target ]; };
  rustPlatform = pkgs.makeRustPlatform {
    cargo = toolchain;
    rustc = toolchain;
  };

  # Windows SDK + Visual C++ CRT headers and import libraries. Bump both
  # versions together after `xwin --accept-license list`, then refresh
  # `outputHash`.
  xwinSdk = pkgs.stdenvNoCC.mkDerivation {
    pname = "xwin-sdk";
    version = "10.0.26100-14.44.17.14";
    dontUnpack = true;
    nativeBuildInputs = [
      pkgs.xwin
      pkgs.cacert
    ];
    SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    buildCommand = ''
      export HOME=$TMPDIR
      xwin --accept-license --arch x86_64 --cache-dir $TMPDIR/xwin \
        --manifest-version 17 --sdk-version 10.0.26100 --crt-version 14.44.17.14 \
        splat --output $TMPDIR/splat
      # xwin links from its cache into the output; keep both on one filesystem.
      cp -r $TMPDIR/splat $out
    '';
    outputHashMode = "recursive";
    outputHashAlgo = "sha256";
    outputHash = "sha256-UFQjsFVBwcF/9e9tVFoG0Z1JySxyTnFqoaRwr/tUWzA=";
  };

  # clang-cl with the MSVC include tree, for build scripts that compile C
  # for the target.
  clangCl = pkgs.writeShellScriptBin "clang-cl" ''
    exec ${llvm.clang-unwrapped}/bin/clang-cl --target=${target} \
      /imsvc ${xwinSdk}/crt/include \
      /imsvc ${xwinSdk}/sdk/include/ucrt \
      /imsvc ${xwinSdk}/sdk/include/um \
      /imsvc ${xwinSdk}/sdk/include/shared \
      "$@"
  '';

  # Wintun's signed driver DLL, which istmo-vpn loads at run time from the
  # executable's directory (then System32). Its prebuilt-binaries license
  # allows shipping the unmodified `wintun.dll` alongside software that uses
  # it only through `wintun.h`, with that license. Bump version and hash
  # together (https://www.wintun.net/builds/).
  wintun = pkgs.fetchzip {
    url = "https://www.wintun.net/builds/wintun-0.14.1.zip";
    hash = "sha256-O+of1t8HQEY/JZ4sUeX81ekpZIFYL3uxxqbiId5K+hY=";
  };
  # The zip's directory for the target's architecture.
  wintunArch =
    {
      "x86_64-pc-windows-msvc" = "amd64";
      "aarch64-pc-windows-msvc" = "arm64";
    }
    .${target};

  # Freya's prebuilt Skia for the target. Its build script downloads it,
  # which the sandbox forbids, so it is fetched here and handed over as a
  # file URL. The key (Skia revision, target, features) is printed by a
  # failing build after a freya-skia-bindings bump; update it with the hash.
  skiaBinaries = pkgs.fetchurl {
    url = "https://github.com/marc2332/rust-skia/releases/download/0.104.0/skia-binaries-746613b43b596b9d2114-${target}-ganesh-gl-jpegd-jpege-svg-textlayout-vulkan-webpd-webpe-static.tar.gz";
    hash = "sha256-FDNepZ/1GyQ62bYJp/p/+yLC/nKYQYwav1ULoEJIvMY=";
  };
  # Only the app links Freya.
  gui = lib.any (
    s: s.package == "acequia" && (s.features == null || lib.elem "gui" s.features)
  ) steps;
  featureFlags =
    s:
    lib.optionalString (
      s.features != null
    ) "--no-default-features --features ${lib.concatStringsSep "," s.features}";

  # MASM for build scripts that assemble for the target (blake3's SIMD
  # kernels): cc-rs looks for `ml64.exe` on PATH.
  ml64 = pkgs.writeShellScriptBin "ml64.exe" ''
    exec ${llvm.llvm}/bin/llvm-ml -m64 "$@"
  '';

  libDirs = [
    "${xwinSdk}/crt/lib/x86_64"
    "${xwinSdk}/sdk/lib/um/x86_64"
    "${xwinSdk}/sdk/lib/ucrt/x86_64"
  ];
in
pkgs.stdenv.mkDerivation {
  pname = "${pname}-windows";
  inherit version src;

  # Git dependencies are fetched by their locked revision, as in
  # nix/package.nix.
  cargoDeps = rustPlatform.importCargoLock {
    inherit lockFile;
    allowBuiltinFetchGit = true;
  };
  nativeBuildInputs = [
    toolchain
    rustPlatform.cargoSetupHook
    ml64
    pkgs.cargo-about
  ];
  # The setup hook points -sys crates (aws-lc, SQLite, zstd, ...) at
  # system libraries, which have no Windows build here: they compile their
  # vendored sources for the target instead.
  dontCargoUseSystemLibs = true;

  env = {
    "CARGO_TARGET_${targetEnv}_LINKER" = "${llvm.lld}/bin/lld-link";
    # Static CRT: the exe needs no VC++ redistributable.
    "CARGO_TARGET_${targetEnv}_RUSTFLAGS" = lib.concatStringsSep " " (
      [ "-Ctarget-feature=+crt-static" ] ++ map (d: "-Lnative=${d}") libDirs
    );
    "CC_${target}" = "${clangCl}/bin/clang-cl";
    "CXX_${target}" = "${clangCl}/bin/clang-cl";
    "AR_${target}" = "${llvm.llvm}/bin/llvm-lib";
    "RC_${target}" = "${llvm.llvm}/bin/llvm-rc";
    # aws-lc-sys assembles its x86_64 code with NASM; use the objects it
    # ships instead.
    AWS_LC_SYS_PREBUILT_NASM = "1";
  }
  // updateEnv
  // lib.optionalAttrs gui { SKIA_BINARIES_URL = "file://${skiaBinaries}"; };

  buildPhase = ''
    runHook preBuild
    mkdir -p staged
    ${lib.concatMapStringsSep "\n" (s: ''
      cargo build --release --frozen --target ${target} -p ${s.package} --bin ${s.bin} ${featureFlags s}
      install -Dm755 target/${target}/release/${s.bin}.exe staged/${s.installAs}.exe
    '') steps}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    mkdir -p $out/bin
    cp staged/*.exe $out/bin/
    # Every bundle format copies `bin/` beside the executables and `share/`.
    install -Dm644 ${wintun}/bin/${wintunArch}/wintun.dll $out/bin/wintun.dll
    install -Dm644 ${wintun}/LICENSE.txt $out/share/licenses/wintun/LICENSE.txt
    install -Dm644 -t $out/share/licenses/${pname} LICENSE-MIT LICENSE-APACHE
    bash scripts/third-party-notices.sh $out/share/licenses/${pname}/THIRD-PARTY-NOTICES.html \
      --workspace --all-features --target ${target}
    runHook postInstall
  '';

  # Stripping would rewrite the DLL and break its Authenticode signature,
  # which Windows checks before loading the driver.
  stripExclude = [ "bin/wintun.dll" ];
  postFixup = ''
    cmp ${wintun}/bin/${wintunArch}/wintun.dll $out/bin/wintun.dll
  '';

  passthru = { inherit xwinSdk wintun; };
}
