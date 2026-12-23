# Container images of the products that run on servers: the coordinator and
# the headless node. Each holds its binaries, what they link, the CA
# certificates and nothing else (no shell, no package manager).
#
# `nix build .#acequia-coordinator-image` writes an archive for
# `docker load` or `skopeo copy docker-archive:...`.
{
  pkgs,
  lib,
  version,
  coordinator,
  node,
}:
let
  # Only the programs: the package also carries every crate's licence as
  # one page, which goes to /licenses.
  root =
    drv: bins: users:
    pkgs.runCommand "${drv.pname}-root" { } ''
      mkdir -p $out/bin $out/etc $out/licenses
      ${lib.concatMapStringsSep "\n" (bin: "ln -s ${drv}/bin/${bin} $out/bin/${bin}") bins}
      cp ${drv}/share/licenses/${drv.pname}/* $out/licenses/
      cat > $out/etc/passwd <<'PASSWD'
      ${users.passwd}
      PASSWD
      cat > $out/etc/group <<'GROUP'
      ${users.group}
      GROUP
      # Names resolve through /etc/hosts and DNS alone.
      echo 'hosts: files dns' > $out/etc/nsswitch.conf
    '';

  image =
    {
      drv,
      bins,
      entrypoint,
      cmd ? [ ],
      description,
      # Programs it runs, on PATH.
      tools ? [ ],
      # Owner of the state directory, and who the process runs as.
      uid,
      users,
      state,
      extraDirs ? "",
      ports ? { },
    }:
    pkgs.dockerTools.buildLayeredImage {
      name = drv.pname;
      tag = version;
      # The commit's date would make every image differ; this keeps the
      # same inputs giving the same image.
      created = "1970-01-01T00:00:01Z";
      contents = [ (root drv bins users) ];
      # A named volume mounted there takes this owner.
      fakeRootCommands = ''
        mkdir -p ./var/lib/${state} ./var/cache/${state} ./etc/${state}
        chown -R ${toString uid}:${toString uid} ./var/lib/${state} ./var/cache/${state}
        chmod 0700 ./var/lib/${state}
        mkdir -p -m 1777 ./tmp
        ${extraDirs}
      '';
      config = {
        Entrypoint = entrypoint;
        Cmd = cmd;
        User = "${toString uid}:${toString uid}";
        WorkingDir = "/";
        ExposedPorts = ports;
        Volumes."/var/lib/${state}" = { };
        Env = [
          "PATH=${lib.concatStringsSep ":" ([ "/bin" ] ++ map (tool: "${lib.getBin tool}/bin") tools)}"
          "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          # As the systemd units: istmo's paths are `<XDG dir>/${state}`.
          "XDG_DATA_HOME=/var/lib"
          "XDG_STATE_HOME=/var/lib"
          "XDG_CACHE_HOME=/var/cache"
          "XDG_CONFIG_HOME=/etc"
        ];
        Labels = {
          "org.opencontainers.image.title" = drv.pname;
          "org.opencontainers.image.description" = description;
          "org.opencontainers.image.version" = version;
          "org.opencontainers.image.licenses" = "MIT OR Apache-2.0";
          "org.opencontainers.image.source" = "https://github.com/SergioRibera/acequia";
        };
      };
    };

  rootUser = {
    passwd = "root:x:0:0:root:/:/sbin/nologin";
    group = "root:x:0:";
  };
in
{
  # Needs no privilege: its ports are above 1024 and it opens no tunnel.
  acequia-coordinator-image = image {
    drv = coordinator;
    bins = [ "acequia-coordinator" ];
    entrypoint = [ "/bin/acequia-coordinator" ];
    cmd = [ "serve" ];
    description = "acequia coordinator: control plane and relay of a self-hosted mesh VPN";
    uid = 65532;
    users = {
      passwd = "${rootUser.passwd}\nacequia:x:65532:65532:acequia:/:/sbin/nologin";
      group = "${rootUser.group}\nacequia:x:65532:";
    };
    state = "acequia-coordinator";
    ports = {
      "7447/udp" = { };
      "7448/udp" = { };
      "7480/tcp" = { };
    };
  };

  # Root inside the container, like the service on a host: it creates the
  # tunnel, routes and firewall rules of its network namespace. Run it with
  # NET_ADMIN and /dev/net/tun, nothing more.
  acequia-node-image = image {
    drv = node;
    bins = [
      "acequia-service"
      "acequia"
    ];
    # Exit nodes forward and translate addresses with it.
    tools = [ pkgs.nftables ];
    entrypoint = [ "/bin/acequia-service" ];
    description = "acequia node: headless client of a self-hosted mesh VPN";
    uid = 0;
    users = rootUser;
    state = "acequia-service";
    extraDirs = "mkdir -p ./run";
  };
}
