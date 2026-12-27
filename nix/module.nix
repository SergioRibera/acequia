# NixOS module of the client: the privileged service, the command line and,
# with the default package, the app. Imported as `nixosModules.default` of
# the flake, which passes itself as `self`. The unit matches the one the
# packages install (`clientService` in flake.nix).
self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.acequia;
  toml = pkgs.formats.toml { };
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
  manifest = (builtins.fromTOML (builtins.readFile ../istmo.toml)).app;
  hasApp = cfg.package.pname or "" != packages.acequia-node.pname;
  # Named after the app id: Wayland matches the window against it. `%U`:
  # invite links (`acequia://…`) arrive as arguments.
  desktopItem = pkgs.makeDesktopItem {
    name = manifest.id;
    desktopName = manifest.name;
    comment = "Self-hosted, open source mesh VPN";
    exec = "acequia %U";
    icon = "${../. + "/${manifest.icon.desktop}"}";
    categories = [
      "Network"
      "Utility"
    ];
    mimeTypes = map (s: "x-scheme-handler/${s.scheme}") manifest.url_scheme;
    # Other programs find its actions through this (src/actions.rs).
    implements = [ "io.github.app_actions.Provider1" ];
  };
  # What the app can do for other programs, and how D-Bus starts it for them.
  actions = pkgs.runCommand "acequia-actions" { } ''
    install -Dm644 ${../linux + "/${manifest.id}.json"} \
      $out/share/app-actions/${manifest.id}.json
    install -Dm644 ${../linux + "/${manifest.id}.service"} \
      $out/share/dbus-1/services/${manifest.id}.service
    substituteInPlace $out/share/dbus-1/services/${manifest.id}.service \
      --replace-fail /opt/acequia/bin/acequia ${cfg.package}/bin/acequia
  '';
in
{
  options.services.acequia = {
    enable = lib.mkEnableOption "the acequia client: mesh VPN service, command line and app";

    package = lib.mkOption {
      type = lib.types.package;
      default = packages.acequia;
      defaultText = lib.literalExpression "acequia.packages.\${system}.acequia";
      description = "The client. `acequia-node` of the same flake leaves the app out, for servers.";
    };

    settings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example = {
        exit.kill_switch = true;
      };
      description = ''
        `config.toml` of the service, documented in docs/ops/configuration.md.
        It is readable by every user of the machine: no secrets here.
      '';
    };

    trustInterface = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Let through the NixOS firewall everything the organization's rules
        let into this device. Off, only the ports the firewall already opens
        are reachable from the network.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    # A fixed name, for the firewall.
    services.acequia.settings.tunnel.name = lib.mkDefault "acequia0";

    environment.systemPackages = [
      cfg.package
    ]
    ++ lib.optionals hasApp [
      desktopItem
      actions
    ];
    environment.pathsToLink = lib.optional hasApp "/share/app-actions";
    services.dbus.packages = lib.optional hasApp actions;
    # Opening the app starts the service that quitting it stopped.
    security.polkit.extraConfig = lib.mkIf hasApp (
      builtins.readFile (../linux + "/${manifest.id}.rules")
    );
    environment.etc."acequia-service/config.toml".source =
      toml.generate "acequia-service.toml" cfg.settings;

    networking.firewall = {
      # Replies to the tunnel's own sockets come in by the physical interface
      # while the default route goes through an exit node.
      checkReversePath = lib.mkDefault "loose";
      trustedInterfaces = lib.mkIf cfg.trustInterface [ cfg.settings.tunnel.name ];
    };

    # It would take the tunnel for a network card, and its resolvconf hook
    # clears the DNS settings the service gave the link.
    networking.dhcpcd.denyInterfaces = [ cfg.settings.tunnel.name ];

    systemd.services.acequia-service = {
      description = "acequia client service: tunnel, routes, packet filter and DNS";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      restartTriggers = [ config.environment.etc."acequia-service/config.toml".source ];
      # Exit nodes forward with nft; `resolvconf` only where the system uses it.
      path = [
        pkgs.nftables
      ]
      ++ lib.optional config.networking.resolvconf.enable config.networking.resolvconf.package;
      environment = {
        XDG_DATA_HOME = "/var/lib";
        XDG_STATE_HOME = "/var/lib";
        XDG_CACHE_HOME = "/var/cache";
        XDG_CONFIG_HOME = "/etc";
      };
      serviceConfig = {
        Type = "notify";
        ExecStart = "${cfg.package}/bin/acequia-service";
        Restart = "always";
        RestartSec = 2;
        StateDirectory = "acequia-service";
        StateDirectoryMode = "0700";
        CacheDirectory = "acequia-service";
        UMask = "0077";
      };
    };
  };
}
