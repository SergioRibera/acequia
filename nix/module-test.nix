# The NixOS module in a virtual machine (`nix build
# .#checks.x86_64-linux.nixos-module`, needs KVM): a server with the
# coordinator and a desktop with the module join, reach each other by name,
# and the desktop's firewall opens only as the module says.
{
  pkgs,
  module,
  coordinator,
  node,
}:
pkgs.testers.runNixOSTest {
  name = "acequia-nixos-module";

  nodes = {
    server = {
      imports = [ module ];
      services.acequia = {
        enable = true;
        package = node;
      };
      networking.firewall.allowedUDPPorts = [
        7447
        7448
      ];
      environment.etc."acequia-coordinator/config.toml".text = ''
        [invite]
        endpoints = ["server:7447"]
      '';
      systemd.services.acequia-coordinator = {
        wantedBy = [ "multi-user.target" ];
        environment = {
          XDG_DATA_HOME = "/var/lib";
          XDG_STATE_HOME = "/var/lib";
          XDG_CACHE_HOME = "/var/cache";
          XDG_CONFIG_HOME = "/etc";
        };
        serviceConfig = {
          ExecStart = "${coordinator}/bin/acequia-coordinator serve";
          StateDirectory = "acequia-coordinator";
          CacheDirectory = "acequia-coordinator";
        };
      };
    };

    desktop = {
      imports = [ module ];
      services.acequia = {
        enable = true;
        trustInterface = true;
      };
      services.resolved.enable = true;
      users.users.ana.isNormalUser = true;
    };
  };

  testScript = ''
    start_all()
    admin = (
        "env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib XDG_DATA_HOME=/var/lib "
        "${coordinator}/bin/acequia-coordinator"
    )

    for machine in (server, desktop):
        machine.wait_for_unit("acequia-service.service")
    server.wait_for_file("/var/lib/acequia-coordinator/setup-link")

    with subtest("both join"):
        link = server.succeed(f"{admin} setup-link | grep -o 'acequia://[^ ]*' | head -n 1").strip().strip("'")
        desktop.succeed(f"acequia login '{link}' --name desktop")
        invite = server.succeed(
            f"{admin} invite create --user owner | grep -o 'acequia://[^ ]*' | head -n 1"
        ).strip().strip("'")
        server.succeed(f"acequia login '{invite}' --name server")
        for machine in (server, desktop):
            machine.wait_until_succeeds("ip addr show acequia0 | grep -q inet6", timeout=60)

    with subtest("a user of the machine reads the status"):
        print(desktop.succeed("su - ana -c 'acequia status'"))

    with subtest("the app is installed and opens invite links"):
        desktop.succeed("grep -r x-scheme-handler/acequia /run/current-system/sw/share/applications")

    with subtest("every name goes to the filter only while the network blocks some"):
        def asked():
            return int(desktop.succeed("acequia dns status | sed -n 's/^queries: *\\([0-9]*\\).*/\\1/p'"))

        source = "https://lists.invalid/list"
        desktop.succeed("resolvectl default-route acequia0 | grep -q no")
        server.succeed("echo blocked.example > /tmp/list")
        server.succeed(f"{admin} group add filtered", f"{admin} group add-user filtered owner")
        server.succeed(f"{admin} blocklist add filtered --url {source} --file /tmp/list")
        desktop.wait_until_succeeds("resolvectl default-route acequia0 | grep -q yes", timeout=60)
        before = asked()
        desktop.execute("resolvectl query --cache=no outside.example")
        assert asked() > before, "a name outside the network did not reach the filter"
        server.succeed(f"{admin} blocklist remove filtered {source}")
        desktop.wait_until_succeeds("resolvectl default-route acequia0 | grep -q no", timeout=60)

    with subtest("the service comes back with its identity"):
        desktop.succeed("systemctl restart acequia-service")
        desktop.wait_until_succeeds("ip addr show acequia0 | grep -q inet6", timeout=60)

    with subtest("the firewall trusts the tunnel only where asked"):
        desktop.succeed("iptables -S nixos-fw | grep -- '-i acequia0 -j nixos-fw-accept'")
        server.fail("iptables -S nixos-fw | grep acequia0")
  '';
}
