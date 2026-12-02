{ module }:
{
  name = "wag";

  nodes.server =
    { lib, ... }:
    {
      imports = [ module ];

      environment.etc."wag-admin-password".text = "correct horse battery staple";
      environment.etc."wag-webhook".text = "0123456789abcdef0123456789abcdef";

      specialisation.changed.configuration.services.wag = {
        public.listenAddress = lib.mkForce "127.0.0.1:8090";
        users.carol = { };
        groups.admins.members = lib.mkForce [
          "alice"
          "carol"
        ];
      };

      services.wag = {
        enable = true;
        externalAddress = "192.0.2.1:51820";
        helpMail = "admin@example.com";
        management.enable = true;

        users = {
          alice.devices.laptop = {
            publicKey = "3Ml4fHDkAFzJjMaJYvPSHFaTIZrCkU2iUXvvsFGlHBg=";
            ip = "10.7.7.10";
          };
          bob = { };
        };
        groups.admins.members = [ "alice" ];
        policies = {
          "*".public = [ "10.0.0.53/32" ];
          "group:admins".mfa = [ "10.0.0.0/24" ];
        };
        webadmins.root.initialPasswordFile = "/etc/wag-admin-password";
        webhooks.deploy = {
          action = "create_token";
          authHeaderFile = "/etc/wag-webhook";
          asUsername = "user";
        };
      };
    };

  testScript = ''
    server.wait_for_unit("wag.service")
    server.wait_for_unit("wag-apply.service")

    with subtest("hardened service creates the tunnel and control socket"):
        server.succeed("ip link show wg0")
        server.succeed("test -S /run/wag/wag.sock")

    with subtest("generated nftables table is loaded"):
        server.succeed("nft list table inet wag | grep -q masquerade")

    with subtest("declared state was applied"):
        users = server.succeed("wag users -list")
        assert "alice" in users and "bob" in users, users
        server.succeed("wag devices -list | grep -q 10.7.7.10")

    with subtest("apply is idempotent"):
        out = server.succeed("wag apply -file /etc/wag/state.json -dry-run")
        assert "create" not in out and "delete" not in out, out

    with subtest("secrets and control socket are locked down"):
        assert server.succeed("stat -c '%a %G' /run/wag/wag.sock").strip() == "760 wag"
        assert server.succeed("stat -c '%a' /run/wag/config.json").strip() == "600"
        assert server.succeed("stat -c '%a' /var/lib/wag/wireguard.key").strip() == "600"
        server.succeed("stat -c '%a' /var/lib/wag | grep -qx 700")
        server.fail("grep -q 'correct horse' /etc/wag/state.json")
        server.fail("grep -q \"$(cat /var/lib/wag/wireguard.key)\" /etc/wag/state.json")
        server.fail("su -s /bin/sh nobody -c 'wag users -list'")

    with subtest("only the wireguard port and loopback listeners are exposed"):
        for line in server.succeed("ss -H -ltn").splitlines():
            local = line.split()[3]
            assert local.startswith(("127.", "[::1]", "10.7.7.1:")) or local == "*:80", line
        server.succeed("nft list chain inet nixos-fw input-allow")
        server.fail("nft list chain inet nixos-fw input-allow | grep -E '^\s*tcp dport (80|8080|8081)'")
        server.succeed("ss -H -lun 'sport = :51820' | grep -q .")

    with subtest("declared webhooks exist"):
        server.succeed("curl -sf --unix-socket /run/wag/wag.sock http://unix/webhooks | grep -q deploy")
        server.fail("grep -q 0123456789abcdef /etc/wag/state.json")

    with subtest("apply refuses to delete every user"):
        server.succeed("echo '{\"mode\":\"authoritative\",\"users\":{}}' > /tmp/empty.json")
        server.fail("wag apply -file /tmp/empty.json")
        assert "alice" in server.succeed("wag users -list")

    with subtest("an existing web admin is left alone"):
        server.succeed("curl -sf --unix-socket /run/wag/wag.sock -X POST -d 'username=root&password=changed-by-admin' http://unix/webadmin/reset")
        out = server.succeed("wag apply -file /etc/wag/state.json -dry-run")
        assert "webadmin" not in out, out

    with subtest("management interface answers"):
        server.wait_until_succeeds("curl -sf http://127.0.0.1:4433/ -o /dev/null")

    with subtest("authoritative mode removes what is no longer declared"):
        server.succeed("curl -sf --unix-socket /run/wag/wag.sock -X POST http://unix/users -d '\"mallory\"'")
        assert "mallory" in server.succeed("wag users -list")
        server.succeed("systemctl restart wag-apply.service")
        out = server.succeed("wag users -list")
        assert "mallory" not in out, out

    with subtest("changes after the first run are applied"):
        server.succeed("/run/current-system/specialisation/changed/bin/switch-to-configuration test")
        server.wait_until_succeeds("ss -H -ltn 'sport = :8090' | grep -q 127.0.0.1")
        server.wait_until_succeeds("wag users -list | grep -q carol")
        server.fail("ss -H -ltn 'sport = :8080' | grep -q .")
  '';
}
