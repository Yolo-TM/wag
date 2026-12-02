{ module }:
{
  name = "wag-backup";

  nodes.server =
    { ... }:
    {
      imports = [ module ];

      services.wag = {
        enable = true;
        externalAddress = "192.0.2.1:51820";
        helpMail = "admin@example.com";
        state.manageUsers = false;
        backup = {
          enable = true;
          keep = 2;
        };
      };
    };

  testScript = ''
    socket = "curl -sf --unix-socket /run/wag/wag.sock "

    server.wait_for_unit("wag.service")
    server.wait_for_unit("wag-apply.service")

    with subtest("a backup archives the state and restarts wag"):
        server.succeed(socket + "-X POST http://unix/users -d '\"dave\"'")
        key = server.succeed("sha256sum /var/lib/wag/wireguard.key")
        server.succeed("systemctl start wag-backup.service")
        server.succeed("ls /var/backup/wag/wag-*.tar.zst")
        assert server.succeed("stat -c %a /var/backup/wag/wag-*.tar.zst").strip() == "600"
        server.succeed("systemctl is-active wag.service wag-apply.service")
        server.wait_until_succeeds("wag users -list | grep -q dave")

    with subtest("old archives are rotated"):
        for _ in range(3):
            server.succeed("sleep 1; systemctl start wag-backup.service")
        assert len(server.succeed("ls /var/backup/wag").split()) == 2

    with subtest("restoring brings back users and the server key"):
        archive = server.succeed("ls -1 /var/backup/wag/wag-*.tar.zst | sort | tail -1").strip()
        server.succeed(socket + "-X POST -d 'username=dave' http://unix/users/delete")
        server.fail("wag users -list | grep -q dave")
        server.succeed("wag-restore " + archive)
        server.wait_until_succeeds("wag users -list | grep -q dave")
        assert server.succeed("sha256sum /var/lib/wag/wireguard.key") == key
        server.succeed("ls -d /var/lib/wag.before-restore.*")
  '';
}
