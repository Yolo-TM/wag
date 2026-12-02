{ module }:
{
  name = "wag-ipv6";

  nodes =
    let
      serverKey = "yGo66pFXKxEllCq3oH1XsC83I2WLTYh2ih0Y3mUFwVY=";
      serverPub = "+Q9dy6ooCLYvoWMQGetwrPXTQFgo9MwFbbKAgjFiVws=";
      clientKey = "WGZZnLZgY8fjCTm/OGYfk+p0wK8PiJ1NUmdJuWOs3VQ=";
      clientPub = "XBS+oXfb99jdWZUOFxwuOv4aQEaxr+w9Ak5a3RQESAA=";
      address = host: [
        {
          address = "192.168.1.${toString host}";
          prefixLength = 24;
        }
      ];
    in
    {
      server =
        { lib, pkgs, ... }:
        {
          imports = [ module ];

          virtualisation.vlans = [ 1 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 1);

          users.users.alice = {
            isNormalUser = true;
            initialPassword = "alicepw";
          };
          security.pam.services.wag.unixAuth = true;

          services.wag = {
            enable = true;
            openFirewall = true;
            externalAddress = "192.168.1.1:51820";
            helpMail = "admin@example.com";
            wireguard = {
              address = "fd00:7::1/64";
              privateKeyFile = toString (pkgs.writeText "server.key" serverKey);
            };
            mfa = {
              methods = [ "pam" ];
              defaultMethod = "pam";
              pam.service = "wag";
            };

            users.alice.devices.laptop = {
              publicKey = clientPub;
              ip = "fd00:7::10";
            };
            exposePorts = [ "8000/tcp" ];
            policies.alice.mfa = [ "fd00:9::1/128" ];
          };

          networking.interfaces.lo.ipv6.addresses = [
            {
              address = "fd00:9::1";
              prefixLength = 128;
            }
          ];
          services.nginx = {
            enable = true;
            virtualHosts.default = {
              default = true;
              listen = [
                {
                  addr = "[::]";
                  port = 8000;
                }
              ];
              locations."/".return = "200 ok";
            };
          };
        };

      client =
        { lib, pkgs, ... }:
        {
          virtualisation.vlans = [ 1 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 2);

          networking.wireguard.interfaces.wg0 = {
            ips = [ "fd00:7::10/128" ];
            privateKeyFile = toString (pkgs.writeText "client.key" clientKey);
            peers = [
              {
                publicKey = serverPub;
                endpoint = "192.168.1.1:51820";
                allowedIPs = [
                  "fd00:7::1/128"
                  "fd00:9::1/128"
                ];
                persistentKeepalive = 3;
              }
            ];
          };
        };
    };

  testScript = ''
    start_all()
    server.wait_for_unit("wag-apply.service")
    client.wait_for_unit("wireguard-wg0.service")

    portal = "http://[fd00:7::1]:8081/api/"
    fetch = "curl -sf --max-time 4 "
    post = fetch + "-X POST -H 'Origin: http://[fd00:7::1]:8081' "
    pam = "-H 'Content-Type: application/json' -d '{\"password\":\"%s\"}' "

    with subtest("the nftables table loads with an IPv6 tunnel"):
        server.succeed("nft list table inet wag | grep -q masquerade")

    with subtest("the portal listens on the IPv6 tunnel address"):
        server.succeed("ss -H -ltn 'sport = :8081' | grep -q 'fd00:7::1'")
        client.wait_until_succeeds(fetch + portal + "status", timeout=60)

    with subtest("the device is not authorised until it logs in"):
        assert '"IsAuthorised":false' in client.succeed(fetch + portal + "status")
        client.fail(post + (pam % "wrong") + portal + "pam/register")

    with subtest("an mfa protected IPv6 route is blocked before login"):
        server.wait_for_unit("nginx.service")
        client.fail(fetch + "http://[fd00:9::1]:8000/")

    with subtest("logging in over IPv6 authorises the device and opens the route"):
        client.succeed(post + (pam % "alicepw") + portal + "pam/register")
        assert '"IsAuthorised":true' in client.succeed(fetch + portal + "status")
        client.succeed(fetch + "http://[fd00:9::1]:8000/")

    with subtest("logging out ends the session and closes the route"):
        client.succeed(post + portal + "logout")
        assert '"IsAuthorised":false' in client.succeed(fetch + portal + "status")
        client.fail(fetch + "http://[fd00:9::1]:8000/")

    with subtest("the declared device kept its IPv6 address"):
        server.succeed("wag devices -list | grep -q 'fd00:7::10'")
  '';
}
