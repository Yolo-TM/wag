{ module }:
{
  name = "wag-oidc";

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
          networking.firewall.allowedTCPPorts = [ 5556 ];

          environment.etc."oidc-secret".text = "oidcclientsecret";
          environment.etc."dex/oidcclient" = {
            mode = "0400";
            text = "oidcclientsecret";
          };

          services.dex = {
            enable = true;
            settings = {
              issuer = "http://192.168.1.1:5556/dex";
              storage.type = "memory";
              web.http = "0.0.0.0:5556";
              oauth2.skipApprovalScreen = true;
              staticClients = [
                {
                  id = "wag";
                  name = "wag";
                  redirectURIs = [ "http://10.7.7.1:8081/api/oidc/authorise/callback" ];
                  secretFile = "/etc/dex/oidcclient";
                }
              ];
              connectors = [
                {
                  type = "mockCallback";
                  id = "mock";
                  name = "Example";
                }
              ];
            };
          };

          systemd.services.wag = {
            after = [ "dex.service" ];
            wants = [ "dex.service" ];
          };

          services.wag = {
            enable = true;
            openFirewall = true;
            externalAddress = "192.168.1.1:51820";
            helpMail = "admin@example.com";
            wireguard.privateKeyFile = toString (pkgs.writeText "server.key" serverKey);
            mfa = {
              methods = [ "oidc" ];
              defaultMethod = "oidc";
              oidc = {
                issuerUrl = "http://192.168.1.1:5556/dex";
                clientId = "wag";
                clientSecretFile = "/etc/oidc-secret";
                groupsClaim = "groups";
                deviceUsernameClaim = "email";
                scopes = [
                  "openid"
                  "profile"
                  "email"
                  "groups"
                ];
              };
            };

            users."kilgore@kilgore.trout".devices.laptop = {
              publicKey = clientPub;
              ip = "10.7.7.10";
            };
            policies."kilgore@kilgore.trout".mfa = [ "192.168.9.0/24" ];
          };
        };

      client =
        { lib, pkgs, ... }:
        {
          virtualisation.vlans = [ 1 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 2);

          networking.wireguard.interfaces.wg0 = {
            ips = [ "10.7.7.10/32" ];
            privateKeyFile = toString (pkgs.writeText "client.key" clientKey);
            peers = [
              {
                publicKey = serverPub;
                endpoint = "192.168.1.1:51820";
                allowedIPs = [ "10.7.7.1/32" ];
                persistentKeepalive = 3;
              }
            ];
          };
        };
    };

  testScript = ''
    start_all()
    server.wait_for_unit("dex.service")
    server.wait_for_unit("wag-apply.service")
    client.wait_for_unit("wireguard-wg0.service")

    jar = "-c /tmp/jar -b /tmp/jar "
    fetch = "curl -sf --max-time 10 "
    portal = "http://10.7.7.1:8081/api/"
    authorised = lambda: '"IsAuthorised":true' in client.succeed(fetch + portal + "status")

    with subtest("the portal is reachable and the device is not yet authorised"):
        client.wait_until_succeeds(fetch + portal + "status", timeout=60)
        assert not authorised()

    with subtest("registering through the identity provider authorises the device"):
        done = client.succeed(fetch + "-L " + jar + "-o /dev/null -w '%{url_effective}' " + portal + "oidc/register")
        assert done.endswith("/success"), done
        assert authorised()

    with subtest("the single sign on login created a session that can be ended"):
        client.succeed(fetch + "-X POST -H 'Origin: http://10.7.7.1:8081' " + portal + "logout")
        assert not authorised()

    with subtest("logging in again works without registering"):
        done = client.succeed(fetch + "-L " + jar + "-o /dev/null -w '%{url_effective}' " + portal + "oidc/authorise/start")
        assert done.endswith("/success"), done
        assert authorised()
  '';
}
