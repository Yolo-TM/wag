{
  module,
  method ? "pam",
  backend ? "nftables",
}:
{
  name = "wag-network-${method}-${backend}";

  nodes =
    let
      serverKey = "yGo66pFXKxEllCq3oH1XsC83I2WLTYh2ih0Y3mUFwVY=";
      serverPub = "+Q9dy6ooCLYvoWMQGetwrPXTQFgo9MwFbbKAgjFiVws=";
      clientKey = "WGZZnLZgY8fjCTm/OGYfk+p0wK8PiJ1NUmdJuWOs3VQ=";
      clientPub = "XBS+oXfb99jdWZUOFxwuOv4aQEaxr+w9Ak5a3RQESAA=";
      address = vlan: host: [
        {
          address = "192.168.${toString vlan}.${toString host}";
          prefixLength = 24;
        }
      ];
    in
    {
      server =
        { lib, pkgs, ... }:
        {
          imports = [ module ];

          virtualisation.vlans = [
            1
            2
          ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 1 1);
          networking.interfaces.eth2.ipv4.addresses = lib.mkForce (address 2 1);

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
            firewall.backend = backend;
            wireguard.privateKeyFile = toString (pkgs.writeText "server.key" serverKey);
            mfa = {
              methods = [ method ];
              defaultMethod = method;
              pam.service = lib.optionalString (method == "pam") "wag";
            };

            users.alice.devices.laptop = {
              publicKey = clientPub;
              ip = "10.7.7.10";
            };
            policies = {
              "*".public = [ "192.168.2.3/32" ];
              alice.mfa = [ "192.168.2.2/32" ];
            };
          };
        };

      client =
        { lib, pkgs, ... }:
        {
          virtualisation.vlans = [ 1 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 1 2);
          environment.systemPackages = [ pkgs.oath-toolkit ];

          networking.wireguard.interfaces.wg0 = {
            ips = [ "10.7.7.10/32" ];
            privateKeyFile = toString (pkgs.writeText "client.key" clientKey);
            peers = [
              {
                publicKey = serverPub;
                endpoint = "192.168.1.1:51820";
                allowedIPs = [
                  "10.7.7.1/32"
                  "192.168.2.0/24"
                ];
                persistentKeepalive = 3;
              }
            ];
          };
        };

      backend =
        { lib, ... }:
        {
          virtualisation.vlans = [ 2 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 2 2 ++ address 2 3);
          networking.defaultGateway = "192.168.2.1";

          services.nginx = {
            enable = true;
            virtualHosts.default = {
              default = true;
              locations."/".return = "200 ok";
            };
          };
          networking.firewall.allowedTCPPorts = [ 80 ];
        };
    };

  testScript = ''
    import json

    method = "${method}"

    start_all()
    server.wait_for_unit("wag-apply.service")
    backend.wait_for_unit("nginx.service")
    client.wait_for_unit("wireguard-wg0.service")

    fetch = "curl -sf --max-time 4 "
    portal = "http://10.7.7.1:8081/api/"
    post = fetch + "-X POST -H 'Origin: http://10.7.7.1:8081' "
    secret = {}


    def body(credential):
        return "-H 'Content-Type: application/json' -d '" + json.dumps(credential) + "' "


    def good():
        if method == "pam":
            return {"password": "alicepw"}
        client.succeed("sleep $((30 - $(date +%s) % 30 + 1))")
        return {"code": client.succeed("oathtool --totp -b " + secret["key"]).strip()}


    def bad():
        return {"password": "wrong"} if method == "pam" else {"code": "000000"}


    def register(credential):
        if method == "pam":
            return post + body(credential) + portal + "pam/register"
        if "key" not in secret:
            out = client.succeed(post + portal + "totp/register/details")
            secret["key"] = json.loads(out)["data"]["key"]
        return post + body(credential) + portal + "totp/register/complete"


    def authorise(credential):
        return post + body(credential) + portal + method + "/authorise"


    with subtest("the portal is reachable through the tunnel"):
        client.wait_until_succeeds(fetch + portal + "status", timeout=60)

    with subtest("public routes work, mfa routes are blocked before authentication"):
        client.succeed(fetch + "http://192.168.2.3/")
        client.fail(fetch + "http://192.168.2.2/")

    with subtest("a wrong credential does not unlock the mfa route"):
        client.fail(register(bad()))
        client.fail(fetch + "http://192.168.2.2/")

    with subtest("authenticating through the portal unlocks the mfa route"):
        client.succeed(register(good()))
        client.succeed(fetch + "http://192.168.2.2/")

    with subtest("logging out blocks the mfa route again"):
        client.succeed(post + portal + "logout")
        client.fail(fetch + "http://192.168.2.2/")
        client.succeed(fetch + "http://192.168.2.3/")

    with subtest("logging in again works"):
        client.succeed(authorise(good()))
        client.succeed(fetch + "http://192.168.2.2/")

    with subtest("the public port and control socket are not reachable from the client"):
        client.fail(fetch + "http://192.168.1.1:8080/")
        client.fail(fetch + "http://192.168.1.1:4433/")
        client.fail(fetch + "http://192.168.1.1:80/")

    with subtest("repeated failures lock the device"):
        client.succeed(post + portal + "logout")
        for _ in range(6):
            client.fail(authorise(bad()))
        client.fail(authorise(good()))
        client.fail(fetch + "http://192.168.2.2/")
        client.succeed(fetch + "http://192.168.2.3/")

    with subtest("an administrator can unlock the device"):
        server.succeed("wag devices -unlock -address 10.7.7.10")
        client.succeed(authorise(good()))
        client.succeed(fetch + "http://192.168.2.2/")
  '';
}
