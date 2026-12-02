{ module }:
{
  name = "wag-enrol";

  nodes =
    let
      serverKey = "yGo66pFXKxEllCq3oH1XsC83I2WLTYh2ih0Y3mUFwVY=";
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

          services.wag = {
            enable = true;
            openFirewall = true;
            externalAddress = "192.168.1.1:51820";
            helpMail = "admin@example.com";
            wireguard.privateKeyFile = toString (pkgs.writeText "server.key" serverKey);
            public = {
              listenAddress = "0.0.0.0:8080";
              openFirewall = true;
            };
            state.mode = "additive";
            users.bob = { };
          };
        };

      client =
        { lib, pkgs, ... }:
        {
          virtualisation.vlans = [ 1 ];
          networking.interfaces.eth1.ipv4.addresses = lib.mkForce (address 2);
          environment.systemPackages = [ pkgs.wireguard-tools ];
        };
    };

  testScript = ''
    start_all()
    server.wait_for_unit("wag-apply.service")
    client.wait_for_unit("multi-user.target")

    fetch = "curl -sf --max-time 4 "
    enrol = fetch + "http://192.168.1.1:8080/register_device?key=enrolment-token-0123456789abcdef0123"

    with subtest("a device cannot enrol without a token"):
        client.fail(fetch + "http://192.168.1.1:8080/register_device?key=wrong-token")

    with subtest("a token enrols a device and returns its wireguard configuration"):
        server.succeed("wag registration -add -username bob -token enrolment-token-0123456789abcdef0123")
        client.succeed(enrol + " -o /tmp/wag0.conf")
        client.succeed("grep -q PrivateKey /tmp/wag0.conf")
        server.succeed("wag devices -list | grep -q bob")

    with subtest("the enrolled device connects and reaches the portal"):
        client.succeed("wg-quick up /tmp/wag0.conf")
        client.wait_until_succeeds(fetch + "http://10.7.7.1:8081/api/status", timeout=60)

    with subtest("the token cannot be used a second time"):
        client.fail(enrol)

    with subtest("applying keeps the enrolled device in additive mode"):
        server.succeed("systemctl restart wag-apply.service")
        server.succeed("wag devices -list | grep -q bob")
  '';
}
