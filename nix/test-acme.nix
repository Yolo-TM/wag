{ module, nixpkgs }:
{
  name = "wag-acme";

  nodes = {
    acme =
      { lib, ... }:
      {
        imports = [ "${nixpkgs}/nixos/tests/common/acme/server" ];

        virtualisation.vlans = [ 1 ];
        networking.interfaces.eth1.ipv4.addresses = lib.mkForce [
          {
            address = "192.168.1.3";
            prefixLength = 24;
          }
        ];
        networking.hosts."192.168.1.1" = [ "wag.test" ];
      };

    server =
      { lib, nodes, pkgs, ... }:
      {
        imports = [ module ];

        environment.systemPackages = [ pkgs.openssl ];

        virtualisation.vlans = [ 1 ];
        networking.interfaces.eth1.ipv4.addresses = lib.mkForce [
          {
            address = "192.168.1.1";
            prefixLength = 24;
          }
        ];
        networking.firewall.allowedTCPPorts = [ 80 ];

        security.pki.certificateFiles = [ nodes.acme.test-support.acme.caCert ];

        services.wag = {
          enable = true;
          externalAddress = "192.168.1.1:51820";
          helpMail = "admin@example.com";
          public = {
            domain = "wag.test";
            tls.enable = true;
          };
          acme = {
            email = "hostmaster@example.test";
            caProvider = "https://acme.test/dir";
          };
        };
      };
  };

  testScript = ''
    start_all()
    acme.wait_for_unit("pebble.service")
    server.wait_for_unit("wag.service")

    with subtest("wag obtains a certificate for its public endpoint with ACME"):
        server.wait_until_succeeds(
            "echo | openssl s_client -connect 127.0.0.1:8080 -servername wag.test 2>/dev/null | openssl x509 -noout -ext subjectAltName | grep -q wag.test",
            timeout=120,
        )

    with subtest("the certificate was issued by the test CA"):
        issuer = server.succeed("echo | openssl s_client -connect 127.0.0.1:8080 -servername wag.test 2>/dev/null | openssl x509 -noout -issuer")
        assert "Pebble" in issuer, issuer

    with subtest("the endpoint serves requests over https"):
        server.succeed("curl -sf https://acme.test:15000/roots/0 -o /tmp/root.pem")
        server.succeed("curl -sf --max-time 5 --cacert /tmp/root.pem --resolve wag.test:8080:127.0.0.1 https://wag.test:8080/reachability")
  '';
}
