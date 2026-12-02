{ module }:
{
  name = "wag-tls";

  nodes.server =
    { lib, pkgs, ... }:
    let
      certificate = pkgs.runCommand "wag-test-certificate" { nativeBuildInputs = [ pkgs.openssl ]; } ''
        mkdir $out
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -keyout $out/key.pem -out $out/cert.pem \
          -subj /CN=wag.test -addext subjectAltName=DNS:wag.test
      '';
    in
    {
      imports = [ module ];

      environment.etc."wag-admin-password".text = "correct horse battery staple";
      environment.systemPackages = [ pkgs.curl ];
      environment.etc."wag-test-certificate.pem".source = "${certificate}/cert.pem";

      services.wag = {
        enable = true;
        externalAddress = "192.0.2.1:51820";
        helpMail = "admin@example.com";
        management.enable = true;
        webadmins.root.initialPasswordFile = "/etc/wag-admin-password";
      };

      specialisation.tls.configuration.services.wag = {
        public = {
          domain = "wag.test";
          tls = {
            enable = true;
            certificateFile = "${certificate}/cert.pem";
            privateKeyFile = "${certificate}/key.pem";
          };
        };
        management = {
          domain = "wag.test";
          tls = {
            enable = true;
            certificateFile = "${certificate}/cert.pem";
            privateKeyFile = "${certificate}/key.pem";
          };
        };
      };
    };

  testScript = ''
    server.wait_for_unit("wag.service")
    server.wait_for_unit("wag-apply.service")

    curl = "curl -sf --max-time 4 --cacert /etc/wag-test-certificate.pem "
    resolve = "--resolve wag.test:{port}:127.0.0.1 "

    with subtest("without tls the endpoints answer in plain http"):
        server.wait_until_succeeds("curl -sf http://127.0.0.1:8080/reachability")
        server.wait_until_succeeds("curl -sf -o /dev/null http://127.0.0.1:4433/")

    with subtest("tls enabled after the first start serves the static certificate"):
        server.succeed("/run/current-system/specialisation/tls/bin/switch-to-configuration test")
        server.wait_until_succeeds(curl + resolve.format(port=8080) + "https://wag.test:8080/reachability")
        server.wait_until_succeeds(curl + resolve.format(port=4433) + "-o /dev/null https://wag.test:4433/")

    with subtest("the plain http endpoints are gone"):
        server.fail("curl -sf --max-time 4 http://127.0.0.1:8080/reachability")

    with subtest("a client that does not trust the certificate is refused"):
        server.fail("curl -sf --max-time 4 --resolve wag.test:8080:127.0.0.1 https://wag.test:8080/reachability")

    with subtest("applying again changes nothing"):
        out = server.succeed("wag apply -file /etc/wag/state.json -dry-run")
        assert "webserver" not in out, out
  '';
}
