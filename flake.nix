{
  description = "Wag: WireGuard manager with MFA";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        wag = pkgs.callPackage ./nix/package.nix {
          version = self.shortRev or self.dirtyShortRev or "dev";
        };
        default = wag;
      });

      nixosModules.default = import ./nix/module.nix self;
      nixosModules.wag = self.nixosModules.default;

      checks.x86_64-linux =
        let
          run =
            file: args:
            nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest (
              import file ({ module = self.nixosModules.default; } // args)
            );
        in
        {
          vm = run ./nix/test.nix { };
          network = run ./nix/test-network.nix { };
          network-totp = run ./nix/test-network.nix { method = "totp"; };
          network-iptables = run ./nix/test-network.nix { backend = "iptables"; };
          tls = run ./nix/test-tls.nix { };
          enrol = run ./nix/test-enrol.nix { };
          oidc = run ./nix/test-oidc.nix { };
          acme = run ./nix/test-acme.nix { inherit nixpkgs; };
          backup = run ./nix/test-backup.nix { };
          ipv6 = run ./nix/test-ipv6.nix { };
        };

      overlays.default = final: _prev: {
        wag = final.callPackage ./nix/package.nix { };
      };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            go
            nodejs
            linux-pam
            pkg-config
            gcc
          ];
        };
      });
    };
}
