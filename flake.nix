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
            file:
            nixpkgs.legacyPackages.x86_64-linux.testers.runNixOSTest (
              import file { module = self.nixosModules.default; }
            );
        in
        {
          vm = run ./nix/test.nix;
          network = run ./nix/test-network.nix;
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
