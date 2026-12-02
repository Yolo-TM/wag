{
  lib,
  buildGoModule,
  buildNpmPackage,
  linux-pam,
  version ? "dev",
}:

let
  src = lib.cleanSource ../.;

  adminUi = buildNpmPackage {
    pname = "wag-adminui";
    inherit version src;
    sourceRoot = "${src.name}/adminui/frontend";
    npmDepsHash = "sha256-hY9GsuGweGdM2pUIBaXkQgFN+gsLRWfExBz/W1IK45o=";
    installPhase = ''
      cp -r dist $out
    '';
  };

  mfaUi = buildNpmPackage {
    pname = "wag-mfaportal-ui";
    inherit version src;
    sourceRoot = "${src.name}/internal/mfaportal/resources/frontend";
    npmDepsHash = "sha256-gd5+hMrg2vDJfnmB6s46qvYEiCkB6jKvjL78G0qKMnE=";
    installPhase = ''
      cp -r dist $out
    '';
  };
in
buildGoModule {
  pname = "wag";
  inherit version src;

  vendorHash = "sha256-W6IXqKW1UXBCMWeY+48OXOvOWi/rATxrppBzBgdwOLw=";

  buildInputs = [ linux-pam ];

  preBuild = ''
    cp -r ${adminUi} adminui/frontend/dist
    cp -r ${mfaUi} internal/mfaportal/resources/frontend/dist
    chmod -R u+w adminui/frontend/dist internal/mfaportal/resources/frontend/dist
  '';

  ldflags = [
    "-s"
    "-w"
    "-X github.com/NHAS/wag/internal/config.Version=${version}"
  ];

  doCheck = false;

  meta = {
    description = "WireGuard manager with MFA, device enrollment and per-route ACLs";
    homepage = "https://github.com/NHAS/wag";
    license = lib.licenses.bsd3;
    mainProgram = "wag";
    platforms = lib.platforms.linux;
  };
}
