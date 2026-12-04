{
  description = "Rubber Sandbox reference implementation";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs =
    { nixpkgs, ... }:
    let
      forAll = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (s: f nixpkgs.legacyPackages.${s});
    in
    {
      # Nix is the factory, never a runtime dependency: `rbb` is the stamped build; the bundle
      # (`nix bundle .#rbb`) is the artifact for hosts without Nix.
      packages = forAll (pkgs: rec {
        rbb = pkgs.python3Packages.buildPythonApplication {
          pname = "rubberbandbox";
          version = "0.1.0";
          pyproject = true;
          src = ./.;
          build-system = [ pkgs.python3Packages.setuptools ];
          dependencies = [ pkgs.python3Packages.sqlcipher3 ];
          # Bind each declared version to the fingerprint of exactly what ships.
          preBuild = "python -m rubberbandbox.serve.versions stamp rubberbandbox/serve/manifest.json";
          doCheck = false; # the suite runs in the devShell and CI
          meta.mainProgram = "rbb";
        };
        default = rbb;
      });
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [
            (pkgs.python3.withPackages (ps: [ ps.pytest ps.hypothesis ps.anthropic ps.sqlcipher3 ]))
            pkgs.bubblewrap # the box launcher for local MCP servers
            pkgs.util-linux # nsenter: places the door proxy listener inside a box
            pkgs.mcp-server-filesystem # official MCP filesystem server, boxed in tests
          ];
        };
      });
    };
}
