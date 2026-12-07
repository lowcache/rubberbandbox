{
  description = "Rubber Sandbox reference implementation";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # The nixpkgs revision whose llama-cpp is the exact build the clerk gate ran against (b12110).
  inputs.nixpkgs-llama.url = "github:NixOS/nixpkgs/d4f25a3e562008648d45bcf2d70bcc7422cad84e";
  outputs =
    { nixpkgs, nixpkgs-llama, ... }:
    let
      forAll = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (s: f s nixpkgs.legacyPackages.${s});
      manifest = builtins.fromJSON (builtins.readFile ./rubberbandbox/serve/manifest.json);
      shipping = builtins.head (builtins.filter (m: (m.role or "") == "shipping") manifest.measured);
      clerkId = builtins.head (builtins.split "@" shipping.clerk);
      clerk = manifest.clerks.${clerkId};
      serverPin = manifest.servers.${shipping.server};
      # The measured server exists for x86_64-linux only; other systems ship without a bundled clerk.
      bundled = system: system == "x86_64-linux";
      llamaFor =
        system:
        let
          llama = nixpkgs-llama.legacyPackages.${system}.llama-cpp;
        in
        # Fail the factory, not the user: a rebuild that lands anywhere else is an unmeasured server.
        assert llama.outPath == serverPin.store_path;
        llama;
    in
    {
      # Nix is the factory, never a runtime dependency: `rbb` is the stamped build; the bundle
      # (`nix bundle .#rbb`) is the artifact for hosts without Nix.
      packages = forAll (
        system: pkgs:
        let
          # Weights come only from the clerk release, keyed by the manifest's own fingerprint.
          gguf = pkgs.fetchurl {
            url = "https://github.com/lowcache/rubberbandbox/releases/download/clerk-${clerk.version}/${clerk.gguf}";
            sha256 = pkgs.lib.removePrefix "sha256:" clerk.fingerprint;
          };
          llama = llamaFor system;
          bundleJson = builtins.toJSON {
            llama_server = "${llama}/bin/llama-server";
            gguf.${clerkId} = "${gguf}";
          };
        in
        rec {
          rbb = pkgs.python3Packages.buildPythonApplication {
            pname = "rubberbandbox";
            version = "0.1.0";
            pyproject = true;
            src = ./.;
            build-system = [ pkgs.python3Packages.setuptools ];
            dependencies = [ pkgs.python3Packages.sqlcipher3 ];
            # Bind each declared version to the fingerprint of exactly what ships; the bundled clerk's
            # weights are re-hashed here, so a fetched file that differs cannot be blessed.
            preBuild =
              if bundled system then
                ''
                  echo '${bundleJson}' > rubberbandbox/serve/bundle.json
                  python -m rubberbandbox.serve.versions stamp rubberbandbox/serve/manifest.json ${clerkId}=${gguf}
                ''
              else
                "python -m rubberbandbox.serve.versions stamp rubberbandbox/serve/manifest.json";
            doCheck = false; # the suite runs in the devShell and CI
            meta.mainProgram = "rbb";
          };
          default = rbb;
        }
        // pkgs.lib.optionalAttrs (bundled system) {
          clerk-gguf = gguf;
          llama-cpp-measured = llama;
        }
      );
      devShells = forAll (
        system: pkgs: {
          default = pkgs.mkShell {
            packages = [
              (pkgs.python3.withPackages (ps: [
                ps.pytest
                ps.hypothesis
                ps.anthropic
                ps.sqlcipher3
              ]))
              pkgs.bubblewrap # the box launcher for local MCP servers
              pkgs.util-linux # nsenter: places the door proxy listener inside a box
              pkgs.mcp-server-filesystem # official MCP filesystem server, boxed in tests
            ];
          };
        }
      );
    };
}
