{
  description = "RubberBandBox reference implementation";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  # The nixpkgs revision whose llama-cpp is the exact build the clerk gate ran against (b12110).
  inputs.nixpkgs-llama.url = "github:NixOS/nixpkgs/d4f25a3e562008648d45bcf2d70bcc7422cad84e";
  outputs =
    {
      nixpkgs,
      nixpkgs-llama,
      ...
    }:
    let
      forAll = f: nixpkgs.lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (s: f s nixpkgs.legacyPackages.${s});
      llamaFor =
        system:
        let
          llama = nixpkgs-llama.legacyPackages.${system}.llama-cpp;
        in
        # Fail the factory, not the user: a rebuild that lands anywhere else is an unmeasured server.
        assert llama.outPath == "/nix/store/wwckhddihwfcvyicpv33i2r2hadl22x4-llama-cpp-0.9.0";
        llama;
    in
    {
      # These two outputs pin the llama-server build and 2B clerk weights the gate ran against.
      packages = forAll (
        system: pkgs:
        pkgs.lib.optionalAttrs (system == "x86_64-linux") (
          let
            llama = llamaFor system;
          in
          {
            llama-cpp-measured = llama;
            clerk-gguf = pkgs.fetchurl {
              url = "https://github.com/lowcache/rubberbandbox/releases/download/clerk-0.1.0/clerk-2b-Q4_K_M.gguf";
              sha256 = "d3593ad172e41e028717f2d52a010990b4abfbfc6ee72fddd6eca5db1ab8979d";
            };
          }
        )
      );
      devShells = forAll (
        system: pkgs: {
          default = pkgs.mkShell {
            packages = [
              (pkgs.python3.withPackages (ps: [
                ps.pytest
                ps.hypothesis
                ps.anthropic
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
