{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      forAllSystems =
        function:
        nixpkgs.lib.genAttrs [
          "aarch64-darwin"
          "aarch64-linux"
          "x86_64-linux"
        ] (system: function nixpkgs.legacyPackages.${system});
      packageFor =
        pkgs: pkgs.callPackage ./package.nix { inherit (pkgs.rustPackages_1_100) rustPlatform; };
    in
    {
      devShells = forAllSystems (
        pkgs: with pkgs; {
          default = mkShell {
            buildInputs = [
              rustPackages_1_100.cargo
              cargo-bloat
              cargo-duplicates
              cargo-outdated
              pre-commit
              rust-analyzer
              rustc
              rustfmt
              rustPackages.clippy
            ];
            RUST_SRC_PATH = rustPlatform.rustLibSrc;
          };
        }
      );

      packages = forAllSystems (pkgs: {
        default = packageFor pkgs;
      });

      checks = forAllSystems (pkgs: {
        package = packageFor pkgs;

        lint = (pkgs.callPackage ./package.nix { }).overrideAttrs (old: {
          name = "cf_tlsa_publish-lint";
          nativeBuildInputs = old.nativeBuildInputs ++ [
            pkgs.clippy
            pkgs.rustfmt
          ];
          buildPhase = ''
            cargo fmt --check
            cargo clippy --all-targets -- -D warnings
          '';
          doCheck = false;
          installPhase = "touch $out";
        });
      });
    };
}
