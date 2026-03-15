{ lib, rustPlatform, ... }:

rustPlatform.buildRustPackage {
  pname = "cf_tlsa_publish";
  version = "0.0.1";

  src = ./.;

  cargoHash = "sha256-u+Ahe+3/q/4qWa5S0YFiJF0zffpNEydTeuGIk7EfI18=";

  meta = {
    license = with lib.licenses; [
      agpl3Only
    ];
    mainProgram = "cf_tlsa_publish";
    maintainers = [ lib.maintainers.oynqr ];
  };
}
